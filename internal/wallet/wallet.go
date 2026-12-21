// Copyright 2026 Dominik Schlosser
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package wallet implements a stateful testing wallet for OID4VP presentations and OID4VCI issuance flows.
package wallet

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"math"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/eudi-dev/eudi-dev/v3/internal/consent"
	"github.com/eudi-dev/eudi-dev/v3/internal/credtemplate"
	"github.com/eudi-dev/eudi-dev/v3/internal/credtype"
	"github.com/eudi-dev/eudi-dev/v3/internal/experimental"
	"github.com/eudi-dev/eudi-dev/v3/internal/findings"
	"github.com/eudi-dev/eudi-dev/v3/internal/jsonutil"
	"github.com/eudi-dev/eudi-dev/v3/internal/locale"
	"github.com/eudi-dev/eudi-dev/v3/internal/mock"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vc"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vp"
	"github.com/eudi-dev/eudi-dev/v3/internal/provider"
	"github.com/eudi-dev/eudi-dev/v3/internal/registrar"
	"github.com/eudi-dev/eudi-dev/v3/internal/storage"
	"github.com/eudi-dev/eudi-dev/v3/internal/trustedlists"
	"github.com/eudi-dev/eudi-dev/v3/internal/txtemplate"
	"github.com/eudi-dev/eudi-dev/v3/internal/typemetadata"
	"github.com/eudi-dev/eudi-dev/v3/pkg/mdoc"
	"github.com/eudi-dev/eudi-dev/v3/pkg/sdjwt"
)

type StatusEntry struct {
	Index  int `json:"index"`
	Status int `json:"status"` // Status Type value, draft-ietf-oauth-status-list §7.1
}

type Wallet struct {
	HolderKey *ecdsa.PrivateKey
	IssuerKey *ecdsa.PrivateKey
	CAKey     *ecdsa.PrivateKey
	CertChain []*x509.Certificate // [leaf, CA] certificate chain
	PersistedState
	AutoAccept        bool
	SessionTranscript oid4vp.SessionTranscriptMode // "oid4vp" (default) or "iso"
	PreferredFormat   string                       // "" (no preference), "dc+sd-jwt", "mso_mdoc" or "jwt_vc_json"
	// The wallet advertises this key even when RequireEncryptedRequest is false.
	RequestEncryptionKey *ecdsa.PrivateKey
	ConformanceSettings  `json:"-"`
	// TrustSettings holds the CAs and lists from the trust flags and the limits
	// for providers and lists added by users. With --arf the signer of a fetched
	// trusted list must chain to a CA of --trusted-list-ca or to the wallet CA.
	TrustSettings trustedlists.Settings `json:"-"`
	// FederationVerifier is configured at startup and has no runtime settings API.
	FederationVerifier *oid4vp.FederationVerifier `json:"-"`
	// Keeps HTTPS image URLs so the browser fetches them on demand. HTTP images,
	// data URIs and template images are still stored. By default every image is
	// fetched through the restricted HTTP client and stored.
	AdhocDisplayImages bool `json:"-"`
	BaseURL            string
	IssuerURL          string
	demoIssuerURL      func() string
	demoIssuerVCT      func(credtemplate.Template) string
	issuerOffers       issuerOfferCache
	// publicDemo is set on a public demo. Visitors share the wallet and the
	// registrar.
	publicDemo     bool
	VCIRedirectURI string `json:"-"`
	// NoBuiltins serves only the configured content (--no-builtins). The
	// wallet has no built-in templates and no demo verifier.
	NoBuiltins bool `json:"-"`
	// StatusListTTL and StatusListLifetime set the ttl and exp claims of the
	// wallet's status list (--status-list-ttl, --status-list-lifetime). Zero
	// uses the defaults of the statuslist package.
	StatusListTTL      time.Duration `json:"-"`
	StatusListLifetime time.Duration `json:"-"`
	// IssuerName is the display name of the wallet's issuer (--issuer-name).
	// Empty uses the trade name of the demo issuer.
	IssuerName string `json:"-"`
	// Callback URLs use this origin when BaseURL is unset.
	ServingOrigin string `json:"-"`
	// storedURLs holds the base and issuer URL written by a save while
	// OverrideURLs is in effect.
	storedURLs *[2]string
	// The zero value uses the default template directory.
	Templates credtemplate.Location `json:"-"`
	// TransactionTemplates holds the user's transaction data templates.
	TransactionTemplates txtemplate.Location `json:"-"`
	mu                   sync.RWMutex
	// demoRegistrationMu serializes the demo registrations. Concurrent
	// requests then share one certificate instead of replacing each other's.
	demoRegistrationMu sync.Mutex
	// capacity bounds what a shared wallet stores. Zero means no bound.
	capacity Capacity
	visitors VisitorRules
	// saveMutation runs a change, such as a registrar change or a batch use
	// count, and saves it. A server sets it to its own saveMutation. That
	// function takes the store lock, so never call it while holding that lock.
	saveMutation func(change func() bool)
	listCache    trustedlists.ListCache
	outbound     OutboundConfig
	outboundHTTP *http.Client
	// Entity backends track the last loaded or saved snapshot and section revisions.
	// File storage leaves these nil.
	persisted stateSnapshot
	revisions map[string]storage.Stamp
	// Track stored credential values and row positions. Saves serialize a credential
	// only when it changed.
	savedCredentials map[string]StoredCredential
	entitySeqs       map[string]int
	// Entity backends allocate status indices from a shared counter. When nil, use the
	// wallet's local StatusListCounter.
	allocateStatusIndex func(*Wallet) (int, error)
	logSink             func(LogEntry)
	crlFault            CRLFault
	runtime             *consent.Runtime
	signers             *provider.Keys
	// Marks batch use counts and delegation records for saving. Both must
	// survive a restart.
	presentationDirty bool
}

func (w *Wallet) takePresentationStateDirty() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	dirty := w.presentationDirty
	w.presentationDirty = false
	return dirty
}

// Consents holds the pending consent requests and the subscriptions of the
// wallets that share its store in this process.
func (w *Wallet) Consents() *consent.Runtime {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.runtime == nil {
		w.runtime = consent.NewRuntime()
	}
	return w.runtime
}

// StatusListURL prefers the HTTPS issuer endpoint when available.
func (w *Wallet) StatusListURL() string {
	if w == nil {
		return ""
	}
	if issuer := strings.TrimRight(w.IssuerURL, "/"); issuer != "" {
		return issuer + "/api/statuslist"
	}
	if base := strings.TrimRight(w.BaseURL, "/"); base != "" {
		return base + "/api/statuslist"
	}
	return ""
}

func (w *Wallet) StatusListIssuer() string {
	if w == nil {
		return ""
	}
	if issuer := strings.TrimRight(w.IssuerURL, "/"); issuer != "" {
		return issuer
	}
	return strings.TrimRight(w.BaseURL, "/")
}

// EnsureRequestEncryptionKey generates a key for this wallet instance without persisting
// it.
func (w *Wallet) EnsureRequestEncryptionKey() error {
	if w == nil || w.RequestEncryptionKey != nil {
		return nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generating request encryption key: %w", err)
	}
	w.RequestEncryptionKey = key
	return nil
}

// PersistedState is the wallet state saved by the store. Load, save, reload and
// reset each handle it as a whole.
type PersistedState struct {
	Credentials        []StoredCredential               `json:"credentials"`
	IssuedAttestations []provider.IssuedAttestationSpec `json:"issued_attestations,omitempty"`
	// The registrar's registrations, status entries and catalogue.
	registrar.State
	// The providers and lists added by users through `trust` or the API.
	trustedlists.Additions
	// RevokedCertificates are listed on the CRL of their issuer.
	RevokedCertificates []RevokedCertificate   `json:"revoked_certificates,omitempty"`
	Log                 []LogEntry             `json:"log,omitempty"`
	DeferredIssuances   []DeferredIssuance     `json:"deferred_issuances,omitempty"`
	StatusEntries       map[string]StatusEntry `json:"status_entries,omitempty"`
	StatusListCounter   int                    `json:"status_list_counter,omitempty"`
}

// clone copies the lists, so the copy and p change independently.
func (p PersistedState) clone() PersistedState {
	c := p
	c.Credentials = slices.Clone(p.Credentials)
	c.IssuedAttestations = slices.Clone(p.IssuedAttestations)
	c.State = p.State.Clone()
	c.Additions = p.Additions.Clone()
	c.RevokedCertificates = slices.Clone(p.RevokedCertificates)
	c.Log = slices.Clone(p.Log)
	c.DeferredIssuances = slices.Clone(p.DeferredIssuances)
	c.StatusEntries = maps.Clone(p.StatusEntries)
	return c
}

// ConformanceSettings hold the switches for a test run. They can change at
// runtime. GET /api/config reports them under these names. PUT
// /api/config/conformance changes them with a ConformancePatch. DELETE
// /api/config/conformance restores the server's startup values.
type ConformanceSettings struct {
	ValidationMode ValidationMode `json:"validation_mode"`
	RequireHAIP    bool           `json:"require_haip"`
	// RequireARF turns on the ARF checks of verifiers, issuers and received
	// credentials (--arf). Turning it on also turns on RequireHAIP: ARF Annex 2
	// has wallets follow OpenID4VP and OpenID4VCI as profiled in [HAIP], and CIR
	// (EU) 2024/2982 Annex II as amended by CIR (EU) 2026/1731 applies HAIP
	// (OIDFVP-HAIP-GEN-01).
	RequireARF bool `json:"require_arf"`
	// RequireEncryptedRequest rejects unencrypted request_uri responses.
	RequireEncryptedRequest bool `json:"require_encrypted_request"`
	// The experimental features, such as TransactionData (--transaction-data)
	// and DelegateSDJWT (--delegate-sd-jwt).
	experimental.Settings
	// TransactionDataTypes are the types that TransactionData accepts besides
	// the TS12 types (--transaction-data-type).
	TransactionDataTypes []string `json:"transaction_data_types"`
	// Defaults to 1.0. Version 1.1 enables supported draft features when the
	// issuer advertises them.
	VCIVersion VCIVersion `json:"vci_version"`
	// Read runtime changes through KeyAttestationLevelSetting. See
	// ParseKeyAttestationLevel for supported claims about key storage.
	KeyAttestationLevel string `json:"key_attestation_level"`
	// ForceClientAttestation sends the wallet attestation even without
	// advertised support. Disabled by default because reusing an attestation
	// can link activity across issuers.
	ForceClientAttestation bool `json:"force_client_attestation"`
	// KeyAttestationProofKey names the signing key of a jwt proof with a key
	// attestation (--key-attestation-proof-key). Defaults to kid "0".
	KeyAttestationProofKey ProofKeyReference `json:"key_attestation_proof_key"`
	// TLSVerify overrides TLS verification. Nil follows the validation mode.
	TLSVerify *bool `json:"tls_verify_override"`
	// VCIClientID is the fixed client_id of OID4VCI flows
	// (--vci-client-id). Without it, flows with attestation-based client
	// authentication use attestationClientID and other flows the wallet origin.
	VCIClientID string `json:"vci_client_id"`
}

// ConformanceDocument is the conformance part of GET /api/config.
type ConformanceDocument struct {
	ConformanceSettings
	// TLSVerification is the TLS verification in effect.
	TLSVerification bool `json:"tls_verify"`
}

// ConformancePatch changes the settings it contains. It uses the field names
// of ConformanceSettings. Setting TLSVerify to null returns to the default of
// the validation mode.
type ConformancePatch struct {
	ValidationMode          *string `json:"validation_mode,omitempty"`
	RequireHAIP             *bool   `json:"require_haip,omitempty"`
	RequireARF              *bool   `json:"require_arf,omitempty"`
	RequireEncryptedRequest *bool   `json:"require_encrypted_request,omitempty"`
	experimental.Patch
	TransactionDataTypes   *[]string    `json:"transaction_data_types,omitempty"`
	VCIVersion             *string      `json:"vci_version,omitempty"`
	KeyAttestationLevel    *string      `json:"key_attestation_level,omitempty"`
	ForceClientAttestation *bool        `json:"force_client_attestation,omitempty"`
	KeyAttestationProofKey *string      `json:"key_attestation_proof_key,omitempty"`
	TLSVerify              NullableBool `json:"tls_verify_override"`
	VCIClientID            *string      `json:"vci_client_id,omitempty"`
}

// NullableBool tells an absent member from null. Set reports that the member
// was present. Value is nil for null.
type NullableBool struct {
	Set   bool
	Value *bool
}

func (n *NullableBool) UnmarshalJSON(data []byte) error {
	n.Set = true
	return json.Unmarshal(data, &n.Value)
}

func (n NullableBool) MarshalJSON() ([]byte, error) {
	return json.Marshal(n.Value)
}

// UpdateConformance applies a patch. It changes nothing when a value is
// invalid.
func (w *Wallet) UpdateConformance(p ConformancePatch) error {
	w.mu.RLock()
	next := w.ConformanceSettings
	w.mu.RUnlock()
	var err error
	if p.ValidationMode != nil {
		if next.ValidationMode, err = ParseValidationMode(*p.ValidationMode); err != nil {
			return err
		}
	}
	if p.VCIVersion != nil {
		if next.VCIVersion, err = ParseVCIVersion(*p.VCIVersion); err != nil {
			return err
		}
	}
	if p.KeyAttestationLevel != nil {
		if next.KeyAttestationLevel, err = ParseKeyAttestationLevel(*p.KeyAttestationLevel); err != nil {
			return err
		}
	}
	if p.KeyAttestationProofKey != nil {
		if next.KeyAttestationProofKey, err = ParseProofKeyReference(*p.KeyAttestationProofKey); err != nil {
			return err
		}
	}
	arfWasOn := next.RequireARF
	for _, field := range []struct {
		value  *bool
		target *bool
	}{
		{p.RequireHAIP, &next.RequireHAIP},
		{p.RequireARF, &next.RequireARF},
		{p.RequireEncryptedRequest, &next.RequireEncryptedRequest},
		{p.ForceClientAttestation, &next.ForceClientAttestation},
	} {
		if field.value != nil {
			*field.target = *field.value
		}
	}
	p.Patch.Apply(&next.Settings)
	if p.TransactionDataTypes != nil {
		if next.TransactionDataTypes, err = ParseTransactionDataTypes(*p.TransactionDataTypes); err != nil {
			return err
		}
	}
	if p.TLSVerify.Set {
		next.TLSVerify = p.TLSVerify.Value
	}
	if p.VCIClientID != nil {
		next.VCIClientID = strings.TrimSpace(*p.VCIClientID)
	}
	if next.RequireARF && !arfWasOn && p.RequireHAIP == nil {
		next.RequireHAIP = true
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ConformanceSettings = next
	return nil
}

// checks returns the checks for a presentation request under these settings.
func (c ConformanceSettings) checks() oid4vp.Checks {
	return oid4vp.Checks{
		Strict:               c.ValidationMode == ValidationModeStrict,
		HAIP:                 c.RequireHAIP,
		ARF:                  c.RequireARF,
		TransactionData:      c.TransactionData,
		TransactionDataTypes: c.acceptedTransactionDataTypes(),
		DelegateSDJWT:        c.Delegates(),
		OpenIDFederation:     c.OpenIDFederation,
	}
}

type StoredCredential struct {
	ID      string         `json:"id"`
	Format  string         `json:"format"` // "dc+sd-jwt", "mso_mdoc", or "jwt_vc_json"
	Raw     string         `json:"raw"`
	Claims  map[string]any `json:"claims"`
	VCT     string         `json:"vct,omitempty"`
	DocType string         `json:"doctype,omitempty"`
	// Protects shared baseline credentials from deletion or revocation through the UI,
	// API and CLI. Changing this flag requires direct access to stored state.
	Protected bool `json:"protected,omitempty"`
	// Saved only when the issuer provides a refresh token. Renewal secrets are stored
	// unencrypted like the rest of the wallet (ADR-0003).
	Renewal *CredentialRenewal `json:"renewal,omitempty"`
	// The appearance declared by the issuer (OpenID4VCI 1.0 §12.2.4), or the
	// template's appearance for credentials generated by the wallet.
	Display *oid4vc.CredentialDisplay `json:"display,omitempty"`
	// The issuer's own display name (OpenID4VCI 1.0 §12.2.4). Anyone can choose
	// it, so it never stands in for the issuer identity.
	IssuerName string `json:"issuer_name,omitempty"`
	// IssuerNames holds every translation of IssuerName.
	IssuerNames locale.Text `json:"issuer_names,omitempty"`
	// The processed Type Metadata of an SD-JWT VC with an HTTPS vct
	// (draft-ietf-oauth-sd-jwt-vc-19 §5).
	TypeMetadata *typemetadata.Metadata `json:"type_metadata,omitempty"`
	// Groups copies issued together with distinct binding keys. Rotating copies
	// reduces linking through repeated use of the same credential (EUDI ARF Annex 2
	// Topic 10 method C, ISSU_51-54). Empty for single issuance.
	BatchGroup string `json:"batch_group,omitempty"`
	// The private holder key for this copy. Empty means the wallet's holder key.
	BindingKeyPEM string `json:"binding_key,omitempty"`
	// Present a random copy among those with the lowest use count. After every copy
	// has been used, the batch cycles through them again (EUDI ARF method C, ISSU_52).
	Uses            int       `json:"uses,omitempty"`
	LastPresentedAt time.Time `json:"last_presented_at,omitempty"`
	// One record for each Delegate SD-JWT signed with the key of this copy.
	Delegations []DelegationRecord `json:"delegations,omitempty"`
	Disclosures []sdjwt.Disclosure `json:"-"`
	// Parsed issuance time, cached for sorting.
	issuedAt   time.Time
	NameSpaces map[string][]mdoc.IssuerSignedItem `json:"-"`
}

func (w *Wallet) batchSigningKey(cred StoredCredential) (*ecdsa.PrivateKey, error) {
	if cred.BindingKeyPEM == "" {
		return w.HolderKeyPair(), nil
	}
	key, err := decodeECPrivateKeyPEM(cred.BindingKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("decoding the binding key of credential %s: %w", cred.ID, err)
	}
	return key, nil
}

// CredentialRenewal preserves issuer context needed after the original issuance flow ends.
type CredentialRenewal struct {
	Issuer             string `json:"issuer"`
	TokenEndpoint      string `json:"token_endpoint"`
	CredentialEndpoint string `json:"credential_endpoint"`
	ConfigurationID    string `json:"credential_configuration_id,omitempty"`
	ClientID           string `json:"client_id,omitempty"`
	RefreshToken       string `json:"refresh_token"`
	UseDPoP            bool   `json:"use_dpop,omitempty"`
	// AuthorizationServer identifies the authorization server of the wallet
	// instance key (see clientKey).
	AuthorizationServer string `json:"authorization_server,omitempty"`
	// ReusePolicy is the issuer's reuse option followed by the wallet. It
	// decides when the wallet renews the credential (credentialNeedsRenewal).
	ReusePolicy *ReuseOption `json:"reuse_policy,omitempty"`
	// Refresh requests use the same client authentication as the original token
	// request.
	ClientAuth *ClientAuthentication `json:"client_auth,omitempty"`
}

const (
	ClientAuthAttestation   = "attestation"
	ClientAuthPrivateKeyJWT = "private_key_jwt"
)

// ClientAuthentication preserves the method and metadata needed for later token requests,
// including refresh.
type ClientAuthentication struct {
	Method string `json:"method"`
	// The authorization server identifier used as the proof or assertion audience.
	Audience string `json:"audience,omitempty"`
	// Fetch a new challenge for each request because a stored challenge may expire.
	ChallengeEndpoint string `json:"challenge_endpoint,omitempty"`
	// Preserve the ABCA draft chosen at issuance so refresh uses the same claim
	// structure. Zero uses the wallet's current version for older records.
	ABCADraft int `json:"abca_draft,omitempty"`
	// With dpop_combined, the DPoP proof also proves possession for the attestation.
	// Send only OAuth-Client-Attestation (ABCA draft-10 §5.2).
	CombinedPoP bool `json:"combined_pop,omitempty"`
	// PreferredStatusPeriod is the issuer's preferred_client_status_period in
	// seconds (CIR (EU) 2024/2979 Annex Ib LC_WIA-1).
	PreferredStatusPeriod int64 `json:"preferred_client_status_period,omitempty"`
	// LegacyClientID is where eudi-dev 2 stored the client ID. Loading moves it
	// to CredentialRenewal.ClientID.
	LegacyClientID string `json:"client_id,omitempty"`
}

func (c StoredCredential) CanRenew() bool {
	return c.Renewal != nil && c.Renewal.renewable()
}

func (r CredentialRenewal) renewable() bool {
	return r.RefreshToken != "" && r.TokenEndpoint != "" && r.CredentialEndpoint != ""
}

type LogEntry struct {
	Time    time.Time `json:"time"`
	Action  string    `json:"action"`
	Detail  string    `json:"detail"`
	Success bool      `json:"success"`
	// Severity is empty or "warning". A warning records a violation that did not
	// fail the action.
	Severity string         `json:"severity,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
	// The CLI and default log endpoint omit the additional payload used by the activity view.
	Payload *LogPayload `json:"payload,omitempty"`
	// FindingDetails is set on an entry about findings. Details["findings"]
	// keeps the texts for older clients. FindingSubject names what the
	// findings are about.
	FindingDetails []findings.Finding `json:"finding_details,omitempty"`
	FindingSubject findingSubject     `json:"finding_subject,omitempty"`
}

type LogPayload struct {
	Label     string `json:"label"`
	Body      any    `json:"body"`
	Encrypted bool   `json:"encrypted,omitempty"`
	Wire      any    `json:"wire,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

const severityWarning = "warning"

// New creates a CA and signing leaf to provide an x5c chain for testing.
func New(holderKey, issuerKey *ecdsa.PrivateKey, autoAccept bool) *Wallet {
	w := newWallet(holderKey, issuerKey, autoAccept)
	caKey, err := mock.GenerateKey()
	if err != nil {
		log.Printf("[Wallet] Warning: failed to generate CA key: %v", err)
		return w
	}

	caCert, err := mock.GenerateRootCACert(caKey)
	if err != nil {
		log.Printf("[Wallet] Warning: failed to generate CA cert: %v", err)
		return w
	}

	if err := w.SetCertificateAuthority(caKey, caCert); err != nil {
		log.Printf("[Wallet] Warning: failed to generate leaf cert: %v", err)
		return w
	}

	return w
}

// newWallet leaves the CA to the caller, such as the store that loads it.
func newWallet(holderKey, issuerKey *ecdsa.PrivateKey, autoAccept bool) *Wallet {
	return &Wallet{
		HolderKey:           holderKey,
		IssuerKey:           issuerKey,
		AutoAccept:          autoAccept,
		ConformanceSettings: ConformanceSettings{ValidationMode: ValidationModeDebug, VCIVersion: VCIVersion10, KeyAttestationProofKey: ProofKeyKID},
		runtime:             consent.NewRuntime(),
	}
}

// SetCertificateAuthority replaces the CA and certificate chain. The issuer key
// stays.
func (w *Wallet) SetCertificateAuthority(caKey *ecdsa.PrivateKey, caCert *x509.Certificate) error {
	return w.setCertificateAuthority(caKey, caCert, false)
}

func (w *Wallet) setCertificateAuthority(caKey *ecdsa.PrivateKey, caCert *x509.Certificate, renew bool) error {
	if w == nil || w.IssuerKey == nil || caKey == nil || caCert == nil {
		return fmt.Errorf("wallet CA configuration requires issuer key, CA key, and CA certificate")
	}
	opts := mock.LeafCertOptions{}
	opts.DNSNames, opts.IPAddresses, opts.URIs = provider.IssuerSubjectAltNames(w.IssuerURL)
	leafCert, err := w.providerKeys().Certificate(caKey, caCert, &w.IssuerKey.PublicKey, opts, renew)
	if err != nil {
		return fmt.Errorf("generating issuer leaf certificate: %w", err)
	}
	// Slice header writes are not atomic. Without the lock a reader could see the
	// pointer of one chain and the length of another.
	w.mu.Lock()
	defer w.mu.Unlock()
	w.CAKey = caKey
	w.CertChain = []*x509.Certificate{leafCert, caCert}
	// The outbound client trusts the CA. The next request builds it anew.
	w.outboundHTTP = nil
	return nil
}

// certificateAuthority returns the CA key and the signing chain, leaf first.
// A reload and a renewal replace both.
func (w *Wallet) certificateAuthority() (*ecdsa.PrivateKey, []*x509.Certificate) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.CAKey, slices.Clone(w.CertChain)
}

// caCertificate is the last certificate of the signing chain, or nil.
func caCertificate(chain []*x509.Certificate) *x509.Certificate {
	if len(chain) < 2 {
		return nil
	}
	return chain[len(chain)-1]
}

// RefreshSigningCertificate issues a new leaf. It keeps the CA and issuer key so
// published trust material stays valid.
func (w *Wallet) RefreshSigningCertificate() error {
	if w == nil {
		return nil
	}
	caKey, chain := w.certificateAuthority()
	if caKey == nil || len(chain) < 2 {
		return nil
	}
	return w.setCertificateAuthority(caKey, caCertificate(chain), true)
}

// SigningCertificateExpiry returns the zero time when no chain exists.
func (w *Wallet) SigningCertificateExpiry() time.Time {
	if w == nil {
		return time.Time{}
	}
	_, chain := w.certificateAuthority()
	if len(chain) == 0 || chain[0] == nil {
		return time.Time{}
	}
	return chain[0].NotAfter
}

func (w *Wallet) RefreshSigningCertificateIfExpiring(now time.Time) (bool, error) {
	expiry := w.SigningCertificateExpiry()
	if expiry.IsZero() || now.Add(provider.RenewBefore).Before(expiry) {
		return false, nil
	}
	if err := w.RefreshSigningCertificate(); err != nil {
		return false, err
	}
	return true, nil
}

// GenerateDefaultCredentials merges claimOverrides with PID template claims. vct selects
// the PID templates of that type, and an empty vct uses the EUDI PID. A type without
// templates uses the EUDI claim set under that type.
func (w *Wallet) GenerateDefaultCredentials(claimOverrides map[string]any, vct string) error {
	return w.generateDefaultCredentials(claimOverrides, vct, true)
}

// dropExisting replaces existing defaults of the same type. Baseline generation
// passes false because it removes its protected credentials itself.
func (w *Wallet) generateDefaultCredentials(claimOverrides map[string]any, vct string, dropExisting bool) error {
	sdName, mdocName, _ := credtemplate.PIDTemplateNames(vct, w.Templates)
	sdTpl, err := credtemplate.Load(sdName, w.Templates)
	if err != nil {
		return fmt.Errorf("loading %s template: %w", sdName, err)
	}
	mdocTpl, err := credtemplate.Load(mdocName, w.Templates)
	if err != nil {
		return fmt.Errorf("loading %s template: %w", mdocName, err)
	}
	vct = jsonutil.FirstNonEmpty(vct, sdTpl.VCT, mock.DefaultPIDVCT)
	mdocDocType := jsonutil.FirstNonEmpty(mdocTpl.DocType, mock.PIDNamespace)
	mdocNamespace := jsonutil.FirstNonEmpty(mdocTpl.Namespace, mdocDocType)
	log.Printf("[Wallet] Generating default PID credentials: vct=%s overrides=%d", vct, len(claimOverrides))

	// A protected default stays and is not generated again.
	var keptSD, keptMDoc bool
	if dropExisting {
		mdocNamespaces := mock.SplitClaimsByNamespace(credtemplate.MergeClaims(mdocTpl.Claims, claimOverrides), mdocNamespace)
		keptSD = w.removeByType(credtype.FormatSDJWT, vct) > 0
		keptMDoc = w.removeMDocsByNamespace(mdocDocType, namespaceNames(mdocNamespaces)) > 0
		if keptSD || keptMDoc {
			log.Printf("[Wallet] Keeping protected PID credentials: sdjwt=%t mdoc=%t", keptSD, keptMDoc)
		}
	}
	if !keptSD {
		if _, err := w.IssueCredential(IssueOptions{Template: sdName, Format: "sdjwt", VCT: vct, Claims: claimOverrides}); err != nil {
			return fmt.Errorf("issuing the SD-JWT PID: %w", err)
		}
	}
	if !keptMDoc {
		if _, err := w.IssueCredential(IssueOptions{Template: mdocName, Format: "mdoc", Claims: claimOverrides}); err != nil {
			return fmt.Errorf("issuing the mdoc PID: %w", err)
		}
	}
	return nil
}

// Protected credentials stay. Returns how many were kept.
func (w *Wallet) removeByType(format, vct string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	var keptProtected int
	filtered := w.Credentials[:0]
	for _, c := range w.Credentials {
		if c.Format == format && (vct == "" || c.VCT == vct) {
			if !c.Protected {
				continue
			}
			keptProtected++
		}
		filtered = append(filtered, c)
	}
	w.Credentials = filtered
	return keptProtected
}

// German and EUDI PIDs share a doctype and differ in namespaces. Matching both
// keeps one PID when the other is regenerated. Protected credentials stay.
func (w *Wallet) removeMDocsByNamespace(docType string, namespaces []string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	wanted := namespaceKey(namespaces)
	var keptProtected int
	filtered := w.Credentials[:0]
	for _, c := range w.Credentials {
		if c.Format == credtype.FormatMDOC && c.DocType == docType && namespaceKey(credentialNamespaces(c)) == wanted {
			if !c.Protected {
				continue
			}
			keptProtected++
		}
		filtered = append(filtered, c)
	}
	w.Credentials = filtered
	return keptProtected
}

// NameSpaces comes first because claim keys in older wallet files may lack the
// namespace prefix.
func credentialNamespaces(c StoredCredential) []string {
	if len(c.NameSpaces) > 0 {
		names := make([]string, 0, len(c.NameSpaces))
		for ns := range c.NameSpaces {
			names = append(names, ns)
		}
		return names
	}
	seen := make(map[string]bool)
	var names []string
	for key := range c.Claims {
		ns, _, found := strings.Cut(key, ":")
		if !found || seen[ns] {
			continue
		}
		seen[ns] = true
		names = append(names, ns)
	}
	return names
}

func namespaceNames(claims map[string]map[string]any) []string {
	names := make([]string, 0, len(claims))
	for ns := range claims {
		names = append(names, ns)
	}
	return names
}

// Namespace order must not affect identity.
func namespaceKey(namespaces []string) string {
	sorted := append([]string(nil), namespaces...)
	sort.Strings(sorted)
	return strings.Join(sorted, "\x00")
}

func (w *Wallet) removeProtected() {
	w.mu.Lock()
	defer w.mu.Unlock()
	kept := w.Credentials[:0]
	for _, c := range w.Credentials {
		if !c.Protected {
			kept = append(kept, c)
		}
	}
	w.Credentials = kept
}

func (w *Wallet) ClearCredentials() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.deleteCredentialsLocked(func(c StoredCredential) bool { return !c.Protected })
}

// deleteCredentialsLocked removes the credentials selected by drop, together
// with their entries on the wallet's own status list. The caller holds w.mu.
func (w *Wallet) deleteCredentialsLocked(drop func(StoredCredential) bool) int {
	before := len(w.Credentials)
	w.Credentials = slices.DeleteFunc(w.Credentials, func(c StoredCredential) bool {
		if !drop(c) {
			return false
		}
		delete(w.StatusEntries, c.ID)
		return true
	})
	return before - len(w.Credentials)
}

// RemoveCredential refuses to remove a protected credential.
func (w *Wallet) RemoveCredential(id string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	full := w.resolveIDLocked(id)
	// The UI treats a batch as one credential, so deleting it removes every copy.
	group := ""
	for _, c := range w.Credentials {
		if c.ID == full {
			if c.Protected {
				return false
			}
			group = c.BatchGroup
			break
		}
	}
	// One protected copy protects the whole batch.
	if group != "" {
		for _, c := range w.Credentials {
			if c.BatchGroup == group && c.Protected {
				return false
			}
		}
	}
	return w.deleteCredentialsLocked(func(c StoredCredential) bool {
		return c.ID == full || (group != "" && c.BatchGroup == group)
	}) > 0
}

// renameCredential moves a credential and its status entry to a new ID. It runs
// before the credential is first saved.
func (w *Wallet) renameCredential(oldID, newID string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range w.Credentials {
		if w.Credentials[i].ID == oldID {
			w.Credentials[i].ID = newID
		}
	}
	if entry, ok := w.StatusEntries[oldID]; ok {
		delete(w.StatusEntries, oldID)
		w.StatusEntries[newID] = entry
	}
}

func (w *Wallet) IsProtected(id string) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	full := w.resolveIDLocked(id)
	for _, c := range w.Credentials {
		if c.ID == full {
			return c.Protected
		}
	}
	return false
}

// baselinePIDTypes lists the types of the predefined SD-JWT templates marked
// baseline, the country-independent PID first. A user template that replaces
// one of them gives the type. Without the predefined templates, the baseline
// is the PID of the operator's own templates.
func (w *Wallet) baselinePIDTypes() []string {
	var types []string
	if w.Templates.WithoutPredefined {
		return []string{credtype.PIDVCT}
	}
	for _, predefined := range credtemplate.PredefinedTemplates() {
		if format, _ := credtemplate.NormalizeFormat(predefined.Format); !predefined.Baseline || format != "sdjwt" {
			continue
		}
		t, err := credtemplate.Load(predefined.Name, w.Templates)
		if err != nil {
			log.Printf("[Wallet] WARNING: skipping the template %s in the baseline: %v", predefined.Name, err)
			continue
		}
		if !slices.Contains(types, t.VCT) {
			types = append(types, t.VCT)
		}
	}
	slices.SortStableFunc(types, func(a, b string) int {
		switch {
		case a == b:
			return 0
		case a == credtype.PIDVCT:
			return -1
		case b == credtype.PIDVCT:
			return 1
		}
		return 0
	})
	return types
}

// GenerateProtectedDefaults marks the newly generated defaults as protected.
func (w *Wallet) GenerateProtectedDefaults() error {
	// A stored baseline can hold types that are no longer baseline.
	w.removeProtected()

	existing := make(map[string]bool)
	for _, c := range w.GetCredentials() {
		existing[c.ID] = true
	}
	for _, vct := range w.baselinePIDTypes() {
		if err := w.generateDefaultCredentials(nil, vct, false); err != nil {
			return err
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range w.Credentials {
		if !existing[w.Credentials[i].ID] {
			w.Credentials[i].Protected = true
		}
	}
	return nil
}

func (w *Wallet) RegisterIssuedAttestation(spec provider.IssuedAttestationSpec) error {
	_, err := w.EnsureIssuedAttestation(spec)
	return err
}

// EnsureIssuedAttestation registers the attestation type and reports whether
// the wallet changed.
func (w *Wallet) EnsureIssuedAttestation(spec provider.IssuedAttestationSpec) (bool, error) {
	normalized, err := provider.NormalizeIssuedAttestationSpec(spec, "")
	if err != nil {
		return false, err
	}
	key := normalized.Format + "|" + normalized.VCT + "|" + normalized.DocType

	w.mu.Lock()
	defer w.mu.Unlock()
	for i, existing := range w.IssuedAttestations {
		existingKey := existing.Format + "|" + existing.VCT + "|" + existing.DocType
		if existingKey == key {
			if reflect.DeepEqual(existing, normalized) {
				return false, nil
			}
			w.IssuedAttestations[i] = normalized
			return true, nil
		}
	}
	if limit := w.capacity.IssuedAttestations; limit > 0 && len(w.IssuedAttestations) >= limit {
		return false, visitorLimit("the public demo issues at most %d credential types between resets", limit)
	}
	w.IssuedAttestations = append(w.IssuedAttestations, normalized)
	w.IssuedAttestations = provider.DedupeIssuedAttestations(w.IssuedAttestations)
	return true, nil
}

func (w *Wallet) GetCredentials() []StoredCredential {
	w.mu.RLock()
	defer w.mu.RUnlock()
	out := make([]StoredCredential, len(w.Credentials))
	copy(out, w.Credentials)
	return out
}

// SetConformance replaces the conformance settings. The TLS override stays,
// because the outbound HTTP settings set it.
func (w *Wallet) SetConformance(c ConformanceSettings) {
	w.mu.Lock()
	defer w.mu.Unlock()
	c.TLSVerify = w.TLSVerify
	w.ConformanceSettings = c
}

// restoreConformance replaces every setting, the TLS override included.
func (w *Wallet) restoreConformance(c ConformanceSettings) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ConformanceSettings = c
}

// ConformanceDocument reports the settings applied by every flow.
func (w *Wallet) ConformanceDocument() ConformanceDocument {
	w.mu.RLock()
	defer w.mu.RUnlock()
	doc := ConformanceDocument{ConformanceSettings: w.ConformanceSettings, TLSVerification: w.tlsVerificationLocked()}
	if doc.VCIVersion == "" {
		doc.VCIVersion = VCIVersion10
	}
	if doc.KeyAttestationProofKey == "" {
		doc.KeyAttestationProofKey = ProofKeyKID
	}
	return doc
}

// SetPreferredFormat sets the preferred presentation format for when several
// formats match. The empty string means no preference.
func (w *Wallet) SetPreferredFormat(format string) error {
	switch format {
	case "", credtype.FormatSDJWT, credtype.FormatMDOC, credtype.FormatJWTVC:
	default:
		return fmt.Errorf("unknown credential format %q, want %s, %s or %s", format, credtype.FormatSDJWT, credtype.FormatMDOC, credtype.FormatJWTVC)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.PreferredFormat = format
	return nil
}

func (w *Wallet) SetAutoAccept(enabled bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.AutoAccept = enabled
}

// Conformance returns the current settings. A flow reads them once, so a
// change in the middle of the flow doesn't mix two settings.
func (w *Wallet) Conformance() ConformanceSettings {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.ConformanceSettings
}

// AutoAcceptSetting takes the lock because PUT /api/config/auto-accept
// changes the setting at runtime.
func (w *Wallet) AutoAcceptSetting() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.AutoAccept
}

// Mode takes the lock because the mode can change at runtime.
func (w *Wallet) Mode() ValidationMode {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.ValidationMode
}

// VCIFeatureVersion returns 1.0 when no version is set.
func (w *Wallet) VCIFeatureVersion() VCIVersion {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.VCIVersion == "" {
		return VCIVersion10
	}
	return w.VCIVersion
}

// HolderKeyPair takes the lock because a concurrent reload can replace the key.
func (w *Wallet) HolderKeyPair() *ecdsa.PrivateKey {
	if w == nil {
		return nil
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.HolderKey
}

// HAIPChecks reports whether --haip is on.
func (w *Wallet) HAIPChecks() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.RequireHAIP
}

// ARFChecks reports whether --arf is on.
func (w *Wallet) ARFChecks() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.RequireARF
}

// KeyAttestationLevelSetting takes the lock because the level can change during a
// flow.
func (w *Wallet) KeyAttestationLevelSetting() string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.KeyAttestationLevel
}

// Caller must hold w.mu. An exact ID wins over a prefix match. A missing or
// ambiguous prefix returns "".
func (w *Wallet) resolveIDLocked(idOrPrefix string) string {
	if idOrPrefix == "" {
		return ""
	}
	var prefixMatch string
	prefixCount := 0
	for _, c := range w.Credentials {
		if c.ID == idOrPrefix {
			return c.ID
		}
		if strings.HasPrefix(c.ID, idOrPrefix) {
			prefixMatch = c.ID
			prefixCount++
		}
	}
	if prefixCount == 1 {
		return prefixMatch
	}
	return ""
}

func (w *Wallet) GetCredential(id string) (StoredCredential, bool) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	full := w.resolveIDLocked(id)
	for _, c := range w.Credentials {
		if c.ID == full {
			return c, true
		}
	}
	return StoredCredential{}, false
}

func (w *Wallet) SetLogSink(fn func(LogEntry)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.logSink = fn
}

func (w *Wallet) AddLog(action, detail string, success bool) {
	w.AddLogDetails(action, detail, success, nil)
}

func (w *Wallet) AddLogDetails(action, detail string, success bool, details map[string]any) {
	w.AddLogPayload(action, detail, success, details, nil)
}

func (w *Wallet) AddLogPayload(action, detail string, success bool, details map[string]any, payload *LogPayload) {
	w.appendLogEntry(LogEntry{
		Time:    time.Now(),
		Action:  action,
		Detail:  detail,
		Success: success,
		Details: cloneLogDetails(details),
		Payload: payload,
	})
}

// AddWarning logs a successful action with a warning severity.
func (w *Wallet) AddWarning(action, detail string, details map[string]any) {
	w.appendLogEntry(LogEntry{
		Time:     time.Now(),
		Action:   action,
		Detail:   detail,
		Success:  true,
		Severity: severityWarning,
		Details:  cloneLogDetails(details),
	})
}

// warnFindings writes one warning entry for the findings in list.
func (w *Wallet) warnFindings(action, event string, subject findingSubject, summary string, list findings.List, details map[string]any) {
	if len(list) == 0 {
		return
	}
	entry := findingsLogEntry(action, event, subject, summary, list, details)
	entry.Success, entry.Severity = true, severityWarning
	w.appendLogEntry(entry)
}

// findingSubject is what findings are about, such as the request. The
// activity log names it in the title of a row of findings.
type findingSubject string

const (
	subjectRequest          findingSubject = "Request"
	subjectPresentation     findingSubject = "Presentation"
	subjectVerifierResponse findingSubject = "Verifier response"
	subjectIssuer           findingSubject = "Issuer"
	subjectOffer            findingSubject = "Credential offer"
	subjectCredential       findingSubject = "Credential"
	subjectStatusList       findingSubject = "Status list"
)

// warnFinding writes one warning entry for a single finding.
func (w *Wallet) warnFinding(action, event string, subject findingSubject, finding findings.Finding, details map[string]any) {
	w.warnFindings(action, event, subject, "", findings.List{finding}, details)
}

// reportRefusal records a refused flow: one failed log entry and the error
// for the owner's browser. message is the title of the error. A refusal on
// findings logs summary, with the findings in the details.
func (w *Wallet) reportRefusal(action, event, owner, message string, subject findingSubject, summary string, err error) {
	list := findings.Of(err)
	if len(list) > 0 {
		w.appendLogEntry(findingsLogEntry(action, event, subject, summary, list, nil))
	} else {
		w.addProtocolLog(action, event, err.Error(), false, map[string]any{"error": err.Error()})
	}
	w.Consents().NotifyError(consent.Error{Owner: owner, Message: message, Detail: err.Error(), Findings: list})
}

// findingsLogEntry is the log entry of findings. Its detail line is the
// finding when there is one and the summary when there are several.
func findingsLogEntry(action, event string, subject findingSubject, summary string, list findings.List, details map[string]any) LogEntry {
	details = protocolLogDetails(event, details)
	details["findings"] = list.Texts()
	detail := list[0].String()
	if len(list) > 1 {
		detail = fmt.Sprintf("%s (%d findings, see details)", summary, len(list))
	}
	return LogEntry{
		Time: time.Now(), Action: action, Detail: detail, Details: details,
		FindingDetails: list.Details(), FindingSubject: subject,
	}
}

// deviation is a failed check of the other party. Strict mode refuses the
// flow with refusal, or with detail when refusal is nil. Debug mode records
// a warning and goes on. A deviation with findings sets summary and findings
// instead of detail and refusal. A deviation with one cited finding sets
// finding instead of detail.
type deviation struct {
	action, event, detail string
	details               map[string]any
	refusal               error
	summary               string
	findings              findings.List
	finding               findings.Finding
	subject               findingSubject
}

func (w *Wallet) reportDeviation(d deviation) error {
	var entry LogEntry
	switch {
	case len(d.findings) > 0:
		entry = findingsLogEntry(d.action, d.event, d.subject, d.summary, d.findings, d.details)
	case d.finding.Text != "":
		entry = findingsLogEntry(d.action, d.event, d.subject, "", findings.List{d.finding}, d.details)
	default:
		entry = LogEntry{Time: time.Now(), Action: d.action, Detail: d.detail, Details: protocolLogDetails(d.event, d.details)}
	}
	if w.Mode() == ValidationModeStrict {
		w.appendLogEntry(entry)
		switch {
		case len(d.findings) > 0:
			return &findings.Error{Summary: d.summary, Findings: d.findings}
		case d.refusal != nil:
			return d.refusal
		}
		return errors.New(entry.Detail)
	}
	entry.Success, entry.Severity = true, severityWarning
	w.appendLogEntry(entry)
	log.Printf("[Wallet] WARNING: %s", entry.Detail)
	return nil
}

// The log is bounded because every reload reads it. logTrimSlack lets the log
// grow a little so trimming copies once per batch of entries. An entry is
// bounded too, because remote parties control the recorded bodies.
const (
	maxLogEntries    = 1000
	logTrimSlack     = 256
	maxLogEntryBytes = 256 << 10
)

// restoreLogEntries adds missing entries to the log, in time order.
func (w *Wallet) restoreLogEntries(entries []LogEntry) {
	if len(entries) == 0 {
		return
	}
	type key struct {
		at             int64
		action, detail string
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	present := make(map[key]bool, len(w.Log))
	for _, l := range w.Log {
		present[key{l.Time.UnixNano(), l.Action, l.Detail}] = true
	}
	restored := false
	for _, e := range entries {
		if !present[key{e.Time.UnixNano(), e.Action, e.Detail}] {
			w.Log = append(w.Log, e)
			restored = true
		}
	}
	if restored {
		slices.SortStableFunc(w.Log, func(a, b LogEntry) int { return a.Time.Compare(b.Time) })
		if len(w.Log) > maxLogEntries {
			w.Log = slices.Clone(w.Log[len(w.Log)-maxLogEntries:])
		}
	}
}

func (w *Wallet) appendLogEntry(entry LogEntry) {
	entry = boundedLogEntry(entry)
	w.mu.Lock()
	w.Log = append(w.Log, entry)
	if len(w.Log) >= maxLogEntries+logTrimSlack {
		// A fresh slice lets the trimmed entries be garbage collected.
		trimmed := make([]LogEntry, maxLogEntries)
		copy(trimmed, w.Log[len(w.Log)-maxLogEntries:])
		w.Log = trimmed
	}
	sink := w.logSink
	w.mu.Unlock()
	if sink != nil {
		sink(entry)
	}
}

// boundedLogEntry truncates the detail and the payload of an entry larger
// than maxLogEntryBytes. The truncated values say how long they were. The body
// is kept whole if the entry then fits. A token in it can then open in the
// decoder.
func boundedLogEntry(entry LogEntry) LogEntry {
	if logEntrySize(entry) <= maxLogEntryBytes {
		return entry
	}
	limit := maxLogEntryBytes / 4
	detail, _ := truncatedLogValue(entry.Detail, limit)
	entry.Detail = detail.(string)
	if entry.Payload == nil {
		return entry
	}
	payload := *entry.Payload
	payload.Wire, _ = truncatedLogValue(payload.Wire, limit)
	entry.Payload = &payload
	if logEntrySize(entry) > maxLogEntryBytes {
		payload.Body, payload.Truncated = truncatedLogValue(payload.Body, limit)
	}
	return entry
}

func logEntrySize(entry LogEntry) int {
	raw, err := json.Marshal(entry)
	if err != nil {
		return math.MaxInt
	}
	return len(raw)
}

func truncatedLogValue(value any, limit int) (any, bool) {
	text, ok := value.(string)
	if !ok {
		if value == nil {
			return nil, false
		}
		raw, err := json.Marshal(value)
		if err != nil || len(raw) <= limit {
			return value, false
		}
		text = string(raw)
	}
	if len(text) <= limit {
		return value, false
	}
	return fmt.Sprintf("%s… (truncated, %d bytes)", strings.ToValidUTF8(text[:limit], ""), len(text)), true
}

func cloneLogDetails(details map[string]any) map[string]any {
	if len(details) == 0 {
		return nil
	}
	out := make(map[string]any, len(details))
	for key, value := range details {
		out[key] = value
	}
	return out
}

func (w *Wallet) ClearLog() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.Log = nil
}

func (w *Wallet) GetLog() []LogEntry {
	w.mu.RLock()
	defer w.mu.RUnlock()
	out := make([]LogEntry, len(w.Log))
	copy(out, w.Log)
	return out
}

func credentialLabel(c StoredCredential) string {
	if c.VCT != "" {
		return c.VCT
	}
	if c.DocType != "" {
		return c.DocType
	}
	return c.ID
}

func userClaimCount(claims map[string]any) int {
	n := 0
	for key := range claims {
		if !sdjwt.IsProtocolClaim(key) {
			n++
		}
	}
	return n
}

func CredentialSummary(c StoredCredential) map[string]any {
	summary := map[string]any{
		"id":          c.ID,
		"format":      c.Format,
		"claims":      c.Claims,
		"claim_count": userClaimCount(c.Claims),
		"raw":         c.Raw,
	}
	if c.VCT != "" {
		summary["vct"] = c.VCT
	}
	if c.DocType != "" {
		summary["doctype"] = c.DocType
	}
	if c.Protected {
		summary["protected"] = true
	}
	// The UI shows a batch as one credential.
	if c.BatchGroup != "" {
		summary["batch"] = true
	}
	if disp := displayForListing(c); disp != nil {
		summary["display"] = disp
	}
	notBefore, expiry := CredentialValidity(c)
	if !notBefore.IsZero() {
		summary["valid_from"] = notBefore.UTC().Format(time.RFC3339)
	}
	if !expiry.IsZero() {
		summary["expires_at"] = expiry.UTC().Format(time.RFC3339)
	}
	if issued := CredentialIssuedAt(c); !issued.IsZero() {
		summary["issued_at"] = issued.UTC().Format(time.RFC3339)
	}
	if issuer := credentialIssuerIdentity(c); issuer != nil {
		summary["issuer"] = issuer
	}
	addStringDetail(summary, "issuer_name", c.IssuerName)
	if len(c.IssuerNames) > 0 {
		summary["issuer_names"] = c.IssuerNames
	}
	if signature := credentialSignatureState(c); signature != nil {
		summary["signature"] = signature
	}
	// Listings may be printed or logged, so they never carry the refresh token.
	if c.CanRenew() {
		summary["can_renew"] = true
	}
	// Set when the issuer key is a DID. The signature then stays unchecked.
	if did := credentialIssuerDID(c.Raw); did != "" {
		summary["issuer_key_did"] = did
	}
	return summary
}

// ListedCredentials lists each batch once.
func (w *Wallet) ListedCredentials() []StoredCredential {
	creds := w.GetCredentials()
	out := make([]StoredCredential, 0, len(creds))
	seen := make(map[string]bool)
	for _, c := range creds {
		if c.BatchGroup == "" {
			out = append(out, c)
			continue
		}
		if seen[c.BatchGroup] {
			continue
		}
		seen[c.BatchGroup] = true
		out = append(out, batchRepresentative(creds, c))
	}
	return out
}

// The first copy of a batch in the store represents it. A batch is stored
// with its primary first, and a renewal keeps the primary in place, so the
// listed ID stays stable while other copies rotate.
func batchRepresentative(creds []StoredCredential, member StoredCredential) StoredCredential {
	for _, c := range creds {
		if c.BatchGroup == member.BatchGroup {
			return c
		}
	}
	return member
}

// CredentialsListingWindow omits raw credentials and claims to keep UI refreshes
// small.
func (w *Wallet) CredentialsListingWindow(offset, limit int) []map[string]any {
	summaries := w.listedSummaries(offset, limit)
	for _, s := range summaries {
		TrimCredentialListing(s)
	}
	return summaries
}

// TrimCredentialListing removes raw credentials and claims from a summary.
func TrimCredentialListing(summary map[string]any) {
	delete(summary, "raw")
	delete(summary, "claims")
}

func (w *Wallet) listedSummaries(offset, limit int) []map[string]any {
	creds := w.ListedCredentials()
	SortCredentialsNewestFirst(creds)
	if offset > len(creds) {
		offset = len(creds)
	}
	creds = creds[offset:]
	if limit > 0 && limit < len(creds) {
		creds = creds[:limit]
	}
	summaries := make([]map[string]any, len(creds))
	for i, c := range creds {
		summaries[i] = w.CredentialSummaryWithBatch(c)
	}
	return summaries
}

func (w *Wallet) BatchGroupSize(group string) int {
	if group == "" {
		return 0
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	n := 0
	for _, c := range w.Credentials {
		if c.BatchGroup == group {
			n++
		}
	}
	return n
}

// PutCredential replaces a credential with the same ID.
func (w *Wallet) PutCredential(cred StoredCredential) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range w.Credentials {
		if w.Credentials[i].ID == cred.ID {
			w.Credentials[i] = cred
			return
		}
	}
	w.makeCredentialRoomLocked()
	w.Credentials = append(w.Credentials, cred)
}

// Capacity bounds a wallet that visitors share, such as a public demo. Zero
// means no bound. Credentials and deferred issuances make room by dropping
// the oldest entry, so a flood doesn't lock out other visitors. Issued
// credential types and visitor templates are refused when full, because the
// wallet publishes them to every visitor. TrustSettings bounds the added
// providers and lists.
type Capacity struct {
	Credentials, Deferred, IssuedAttestations, Templates, TransactionTemplates int
	// RelyingParties bounds the registrar. A full registrar refuses a new
	// registration.
	RelyingParties int
	// CredentialBytes bounds the raw size of one stored credential. A larger
	// credential is refused.
	CredentialBytes int
}

func (w *Wallet) SetCapacity(c Capacity) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.capacity = c
}

// OverrideURLs serves this process under other base and issuer URLs. A save
// keeps the stored URLs. They belong to the wallet server (ADR-0019). One-shot
// commands use it for their own server.
func (w *Wallet) OverrideURLs(baseURL, issuerURL string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.storedURLs == nil {
		w.storedURLs = &[2]string{w.BaseURL, w.IssuerURL}
	}
	w.BaseURL, w.IssuerURL = baseURL, issuerURL
}

// savedURLsLocked returns the base and issuer URL written by a save. The
// caller holds w.mu.
func (w *Wallet) savedURLsLocked() (baseURL, issuerURL string) {
	if w.storedURLs != nil {
		return w.storedURLs[0], w.storedURLs[1]
	}
	return w.BaseURL, w.IssuerURL
}

// VisitorRules restrict what visitors of a shared wallet can store. Every
// visitor sees what the others store.
type VisitorRules struct {
	// VisitorTemplates marks every template saved through the wallet as a
	// visitor template. Visitors can change only those. The operator's
	// templates, the built-in ones included, stay fixed.
	VisitorTemplates bool
	// EmbeddedImagesOnly stores every card image as a data URI, also in
	// visitor templates. Linked images are fetched once and stored, so no
	// card loads an image from elsewhere.
	EmbeddedImagesOnly bool
	// OwnSigningKeys refuses a signing key override. Every credential issued
	// by the wallet then refers to one of its own providers.
	OwnSigningKeys bool
}

func (w *Wallet) SetVisitorRules(r VisitorRules) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.visitors = r
}

func (w *Wallet) visitorRules() VisitorRules {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.visitors
}

// TemplateFixed reports whether visitors can't change the template.
func (w *Wallet) TemplateFixed(tpl credtemplate.Template) bool {
	return w.visitorRules().VisitorTemplates && !tpl.Visitor
}

// templateNameFixed reports whether a stored or built-in template of that
// name is fixed.
func (w *Wallet) templateNameFixed(name string) bool {
	if !w.visitorRules().VisitorTemplates {
		return false
	}
	tpl, err := credtemplate.Load(strings.TrimSpace(name), w.Templates)
	return err == nil && w.TemplateFixed(*tpl)
}

// VisitorLimitError reports a change refused by the capacity or the visitor
// rules of a shared wallet.
type VisitorLimitError struct{ reason string }

func (e *VisitorLimitError) Error() string { return e.reason }

func visitorLimit(format string, args ...any) error {
	return &VisitorLimitError{reason: fmt.Sprintf(format, args...)}
}

// checkTemplateSave applies the visitor rules and the template capacity to a
// template about to be saved.
func (w *Wallet) checkTemplateSave(tpl credtemplate.Template) error {
	name := strings.TrimSpace(tpl.Name)
	if w.templateNameFixed(name) {
		return visitorLimit("%q is a predefined template, and the public demo can't change it. Save your version under another name", name)
	}
	w.mu.RLock()
	limit := w.capacity.Templates
	w.mu.RUnlock()
	if limit <= 0 {
		return nil
	}
	templates, err := credtemplate.List(w.Templates)
	if err != nil {
		return err
	}
	own := 0
	for _, existing := range templates {
		if existing.Visitor && existing.Name != name {
			own++
		}
	}
	if own >= limit {
		return visitorLimit("the public demo holds at most %d templates. Delete one first", limit)
	}
	return nil
}

// DeleteTemplate removes a stored template. Deleting an override restores the
// bundled template.
func (w *Wallet) DeleteTemplate(name string) error {
	if w.templateNameFixed(name) {
		return visitorLimit("%q is a predefined template, and the public demo can't delete it", name)
	}
	return credtemplate.Delete(w.Templates, name)
}

// transactionTemplateLocation is the location of the transaction templates.
// It has the delegation template while Delegate SD-JWT is on.
func (w *Wallet) transactionTemplateLocation() txtemplate.Location {
	loc := w.TransactionTemplates
	loc.Delegation = w.Conformance().Delegates()
	return loc
}

// TransactionTemplateFixed reports whether visitors can't change the
// transaction template.
func (w *Wallet) TransactionTemplateFixed(tpl txtemplate.Template) bool {
	return w.visitorRules().VisitorTemplates && !tpl.Visitor
}

func (w *Wallet) transactionTemplateNameFixed(name string) bool {
	if !w.visitorRules().VisitorTemplates {
		return false
	}
	tpl, err := txtemplate.Load(w.transactionTemplateLocation(), name)
	return err == nil && w.TransactionTemplateFixed(tpl)
}

// SaveTransactionTemplate applies the visitor rules and the capacity, then
// stores the template.
func (w *Wallet) SaveTransactionTemplate(tpl txtemplate.Template) error {
	if w.transactionTemplateNameFixed(tpl.Name) {
		return visitorLimit("%q is a predefined transaction template, and the public demo can't change it. Save your version under another name", tpl.Name)
	}
	w.mu.RLock()
	limit := w.capacity.TransactionTemplates
	w.mu.RUnlock()
	if limit > 0 {
		templates, err := txtemplate.List(w.transactionTemplateLocation())
		if err != nil {
			return err
		}
		own := 0
		for _, existing := range templates {
			if existing.Visitor && existing.Name != tpl.Name {
				own++
			}
		}
		if own >= limit {
			return visitorLimit("the public demo holds at most %d transaction templates. Delete one first", limit)
		}
	}
	tpl.Visitor = w.visitorRules().VisitorTemplates
	return txtemplate.Save(w.transactionTemplateLocation(), tpl)
}

// DeleteTransactionTemplate removes a stored transaction template. Deleting
// an override restores the predefined template.
func (w *Wallet) DeleteTransactionTemplate(name string) error {
	if w.transactionTemplateNameFixed(name) {
		return visitorLimit("%q is a predefined transaction template, and the public demo can't delete it", name)
	}
	return txtemplate.Delete(w.transactionTemplateLocation(), name)
}

// makeCredentialRoomLocked removes the oldest credentials that aren't
// protected until one more fits.
func (w *Wallet) makeCredentialRoomLocked() {
	if w.capacity.Credentials <= 0 {
		return
	}
	for len(w.Credentials) >= w.capacity.Credentials {
		i := slices.IndexFunc(w.Credentials, func(c StoredCredential) bool { return !c.Protected })
		if i < 0 {
			return
		}
		oldest := w.Credentials[i]
		w.moveDelegationsLocked(oldest)
		w.deleteCredentialsLocked(func(c StoredCredential) bool { return c.ID == oldest.ID })
	}
}
