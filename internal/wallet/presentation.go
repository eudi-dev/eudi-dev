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

package wallet

import (
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/eudi-dev/eudi-dev/v3/internal/consent"
	"github.com/eudi-dev/eudi-dev/v3/internal/credtype"
	"github.com/eudi-dev/eudi-dev/v3/internal/dcql"
	"github.com/eudi-dev/eudi-dev/v3/internal/findings"
	"github.com/eudi-dev/eudi-dev/v3/internal/format"
	"github.com/eudi-dev/eudi-dev/v3/internal/jws"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vc"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vp"
	"github.com/eudi-dev/eudi-dev/v3/pkg/sdjwt"
	"github.com/eudi-dev/eudi-dev/v3/pkg/sdjwt/delegate"
)

// sessionTranscriptFor is the transcript mode of a presentation: its own, or
// the wallet's.
func (w *Wallet) sessionTranscriptFor(params *oid4vp.Request) oid4vp.SessionTranscriptMode {
	if params.SessionTranscript != "" {
		return params.SessionTranscript
	}
	return w.SessionTranscript
}

type VPTokenResult struct {
	Token     string
	MDocNonce string // only set for ISO mode mdoc
	// Delegation describes Token when it is a Delegate SD-JWT.
	Delegation *DelegationRecord
}

// createVPToken builds one presentation. mdocNonce is the mdoc generated nonce
// shared by the whole response (ISO 18013-7). When it is empty, an mdoc
// presentation generates its own nonce. The presentation authorizes the
// transaction data entries passed as transactions.
func (w *Wallet) createVPToken(match consent.Match, params *oid4vp.Request, mdocNonce string, transactions []oid4vp.TransactionData) (VPTokenResult, error) {
	cred, ok := w.GetCredential(match.CredentialID)
	if !ok {
		return VPTokenResult{}, fmt.Errorf("credential %s not found", match.CredentialID)
	}

	if err := w.checkPresentableKeyBinding(cred); err != nil {
		return VPTokenResult{}, err
	}

	// Use the batch copy's key when present, otherwise the wallet holder key.
	signingKey, err := w.batchSigningKey(cred)
	if err != nil {
		return VPTokenResult{}, err
	}

	typeLabel := cred.VCT
	if typeLabel == "" {
		typeLabel = cred.DocType
	}
	log.Printf("[VP] Creating VP token: format=%s type=%s claims=%v", cred.Format, typeLabel, match.SelectedKeys)

	// Group missing claims and empty disclosed arrays in one warning so the user can
	// see what the presentation omits.
	var undisclosed findings.List
	for _, claim := range match.EmptyArrayClaims {
		undisclosed = append(undisclosed, findings.OID4VP.Protocol("§7.1").Newf("the request selects the array %s but none of its selectively disclosable elements, so it is disclosed as an empty array. The verifier selects the elements by ending the path with null (all) or an index", claim))
	}
	for _, claim := range match.MissingClaims {
		undisclosed = append(undisclosed, findings.Uncited(fmt.Sprintf("The request asks for %s. The selected credential does not provide it (a missing claim, or an array index out of range), so it is not disclosed.", claim)))
	}
	w.warnFindings("presentation", "undisclosed_claims", subjectPresentation, "The presentation does not disclose every requested claim as asked", undisclosed, nil)

	transactionClaims, err := w.transactionDataClaims(cred, transactions, answerResponseMode(params))
	if err != nil {
		return VPTokenResult{}, err
	}

	delegation, err := w.delegation(transactions, transactionClaims)
	if err != nil {
		return VPTokenResult{}, err
	}

	switch cred.Format {
	case credtype.FormatSDJWT:
		audience := sdJWTAudience(params)
		token, err := w.createSDJWTPresentation(cred, match.SelectedKeys, params.Nonce, audience, signingKey, transactionClaims, delegation)
		if err != nil {
			return VPTokenResult{}, err
		}
		log.Printf("[VP] SD-JWT presentation created: %d disclosures selected, aud=%s, delegation=%t", len(match.SelectedKeys), audience, delegation != nil)
		result := VPTokenResult{Token: token}
		if delegation != nil && delegate.IsChain(token) {
			record, err := newDelegationRecord(token, delegation.Type, transactions, params, match.SelectedKeys)
			if err != nil {
				return VPTokenResult{}, fmt.Errorf("recording the delegation: %w", err)
			}
			result.Delegation = &record
		}
		return result, nil
	case credtype.FormatJWTVC:
		log.Printf("[VP] Plain JWT presentation (no selective disclosure)")
		return VPTokenResult{Token: cred.Raw}, nil
	case credtype.FormatMDOC:
		result, err := w.createMDocPresentation(cred, match.SelectedKeys, params, mdocNonce, signingKey)
		if err != nil {
			return VPTokenResult{}, err
		}
		log.Printf("[VP] mdoc presentation created: docType=%s transcript=%s", cred.DocType, w.sessionTranscriptFor(params))
		return result, nil
	default:
		return VPTokenResult{}, fmt.Errorf("unsupported credential format: %s", cred.Format)
	}
}

// checkPresentableKeyBinding reports a credential when the wallet cannot sign
// its key binding. RFC 9901 §4.3 requires the KB-JWT to be signed by the key in the
// credential's cnf. ISO 18013-5 §9.1.3 requires DeviceSigned to use the MSO's
// deviceKey. Strict mode stops before the nonce is used. Debug mode sends the
// presentation and the verifier's refusal is the finding ([ADR-0001]). A plain
// JWT VC has no key binding.
//
// [ADR-0001]: docs/adr/0001-debug-by-default-validation-with-opt-in-strict-mode.md
func (w *Wallet) checkPresentableKeyBinding(cred StoredCredential) error {
	if cred.Format != credtype.FormatSDJWT && cred.Format != credtype.FormatMDOC {
		return nil
	}
	if !w.keyBindingNotHeld(&cred) {
		return nil
	}
	detail := fmt.Sprintf(
		"Credential %s is bound to a holder key that is not in this wallet. The key binding signature of this presentation comes from the wrong key, and the verifier refuses it.",
		credentialLabel(cred))
	details := map[string]any{
		"credential_id": cred.ID,
		"format":        cred.Format,
	}
	addStringDetail(details, "vct", cred.VCT)
	addStringDetail(details, "doctype", cred.DocType)
	return w.reportDeviation(deviation{action: "presentation", event: "key_binding_cannot_be_signed", detail: detail, details: details})
}

func sdJWTAudience(params *oid4vp.Request) string {
	if oid4vp.IsInteractiveAuthorizationResponseMode(params.ResponseMode) && params.InteractiveAuthorizationEndpoint != "" {
		return interactiveAuthorizationAudience(params.InteractiveAuthorizationEndpoint)
	}
	return presentationAudience(params)
}

// interactiveAuthorizationAudience binds a Key Binding JWT to the
// Authorization Challenge Endpoint (Appendix A.3.5).
//
// A.3.5 says "the derived Origin ... of the Authorization Challenge Endpoint".
// The wallet sends the endpoint itself. A.1.1.5, A.1.2.5 and A.2.5 bind the
// endpoint, and §6.2.1.5 describes "binding the Authorization Challenge Endpoint
// to the Verifiable Presentation". An origin cannot tell apart two endpoints on
// the same host. The example in A.3.5 also uses the endpoint.
func interactiveAuthorizationAudience(endpoint string) string {
	return "ia:" + endpoint
}

// createSDJWTPresentation adds extraClaims, such as transaction data hashes,
// to the KB-JWT. With a delegation the KB-JWT is a KB-SD-JWT and the result is
// a Delegate SD-JWT (draft-ietf-oauth-delegate-sd-jwt-00 §5.1.1).
func (w *Wallet) createSDJWTPresentation(cred StoredCredential, selectedKeys []string, nonce, clientID string, signingKey *ecdsa.PrivateKey, extraClaims map[string]any, delegation *delegate.KBSDJWT) (string, error) {
	parts := strings.Split(cred.Raw, "~")
	if len(parts) < 1 {
		return "", fmt.Errorf("invalid SD-JWT format")
	}
	issuerJWT := parts[0]

	payload, err := parseIssuerJWTPayload(issuerJWT)
	if err != nil {
		return "", fmt.Errorf("parsing issuer JWT payload: %w", err)
	}

	digestMap := make(map[string]*sdjwt.Disclosure, len(cred.Disclosures))
	for i := range cred.Disclosures {
		digestMap[cred.Disclosures[i].Digest] = &cred.Disclosures[i]
	}

	includedDigests := make(map[string]bool)

	for _, selector := range selectedKeys {
		path, ok := dcql.ParseSDJWTSelector(selector)
		if !ok || len(path) == 0 {
			continue
		}
		// Resolve paths through plain objects as well as disclosures. A selectively
		// disclosed child may have an always-visible parent.
		dcql.CollectPathDisclosureDigests(payload, path, digestMap, includedDigests)
	}

	var selectedDisclosures []string
	for _, d := range cred.Disclosures {
		if includedDigests[d.Digest] {
			selectedDisclosures = append(selectedDisclosures, d.Raw)
		}
	}

	withoutKB := issuerJWT + "~"
	if len(selectedDisclosures) > 0 {
		withoutKB += strings.Join(selectedDisclosures, "~") + "~"
	}

	// A credential without cnf has no holder key. RFC 9901 §3.3 makes key binding
	// optional, so it is presented without a KB-JWT as issuer_jwt~disc~.
	if !credentialHolderBinding(cred.Raw).Bound {
		return withoutKB, nil
	}

	if delegation != nil {
		kb := *delegation
		kb.Claims = map[string]any{"iat": time.Now().Unix(), "aud": clientID, "nonce": nonce}
		maps.Copy(kb.Claims, extraClaims)
		return delegate.Append(withoutKB, kb, signingKey)
	}

	// sd_hash covers the SD-JWT without the KB-JWT. RFC 9901 §4.3 hashes it with
	// the credential's own _sd_alg. That can be SHA-384 or SHA-512.
	sdHashB64, err := sdjwt.SDHash(withoutKB, sdjwt.SDAlgFromPayload(payload))
	if err != nil {
		return "", fmt.Errorf("computing sd_hash: %w", err)
	}

	kbJWT, err := w.createKBJWT(nonce, clientID, sdHashB64, signingKey, extraClaims)
	if err != nil {
		return "", fmt.Errorf("creating KB-JWT: %w", err)
	}

	return withoutKB + kbJWT, nil
}

func (w *Wallet) createKBJWT(nonce, audience, sdHash string, signingKey *ecdsa.PrivateKey, extraClaims map[string]any) (string, error) {
	header := map[string]any{
		"alg": jws.AlgES256,
		"typ": sdjwt.TypeKeyBinding,
	}

	payload := map[string]any{
		"iat":     time.Now().Unix(),
		"aud":     audience,
		"nonce":   nonce,
		"sd_hash": sdHash,
	}
	maps.Copy(payload, extraClaims)

	return signJWT(header, payload, signingKey)
}

func signJWT(header, payload map[string]any, key *ecdsa.PrivateKey) (string, error) {
	return jws.Sign(header, payload, key)
}

type VPTokenMapResult struct {
	// Presentations per query id, in match order. Only a query that sets multiple
	// has more than one.
	TokenMap  map[string][]string
	MDocNonce string // set if any mdoc credential produced a nonce (ISO mode)
}

func (w *Wallet) createVPTokenMap(matches []consent.Match, params *oid4vp.Request) (*VPTokenMapResult, error) {
	log.Printf("[VP] Creating VP token map: %d credentials, client=%s, response_mode=%s", len(matches), params.ClientID, params.ResponseMode)
	result := &VPTokenMapResult{
		TokenMap: make(map[string][]string),
	}

	// ISO 18013-7 Annex B uses one mdoc nonce per response in apu. Share it across
	// documents so every session transcript matches the encrypted response.
	var mdocNonce string
	if w.sessionTranscriptFor(params) == oid4vp.SessionTranscriptISO {
		var err error
		if mdocNonce, err = newMDocGeneratedNonce(); err != nil {
			return nil, err
		}
	}

	transactions, err := w.bindTransactionData(params, matches)
	if err != nil {
		return nil, err
	}

	for i, match := range matches {
		// The mdoc path logs its own warning for a missing deviceKey.
		if match.Unbound && match.Format != credtype.FormatMDOC {
			finding := findings.OID4VP.Protocol("§6.1").Newf("credential %s has no holder binding, and query %s requires one. Debug mode presents it without key binding", credTypeLabel(match), match.QueryID)
			w.warnFinding("presentation", "unbound_credential", subjectPresentation, finding,
				map[string]any{"credential_id": match.CredentialID, "query_id": match.QueryID})
			params.Findings = append(params.Findings, finding)
		}
		// OpenID4VP 1.0 §6.1: "Every Credential returned by the Wallet SHOULD
		// match at least one of the conditions present in the corresponding
		// trusted_authorities array".
		if match.UntrustedAuthority {
			finding := findings.OID4VP.Protocol("§6.1").Newf("credential %s matches none of the trusted_authorities of query %s. Debug mode presents it anyway", credTypeLabel(match), match.QueryID)
			w.warnFinding("presentation", "untrusted_authority", subjectPresentation, finding,
				map[string]any{"credential_id": match.CredentialID, "query_id": match.QueryID})
			params.Findings = append(params.Findings, finding)
		}
		tokenResult, err := w.createVPToken(match, params, mdocNonce, transactions[i])
		if err != nil {
			return nil, fmt.Errorf("creating VP token for %s: %w", match.QueryID, err)
		}
		result.TokenMap[match.QueryID] = append(result.TokenMap[match.QueryID], tokenResult.Token)
		if tokenResult.MDocNonce != "" {
			result.MDocNonce = tokenResult.MDocNonce
		}
		w.recordBatchPresentation(match.CredentialID)
		if tokenResult.Delegation != nil {
			w.recordDelegation(match.CredentialID, *tokenResult.Delegation)
		}
	}

	log.Printf("[VP] VP token map created: queries=%v", mapKeys(result.TokenMap))
	return result, nil
}

// VPToken builds the vp_token JSON object. OpenID4VP 1.0 §8.1: "the value is an
// array of one or more Presentations that match the respective Credential Query".
func (r *VPTokenMapResult) VPToken() map[string][]string {
	vpToken := make(map[string][]string, len(r.TokenMap))
	for k, v := range r.TokenMap {
		vpToken[k] = slices.Clone(v)
	}
	return vpToken
}

func (r *VPTokenMapResult) PresentationCount() int {
	n := 0
	for _, v := range r.TokenMap {
		n += len(v)
	}
	return n
}

func (r *VPTokenMapResult) QueryIDs() []string {
	return mapKeys(r.TokenMap)
}

func buildPlainAuthorizationResponse(vpToken any, idToken, state string) map[string]any {
	payload := map[string]any{}
	if state != "" {
		payload["state"] = state
	}
	if vpToken != nil {
		payload["vp_token"] = vpToken
	}
	if idToken != "" {
		payload["id_token"] = idToken
	}
	return payload
}

func buildPlainAuthorizationErrorResponse(errorCode, errorDescription, state string) map[string]any {
	payload := map[string]any{
		"error": errorCode,
	}
	if errorDescription != "" {
		payload["error_description"] = oid4vc.ErrorDescription(errorDescription)
	}
	if state != "" {
		payload["state"] = state
	}
	return payload
}

func (w *Wallet) buildAuthorizationResponse(vpResult *VPTokenMapResult, idToken, state string, params *oid4vp.Request) (*oid4vp.AuthorizationResponseEnvelope, error) {
	if w.federationDeliveryBlocked(params) {
		return nil, errFederationDiagnosticOnly
	}
	var vpToken any
	if vpResult != nil {
		vpToken = vpResult.VPToken()
	}
	var mdocNonce string
	if vpResult != nil {
		mdocNonce = vpResult.MDocNonce
	}

	responseMode := answerResponseMode(params)

	plain := buildPlainAuthorizationResponse(vpToken, idToken, state)

	switch responseMode {
	case "direct_post.jwt", "dc_api.jwt", "ia_post.jwt":
		jwe, cek, err := w.encryptResponse(vpToken, idToken, state, mdocNonce, params)
		if err != nil {
			return nil, fmt.Errorf("encrypting response: %w", err)
		}
		return &oid4vp.AuthorizationResponseEnvelope{
			ResponseMode: responseMode,
			ResponseJWT:  jwe,
			CEK:          cek,
			Plain:        authorizationResponsePlaintext(plain, responseMode),
		}, nil
	case "fragment":
		if params.RedirectURI == "" {
			return nil, errFragmentWithoutRedirect
		}
		redirectURL, err := oid4vp.BuildFragmentRedirect(params.RedirectURI, state, vpToken, idToken)
		if err != nil {
			return nil, fmt.Errorf("building fragment redirect: %w", err)
		}
		log.Printf("[VP] Fragment response mode: redirect to %s", format.Truncate(redirectURL, 120))
		return &oid4vp.AuthorizationResponseEnvelope{
			ResponseMode: responseMode,
			RedirectURI:  redirectURL,
			Plain:        plain,
		}, nil
	case "direct_post", "dc_api", "ia_post":
		return &oid4vp.AuthorizationResponseEnvelope{
			ResponseMode: responseMode,
			Plain:        plain,
		}, nil
	default:
		return nil, fmt.Errorf("unsupported response_mode %q", responseMode)
	}
}

// answerResponseMode is the response mode of the answer. A request without
// response_mode gets a direct_post answer.
func answerResponseMode(params *oid4vp.Request) string {
	if params.ResponseMode == "" {
		return "direct_post"
	}
	return params.ResponseMode
}

// RFC 6749 §4.2.2 puts the response in the fragment of the redirect URI.
var errFragmentWithoutRedirect = errors.New("response_mode fragment needs a redirect_uri")

func (w *Wallet) buildAuthorizationErrorResponse(errorCode, errorDescription, state string, params *oid4vp.Request) (*oid4vp.AuthorizationResponseEnvelope, error) {
	if w.federationDeliveryBlocked(params) {
		return nil, errFederationDiagnosticOnly
	}
	responseMode := answerResponseMode(params)

	// A Digital Credentials API error is never encrypted, whatever the response
	// mode. Appendix A.4 returns it "as an object within the data property". The
	// caller would read a JWE there as a response.
	if oid4vp.IsDCAPIResponseMode(responseMode) {
		return &oid4vp.AuthorizationResponseEnvelope{
			ResponseMode: responseMode,
			Plain:        map[string]any{"error": errorCode},
		}, nil
	}

	switch responseMode {
	case "direct_post.jwt", "ia_post.jwt":
		jwe, cek, err := w.encryptErrorResponse(errorCode, errorDescription, state, params)
		if err != nil {
			return nil, fmt.Errorf("encrypting error response: %w", err)
		}
		return &oid4vp.AuthorizationResponseEnvelope{
			ResponseMode: responseMode,
			ResponseJWT:  jwe,
			CEK:          cek,
			Plain:        buildPlainAuthorizationErrorResponse(errorCode, errorDescription, state),
		}, nil
	case "fragment":
		if params.RedirectURI == "" {
			return nil, errFragmentWithoutRedirect
		}
		return &oid4vp.AuthorizationResponseEnvelope{
			ResponseMode: responseMode,
			RedirectURI:  oid4vp.BuildFragmentErrorRedirect(params.RedirectURI, state, errorCode, errorDescription),
			Plain:        buildPlainAuthorizationErrorResponse(errorCode, errorDescription, state),
		}, nil
	case "direct_post", "dc_api", "ia_post":
		return &oid4vp.AuthorizationResponseEnvelope{
			ResponseMode: responseMode,
			Plain:        buildPlainAuthorizationErrorResponse(errorCode, errorDescription, state),
		}, nil
	default:
		return nil, fmt.Errorf("unsupported response_mode %q", responseMode)
	}
}

func (w *Wallet) submitPresentation(vpResult *VPTokenMapResult, idToken, state, responseURI string, params *oid4vp.Request, observe ...func(*oid4vp.AuthorizationResponseEnvelope)) (*oid4vp.DirectPostResult, error) {
	response, err := w.buildAuthorizationResponse(vpResult, idToken, state, params)
	for _, fn := range observe {
		fn(response)
	}
	if err != nil {
		return nil, err
	}
	submit := func(fn func() (*oid4vp.DirectPostResult, error)) (*oid4vp.DirectPostResult, error) {
		result, err := fn()
		if err == nil {
			w.warnUndefinedResponseMembers(result)
		}
		return result, err
	}
	switch response.ResponseMode {
	case "direct_post.jwt":
		return submit(func() (*oid4vp.DirectPostResult, error) {
			return oid4vp.SubmitDirectPostJWT(responseURI, response.ResponseJWT, response.CEK, w.HTTPClient())
		})
	case "fragment":
		return &oid4vp.DirectPostResult{
			StatusCode:  302,
			RedirectURI: response.RedirectURI,
		}, nil
	case "direct_post":
		return submit(func() (*oid4vp.DirectPostResult, error) {
			return oid4vp.SubmitDirectPostObject(responseURI, response.Plain, w.HTTPClient())
		})
	case "dc_api", "dc_api.jwt":
		return nil, fmt.Errorf("response_mode %q must be returned through the Digital Credentials API, not direct submission", response.ResponseMode)
	case "ia_post", "ia_post.jwt":
		return nil, fmt.Errorf("response_mode %q goes back to the Authorization Challenge Endpoint, not to a response_uri", response.ResponseMode)
	default:
		return nil, fmt.Errorf("unsupported response_mode %q", response.ResponseMode)
	}
}

func (w *Wallet) submitAuthorizationError(errorCode, errorDescription, state, responseURI string, params *oid4vp.Request, observe ...func(*oid4vp.AuthorizationResponseEnvelope)) (*oid4vp.DirectPostResult, error) {
	response, err := w.buildAuthorizationErrorResponse(errorCode, errorDescription, state, params)
	for _, fn := range observe {
		fn(response)
	}
	if err != nil {
		return nil, err
	}
	switch response.ResponseMode {
	case "direct_post.jwt":
		return oid4vp.SubmitDirectPostJWT(responseURI, response.ResponseJWT, response.CEK, w.HTTPClient())
	case "fragment":
		return &oid4vp.DirectPostResult{
			StatusCode:  302,
			RedirectURI: response.RedirectURI,
		}, nil
	case "direct_post":
		return oid4vp.SubmitDirectPostObject(responseURI, response.Plain, w.HTTPClient())
	case "dc_api", "dc_api.jwt":
		return nil, fmt.Errorf("response_mode %q must be returned through the Digital Credentials API, not direct submission", response.ResponseMode)
	case "ia_post", "ia_post.jwt":
		return nil, fmt.Errorf("response_mode %q goes back to the Authorization Challenge Endpoint, not to a response_uri", response.ResponseMode)
	default:
		return nil, fmt.Errorf("unsupported response_mode %q", response.ResponseMode)
	}
}

func parseIssuerJWTPayload(issuerJWT string) (map[string]any, error) {
	parts := strings.Split(issuerJWT, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid issuer JWT format")
	}

	rawPayload, err := format.DecodeBase64URL(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decoding payload: %w", err)
	}

	var payload map[string]any
	if err := json.Unmarshal(rawPayload, &payload); err != nil {
		return nil, fmt.Errorf("unmarshaling payload: %w", err)
	}

	return payload, nil
}
