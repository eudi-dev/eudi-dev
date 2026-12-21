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
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/eudi-dev/eudi-dev/v3/internal/consent"
	"github.com/eudi-dev/eudi-dev/v3/internal/findings"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vc"
)

// MaxBatchSize caps the copies of one batch. It applies to the proof keys
// sent to an issuer, to copies issued by the wallet itself and to copies
// signed by the demo issuer in one request.
const MaxBatchSize = 8

func advertisedBatchSize(metadata map[string]any) int {
	batch, ok := metadata["batch_credential_issuance"].(map[string]any)
	if !ok {
		return 0
	}
	size, ok := batch["batch_size"].(float64)
	if !ok || size < 1 {
		return 0
	}
	return int(size)
}

// ReuseOption is the option of an issuer's credential_reuse_policy followed by
// the wallet (ETSI TS 119 472-3 V1.1.1 clause 4.2.4.2, ARF ISSU_39a).
type ReuseOption struct {
	// Method is the entry of details followed by the wallet.
	Method                     string `json:"method"`
	BatchSize                  int    `json:"batch_size,omitempty"`
	ReissueTriggerUnused       int    `json:"reissue_trigger_unused,omitempty"`
	ReissueTriggerLifetimeLeft int64  `json:"reissue_trigger_lifetime_left,omitempty"`
}

// The reuse methods of clause 4.2.4.2. -03 spells limited_time with an
// underscore, NOTE 3, -12 and Example 3 with a hyphen.
const (
	reuseOnceOnly          = "once_only"
	reuseLimitedTime       = "limited_time"
	reuseLimitedTimeHyphen = "limited-time"
	reuseRotatingBatch     = "rotating-batch"
)

type credentialReusePolicy struct {
	ID      string `json:"id"`
	Options []struct {
		Details                    []string `json:"details"`
		BatchSize                  int      `json:"batch_size"`
		ReissueTriggerUnused       int      `json:"reissue_trigger_unused"`
		ReissueTriggerLifetimeLeft int64    `json:"reissue_trigger_lifetime_left"`
	} `json:"options"`
}

// reuseOption returns the reuse option for a credential configuration. It reads the policy only with --arf. -06: the wallet
// "should follow the method whose string first appears in the mentioned
// array and the Wallet Unit supports". The wallet supports once_only (method
// A), limited_time (method B) and rotating-batch (method C), not
// per-relying-party (method D).
func (w *Wallet) reuseOption(metadata map[string]any, configID string) *ReuseOption {
	if !w.ARFChecks() {
		return nil
	}
	configs, _ := metadata["credential_configurations_supported"].(map[string]any)
	config, _ := configs[configID].(map[string]any)
	credentialMetadata, _ := config["credential_metadata"].(map[string]any)
	raw, ok := credentialMetadata["credential_reuse_policy"]
	if !ok {
		return nil
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var policy credentialReusePolicy
	if json.Unmarshal(encoded, &policy) != nil || policy.ID != "arf_annex_ii" {
		return nil
	}
	for _, option := range policy.Options {
		for _, method := range option.Details {
			switch method {
			case reuseOnceOnly, reuseLimitedTime, reuseLimitedTimeHyphen, reuseRotatingBatch:
				return &ReuseOption{
					Method:                     method,
					BatchSize:                  option.BatchSize,
					ReissueTriggerUnused:       option.ReissueTriggerUnused,
					ReissueTriggerLifetimeLeft: option.ReissueTriggerLifetimeLeft,
				}
			}
		}
	}
	return nil
}

// batchSizeFor returns how many copies the issuer allows in one request. A
// reuse policy decides it. -14: "If both the batch_credential_issuance [...]
// and the credential_reuse_policy are present, then the
// batch_credential_issuance shall be ignored". limited_time asks for single
// credentials.
func batchSizeFor(metadata map[string]any, reuse *ReuseOption) int {
	if reuse == nil {
		return advertisedBatchSize(metadata)
	}
	if reuse.Method == reuseLimitedTime || reuse.Method == reuseLimitedTimeHyphen {
		return 1
	}
	return reuse.BatchSize
}

// issuanceProofKeys returns the proof keys of a credential request.
// buildCredentialProofs turns them into proofs. Every key is fresh. ARF
// ISSU_12b requires the wallet to "generate a new key pair for a new PID or
// attestation", and CIR (EU) 2024/2979 Annex Ib TR_KA-2.3 puts a public key in
// at most one key attestation. When the issuer allows a batch, each copy of
// the batch is bound to its own key. RFC 9901 §10.1 requires this for SD-JWT
// batches. It is recommended for mdoc.
func issuanceProofKeys(metadata map[string]any, reuse *ReuseOption) ([]*ecdsa.PrivateKey, error) {
	return batchProofKeys(metadata, reuse, MaxBatchSize)
}

// batchProofKeys returns fresh keys for up to wanted copies, as many as the
// issuer allows, and at least one.
func batchProofKeys(metadata map[string]any, reuse *ReuseOption, wanted int) ([]*ecdsa.PrivateKey, error) {
	batchSize := batchSizeFor(metadata, reuse)
	count := max(min(batchSize, wanted, MaxBatchSize), 1)
	keys := make([]*ecdsa.PrivateKey, 0, count)
	for len(keys) < count {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generating proof key: %w", err)
		}
		keys = append(keys, key)
	}
	if count >= 2 {
		log.Printf("[VCI] Issuer allows batches of %d, requesting %d copies", batchSize, len(keys))
	}
	return keys, nil
}

func createProofJWTs(keys []*ecdsa.PrivateKey, audience, clientID, cNonce string, extraHeader map[string]any) ([]string, error) {
	proofs := make([]string, 0, len(keys))
	for _, key := range keys {
		proof, err := createProofJWT(key, audience, clientID, cNonce, extraHeader)
		if err != nil {
			return nil, err
		}
		proofs = append(proofs, proof)
	}
	return proofs, nil
}

// sortedBatch is a credential response matched to the proof keys of its
// request.
type sortedBatch struct {
	primary string
	copies  []batchCopy
}

type batchCopy struct {
	raw    string
	parsed StoredCredential
}

// sortBatch picks the primary credential of a response and the batch copies
// stored beside it. OID4VCI 1.0 §8.3: "The number of elements in the
// credentials array matches the number of keys that the Wallet has provided
// via the proofs parameter of the Credential Request, unless the Issuer
// decides to issue fewer Credentials. Each key provided by the Wallet is used
// to bind to, at most, one Credential." The array is not ordered like the
// proofs, so the binding key is read from each credential.
//
// A single credential is taken with whatever key it is bound to. Among
// several, a copy that breaks the rule above or cannot be read is a server
// deviation. Strict mode refuses the response. Debug mode warns and leaves the
// copy out. The copy bound to the first proof key is the primary, or else the
// first one.
func (w *Wallet) sortBatch(credResp map[string]any, keys []*ecdsa.PrivateKey, report func(...findings.Finding)) (sortedBatch, error) {
	creds := credentialStringsFromResponse(credResp)
	if len(creds) == 0 {
		return sortedBatch{}, fmt.Errorf("no credential in response")
	}
	if len(creds) == 1 {
		return sortedBatch{primary: creds[0]}, nil
	}

	var deviations findings.List
	type boundCopy struct {
		position int
		raw      string
		key      int
	}
	var bound []boundCopy
	usedBy := make(map[int]int, len(keys))
	for i, raw := range creds {
		position := i + 1
		key := proofKeyIndex(raw, keys)
		if key < 0 {
			deviations = append(deviations, findings.OID4VCI.Protocol("§8.3").Newf("credential %d of the response is bound to none of the proof keys of the request", position))
			continue
		}
		if other, used := usedBy[key]; used {
			deviations = append(deviations, findings.OID4VCI.Protocol("§8.3").Newf("credentials %d and %d of the response are bound to the same proof key, and each key binds at most one credential", other, position))
			continue
		}
		usedBy[key] = position
		bound = append(bound, boundCopy{position: position, raw: raw, key: key})
	}

	primary := -1
	for i, c := range bound {
		if c.key == 0 {
			primary = i
		}
	}
	if primary < 0 && len(bound) > 0 {
		primary = 0
	}
	batch := sortedBatch{}
	for i, c := range bound {
		if i == primary {
			batch.primary = c.raw
			continue
		}
		pem, err := encodeECPrivateKeyPEM(keys[c.key])
		if err != nil {
			return sortedBatch{}, fmt.Errorf("encoding the binding key of credential %d: %w", c.position, err)
		}
		parsed, err := w.parseDetectedFormat(strings.TrimSpace(c.raw), "", pem)
		if err != nil {
			deviations = append(deviations, findings.Uncited(fmt.Sprintf("credential %d of the response cannot be read: %v", c.position, err)))
			continue
		}
		batch.copies = append(batch.copies, batchCopy{raw: c.raw, parsed: parsed})
	}

	for _, deviation := range deviations {
		if err := w.reportServerDeviation(deviation); err != nil {
			return sortedBatch{}, err
		}
	}
	report(deviations...)
	if batch.primary == "" {
		return sortedBatch{}, fmt.Errorf("none of the %d credentials of the response is bound to a proof key of the request", len(creds))
	}
	if len(batch.copies) > 0 {
		log.Printf("[VCI] Matched %d batch credential(s) to distinct proof keys", len(batch.copies)+1)
	}
	return batch, nil
}

func proofKeyIndex(raw string, keys []*ecdsa.PrivateKey) int {
	for i := range keys {
		if credentialBindsToKey(raw, &keys[i].PublicKey) {
			return i
		}
	}
	return -1
}

// primaryBindingKeyPEM returns the PEM of the proof key bound to the
// credential, and "" when it is bound to none of them.
func primaryBindingKeyPEM(raw string, keys []*ecdsa.PrivateKey) string {
	if idx := proofKeyIndex(raw, keys); idx >= 0 {
		if pem, err := encodeECPrivateKeyPEM(keys[idx]); err == nil {
			return pem
		}
	}
	return ""
}

// storeIssuedBatch stores a received credential with its batch copies under
// one group, each copy with its own binding key, for EUDI ARF method C (Annex
// 2 Topic 10, ISSU_51-54). The caller holds the store lock.
func (w *Wallet) storeIssuedBatch(primary StoredCredential, copies []batchCopy, display *oid4vc.CredentialDisplay, renewal CredentialRenewal) []StoredCredential {
	if len(copies) > 0 {
		primary.BatchGroup = newCredentialID()
	}
	if renewal.renewable() {
		primary.Renewal = &renewal
	}
	primary.Display = display
	stored := []StoredCredential{primary}
	for _, c := range copies {
		copyCred := c.parsed
		copyCred.BatchGroup = primary.BatchGroup
		copyCred.Display = display
		copyCred.IssuerName = primary.IssuerName
		copyCred.IssuerNames = primary.IssuerNames
		copyCred.TypeMetadata = primary.TypeMetadata
		stored = append(stored, copyCred)
	}
	w.mu.Lock()
	for _, c := range stored {
		w.makeCredentialRoomLocked()
		w.Credentials = append(w.Credentials, c)
	}
	w.mu.Unlock()
	for i := range stored {
		w.adoptOwnStatusEntry(&stored[i])
	}
	if len(copies) > 0 {
		log.Printf("[VCI] Stored a batch of %d copies (group %s) for one-time-use presentation", len(stored), primary.BatchGroup)
	}
	return stored
}

// storeRenewedBatch puts a renewed credential in place of the one with id
// and its copies in place of the other copies of that batch. The wallet's
// bookkeeping of the credential (protection, display, batch) and its place
// stay. The renewed credential is unused. A renewal that returns fewer copies
// drops the rest, since they keep the old validity. The caller holds the store lock.
func (w *Wallet) storeRenewedBatch(id string, fresh StoredCredential, copies []batchCopy, renewal CredentialRenewal) ([]StoredCredential, error) {
	w.mu.Lock()
	i := slices.IndexFunc(w.Credentials, func(c StoredCredential) bool { return c.ID == id })
	if i < 0 {
		w.mu.Unlock()
		return nil, fmt.Errorf("credential %s not found", id)
	}
	old := w.Credentials[i]
	fresh.ID = id
	fresh.Protected = old.Protected
	fresh.Renewal = &renewal
	fresh.Display = old.Display
	fresh.BatchGroup = old.BatchGroup
	fresh.LastPresentedAt = old.LastPresentedAt
	// Delegations signed before a renewal stay valid. The renewed credential
	// keeps their records.
	fresh.Delegations = trimDelegationRecords(w.delegationRecordsLocked(old), time.Now())
	if fresh.BatchGroup == "" && len(copies) > 0 {
		fresh.BatchGroup = newCredentialID()
	}
	w.Credentials[i] = fresh
	if old.BatchGroup != "" {
		w.deleteCredentialsLocked(func(c StoredCredential) bool { return c.BatchGroup == old.BatchGroup && c.ID != id })
	}
	stored := []StoredCredential{fresh}
	for _, c := range copies {
		copyCred := c.parsed
		copyCred.BatchGroup = fresh.BatchGroup
		copyCred.Display = fresh.Display
		copyCred.IssuerName = fresh.IssuerName
		copyCred.IssuerNames = fresh.IssuerNames
		copyCred.TypeMetadata = fresh.TypeMetadata
		w.makeCredentialRoomLocked()
		w.Credentials = append(w.Credentials, copyCred)
		stored = append(stored, copyCred)
	}
	w.mu.Unlock()

	// The renewed credential's entry on the wallet's own list replaces the
	// old one and starts valid.
	if ref := w.ownStatusRef(fresh); ref != nil {
		w.registerStatusEntry(id, ref.Idx)
	}
	for i := 1; i < len(stored); i++ {
		w.adoptOwnStatusEntry(&stored[i])
	}
	return stored, nil
}

// unusedCopies counts the unused copies of the credential's batch. A
// credential outside a batch is its own batch.
func (w *Wallet) unusedCopies(cred StoredCredential) int {
	w.mu.RLock()
	defer w.mu.RUnlock()
	n := 0
	for _, c := range w.Credentials {
		inBatch := c.ID == cred.ID || (cred.BatchGroup != "" && c.BatchGroup == cred.BatchGroup)
		if inBatch && c.Uses == 0 {
			n++
		}
	}
	return n
}

// batchSize counts the copies of the credential's batch. A credential outside
// a batch counts as one.
func (w *Wallet) batchSize(cred StoredCredential) int {
	if cred.BatchGroup == "" {
		return 1
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	n := 0
	for _, c := range w.Credentials {
		if c.BatchGroup == cred.BatchGroup {
			n++
		}
	}
	return n
}

// collapseBatchMatches keeps one copy per batch so consent does not show
// identical copies as alternatives.
func (w *Wallet) collapseBatchMatches(matches []consent.Match, credentials []StoredCredential) []consent.Match {
	byID := make(map[string]StoredCredential, len(credentials))
	for _, c := range credentials {
		byID[c.ID] = c
	}
	groups := make(map[string][]int)
	for i, m := range matches {
		group := byID[m.CredentialID].BatchGroup
		if group == "" {
			continue
		}
		key := m.QueryID + "\x00" + group
		groups[key] = append(groups[key], i)
	}
	if len(groups) == 0 {
		return matches
	}
	keep := make(map[int]bool, len(groups))
	for _, idxs := range groups {
		keep[chooseBatchCopy(idxs, matches, byID)] = true
	}
	out := matches[:0]
	for i, m := range matches {
		if byID[m.CredentialID].BatchGroup != "" && !keep[i] {
			log.Printf("[DCQL]   query=%s: batch copy %s held back because another copy of the batch is presented", m.QueryID, m.CredentialID)
			continue
		}
		out = append(out, m)
	}
	return out
}

// chooseBatchCopy returns the index into matches of the batch copy to present.
// It picks a random copy among those presented the fewest times. Each copy is
// used once in random order before any copy is reused (EUDI ARF method C,
// ISSU_52).
func chooseBatchCopy(idxs []int, matches []consent.Match, byID map[string]StoredCredential) int {
	fewest := -1
	for _, i := range idxs {
		uses := byID[matches[i].CredentialID].Uses
		if fewest < 0 || uses < fewest {
			fewest = uses
		}
	}
	var least []int
	for _, i := range idxs {
		if byID[matches[i].CredentialID].Uses == fewest {
			least = append(least, i)
		}
	}
	return least[secureIntn(len(least))]
}

func secureIntn(n int) int {
	if n <= 1 {
		return 0
	}
	r, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(r.Int64())
}

// recordBatchPresentation marks a batch copy as presented, so the next
// presentation of the batch prefers a copy used fewer times. It does nothing
// for a credential outside a batch.
func (w *Wallet) recordBatchPresentation(id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range w.Credentials {
		if w.Credentials[i].ID == id {
			if w.Credentials[i].BatchGroup != "" {
				w.Credentials[i].Uses++
				w.Credentials[i].LastPresentedAt = time.Now()
				w.presentationDirty = true
			}
			return
		}
	}
}

func (w *Wallet) setBatchFields(id, group, bindingKeyPEM string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := range w.Credentials {
		if w.Credentials[i].ID == id {
			w.Credentials[i].BatchGroup = group
			w.Credentials[i].BindingKeyPEM = bindingKeyPEM
			return
		}
	}
}

// credentialStringsFromResponse extracts the credentials from a credential
// response. §8.3 defines a credentials array whose "elements of the array MUST
// be objects", each with a credential member.
func credentialStringsFromResponse(resp map[string]any) []string {
	rawCreds, ok := resp["credentials"].([]any)
	if !ok {
		return nil
	}
	var out []string
	for _, entry := range rawCreds {
		object, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if c, ok := object["credential"].(string); ok && c != "" {
			out = append(out, c)
		}
	}
	return out
}
