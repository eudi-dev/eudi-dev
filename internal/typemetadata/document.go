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

package typemetadata

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"maps"
	"slices"
	"strings"
)

// parseDocument decodes a Type Metadata document. A malformed claims property
// makes claim metadata processing fail (§5.6), so it is a ProcessingError.
func parseDocument(body []byte) (Document, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(body, &object); err != nil || object == nil {
		return Document{}, errors.New("the document is not a JSON object")
	}
	var doc Document
	if err := json.Unmarshal(body, &doc); err != nil {
		if _, hasClaims := object["claims"]; hasClaims && claimsMalformed(object["claims"]) {
			return Document{}, processingErrorf("§5.6", "the claims of the Type Metadata are malformed: %v", err)
		}
		return Document{}, err
	}
	if doc.VCT == "" {
		return Document{}, errors.New("vct is missing")
	}
	for _, display := range doc.Display {
		if display.Locale == "" || display.Name == "" {
			return Document{}, errors.New("§5.5: every display entry needs a locale and a name")
		}
	}
	if claim := checkClaims(doc); claim != nil {
		return Document{}, processingErrorf(claim.section, "%s in the Type Metadata of %s", claim.text, doc.VCT)
	}
	return doc, nil
}

func claimsMalformed(raw json.RawMessage) bool {
	var claims []Claim
	return json.Unmarshal(raw, &claims) != nil
}

var integrityHashes = []struct {
	name string
	new  func() hash.Hash
}{
	{"sha256", sha256.New},
	{"sha384", sha512.New384},
	{"sha512", sha512.New},
}

// VerifyIntegrity checks a document against integrity metadata (SD-JWT VC
// §6, with the syntax of W3C SRI §3). It uses the hash expressions of the
// strongest supported algorithm, and any of them may match.
func VerifyIntegrity(document []byte, metadata string) error {
	strongest := -1
	var digests [][]byte
	for _, expression := range strings.Fields(metadata) {
		name, value, ok := strings.Cut(expression, "-")
		if !ok {
			continue
		}
		value, _, _ = strings.Cut(value, "?")
		rank := -1
		for i, h := range integrityHashes {
			if h.name == name {
				rank = i
			}
		}
		if rank < 0 || rank < strongest {
			continue
		}
		if rank > strongest {
			strongest, digests = rank, nil
		}
		if digest, err := base64.StdEncoding.DecodeString(value); err == nil {
			digests = append(digests, digest)
		}
	}
	if strongest < 0 {
		return fmt.Errorf("the integrity metadata %q uses no supported hash algorithm (sha256, sha384, sha512)", metadata)
	}
	h := integrityHashes[strongest].new()
	h.Write(document)
	sum := h.Sum(nil)
	for _, digest := range digests {
		if bytes.Equal(digest, sum) {
			return nil
		}
	}
	return fmt.Errorf("the document does not match the integrity metadata %q", metadata)
}

// Integrity is the sha256 integrity metadata of a document (SD-JWT VC §6).
func Integrity(document []byte) string {
	sum := sha256.Sum256(document)
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

// IntegrityClaims are the #integrity claims of a credential: vct#integrity
// for its Type Metadata (§6) and one claim for each document linked from
// transaction_data_types (EUDI TS12 v1.0.1 §4.1.2).
type IntegrityClaims struct {
	VCT string
	// References maps a claim name without its #integrity suffix, such as
	// transaction_data_types['urn:eudi:sca:payment:1'].ui_labels_uri, to its
	// integrity metadata.
	References map[string]string
}

// IntegrityClaimsOf reads the #integrity claims of a credential payload.
func IntegrityClaimsOf(payload map[string]any) IntegrityClaims {
	claims := IntegrityClaims{}
	for name, value := range payload {
		text, _ := value.(string)
		ref, ok := strings.CutSuffix(name, "#integrity")
		switch {
		case !ok || text == "":
		case ref == "vct":
			claims.VCT = text
		case strings.HasPrefix(ref, "transaction_data_types["):
			if claims.References == nil {
				claims.References = map[string]string{}
			}
			claims.References[ref] = text
		}
	}
	return claims
}

// reference is the integrity metadata for the document at member of the
// transaction data type typ. §4.1.2 addresses the type with
// bracket notation, as in transaction_data_types['urn:eudi:sca:payment:1'].
func (c IntegrityClaims) reference(typ, member string) string {
	return c.References["transaction_data_types['"+typ+"']."+member]
}

// Key identifies the claims, so credentials with the same claims share their
// Type Metadata.
func (c IntegrityClaims) Key() string {
	names := slices.Sorted(maps.Keys(c.References))
	parts := []string{c.VCT}
	for _, name := range names {
		parts = append(parts, name+"="+c.References[name])
	}
	return strings.Join(parts, "\n")
}
