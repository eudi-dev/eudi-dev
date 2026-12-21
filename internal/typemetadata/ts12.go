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
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"unicode/utf8"

	"github.com/eudi-dev/eudi-dev/v3/internal/findings"
)

// SCACategory is the category of an SCA Attestation (EUDI TS12 v1.0.1 §3).
const SCACategory = "urn:eu:europa:ec:eudi:sua:sca"

// TransactionDataType is an entry of transaction_data_types (EUDI TS12
// v1.0.1 §4.1). Each embedded member excludes its _uri counterpart.
type TransactionDataType struct {
	// Schema is a URN of a built-in type in the TS12 examples and an
	// embedded JSON Schema in the §4.1 text, so it keeps its JSON.
	Schema      json.RawMessage        `json:"schema,omitempty"`
	SchemaURI   string                 `json:"schema_uri,omitempty"`
	Claims      []TransactionDataClaim `json:"claims,omitempty"`
	ClaimsURI   string                 `json:"claims_uri,omitempty"`
	UILabels    map[string][]UILabel   `json:"ui_labels,omitempty"`
	UILabelsURI string                 `json:"ui_labels_uri,omitempty"`
}

// RetrievedDocuments are the documents at schema_uri, claims_uri and
// ui_labels_uri of a transaction data type (EUDI TS12 v1.0.1 §4.1).
type RetrievedDocuments struct {
	Schema   json.RawMessage        `json:"schema,omitempty"`
	Claims   []TransactionDataClaim `json:"claims,omitempty"`
	UILabels map[string][]UILabel   `json:"ui_labels,omitempty"`
}

// UILabels is the UI label catalogue of the transaction data type typ,
// embedded or retrieved from ui_labels_uri.
func (m *Metadata) UILabels(typ string) map[string][]UILabel {
	if labels := m.TransactionDataTypes[typ].UILabels; labels != nil {
		return labels
	}
	return m.Retrieved[typ].UILabels
}

// TransactionClaims is the claim metadata of the transaction data type typ,
// embedded or retrieved from claims_uri.
func (m *Metadata) TransactionClaims(typ string) []TransactionDataClaim {
	if claims := m.TransactionDataTypes[typ].Claims; claims != nil {
		return claims
	}
	return m.Retrieved[typ].Claims
}

// The UI elements of EUDI TS12 v1.0.1 §3.3.3.
const (
	LabelAffirmativeAction = "affirmative_action_label"
	LabelDenialAction      = "denial_action_label"
	LabelTransactionTitle  = "transaction_title"
	LabelSecurityHint      = "security_hint"
)

// labelMaxLengths are the maximum string lengths of §3.3.3.
var labelMaxLengths = map[string]int{
	LabelAffirmativeAction: 30,
	LabelDenialAction:      30,
	LabelTransactionTitle:  50,
	LabelSecurityHint:      250,
}

// TransactionDataClaim is the metadata of a payload claim (EUDI TS12 v1.0.1
// §3.3.2).
type TransactionDataClaim struct {
	Path    []any                         `json:"path"`
	Display []TransactionDataClaimDisplay `json:"display,omitempty"`
	// Visualisation is 1 to 4 (§3.3.1).
	Visualisation int `json:"visualisation,omitempty"`
}

// Level is the visualisation level. §3.3.1: "In case no visualisation level
// is set in the metadata for a given leaf parameter, the Wallet Unit SHALL
// apply a default value of 3." A level outside 1 to 4 gets the default too,
// so the parameter stays visible.
func (c TransactionDataClaim) Level() int {
	if c.Visualisation < 1 || c.Visualisation > 4 {
		return 3
	}
	return c.Visualisation
}

// TransactionDataClaimDisplay is a claim label for one language. The TS12
// example calls the language member lang, and SD-JWT VC §5.6.2 calls it
// locale. A document carries both.
type TransactionDataClaimDisplay struct {
	Lang        string `json:"lang,omitempty"`
	Locale      string `json:"locale,omitempty"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
}

// Language is the language tag of the label.
func (d TransactionDataClaimDisplay) Language() string {
	if d.Lang != "" {
		return d.Lang
	}
	return d.Locale
}

// UILabel is a localised UI element string (EUDI TS12 v1.0.1 §3.3.3).
type UILabel struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// MissingDocuments reports whether a document at schema_uri, claims_uri or
// ui_labels_uri is not retrieved yet.
func (m *Metadata) MissingDocuments() bool {
	for typ, entry := range m.TransactionDataTypes {
		if (entry.SchemaURI != "" && entry.Schema == nil && m.Retrieved[typ].Schema == nil) || (entry.ClaimsURI != "" && m.TransactionClaims(typ) == nil) || (entry.UILabelsURI != "" && m.UILabels(typ) == nil) {
			return true
		}
	}
	return false
}

// TransactionDataFindings checks the claim metadata and UI label catalogues
// of an SCA Attestation against EUDI TS12 v1.0.1 §3.3.2, §3.3.3 and §4.1.
func (m *Metadata) TransactionDataFindings() findings.List {
	if !m.IsSCA() {
		return nil
	}
	var list findings.List
	for _, typ := range slices.Sorted(maps.Keys(m.TransactionDataTypes)) {
		entry := m.TransactionDataTypes[typ]
		if entry.Schema != nil && entry.SchemaURI != "" {
			list = append(list, findings.TS12.Protocol("§4.1").Newf("transaction_data_types[%s] has both schema and schema_uri", typ))
		}
		if entry.Claims != nil && entry.ClaimsURI != "" {
			list = append(list, findings.TS12.Protocol("§4.1").Newf("transaction_data_types[%s] has both claims and claims_uri", typ))
		}
		if entry.UILabels != nil && entry.UILabelsURI != "" {
			list = append(list, findings.TS12.Protocol("§4.1").Newf("transaction_data_types[%s] has both ui_labels and ui_labels_uri", typ))
		}
		for _, claim := range m.TransactionClaims(typ) {
			list = append(list, claimFindings(typ, claim)...)
		}
		labels := m.UILabels(typ)
		if labels == nil {
			continue
		}
		if len(labels[LabelAffirmativeAction]) == 0 {
			list = append(list, findings.TS12.Protocol("§3.3.3").Newf("the UI labels of %s have no %s", typ, LabelAffirmativeAction))
		}
		for _, element := range slices.Sorted(maps.Keys(labels)) {
			for _, label := range labels[element] {
				list = append(list, labelFindings(typ, element, label)...)
			}
		}
	}
	return list
}

func claimFindings(typ string, claim TransactionDataClaim) findings.List {
	var list findings.List
	name := fmt.Sprintf("the claim %s of %s", PathString(claim.Path), typ)
	if claim.Visualisation != 0 && (claim.Visualisation < 1 || claim.Visualisation > 4) {
		list = append(list, findings.TS12.Protocol("§3.3.2").Newf("%s has the visualisation %d, which is not between 1 and 4", name, claim.Visualisation))
	}
	for _, display := range claim.Display {
		if display.Language() == "" || display.Label == "" {
			list = append(list, findings.TS12.Protocol("§3.3.2").Newf("%s has a display entry without a language or label", name))
		}
	}
	return list
}

func labelFindings(typ, element string, label UILabel) findings.List {
	var list findings.List
	name := fmt.Sprintf("the %s of %s", element, typ)
	if label.Lang == "" || label.Value == "" {
		list = append(list, findings.TS12.Protocol("§3.3.3").Newf("%s has an entry without lang or value", name))
	}
	if limit, ok := labelMaxLengths[element]; ok && utf8.RuneCountInString(label.Value) > limit {
		list = append(list, findings.TS12.Protocol("§3.3.3").Newf("%s in %q has %d characters, more than the maximum of %d", name, label.Lang, utf8.RuneCountInString(label.Value), limit))
	}
	return list
}

// IsSCA reports whether the metadata marks an SCA Attestation (EUDI TS12
// v1.0.1 §3).
func (m *Metadata) IsSCA() bool {
	return m != nil && m.Category == SCACategory
}

// PayloadParameter is a leaf parameter of a transaction data payload with
// its claim metadata (EUDI TS12 v1.0.1 §3.3.1).
type PayloadParameter struct {
	// Path starts at the transaction data object, as claim metadata paths
	// do, such as payload.payee.name.
	Path  []any
	Value any
	// Claim is nil when the metadata has no claim for the parameter.
	Claim *TransactionDataClaim
}

// PayloadParameters lists the leaf parameters of the payload of data, a
// transaction data object of the type typ. They follow the order of the
// claim metadata, and parameters without metadata come last.
func (m *Metadata) PayloadParameters(typ string, data map[string]any) []PayloadParameter {
	claims := m.TransactionClaims(typ)
	var params []PayloadParameter
	walkLeaves(data["payload"], []any{"payload"}, func(path []any, value any) {
		params = append(params, PayloadParameter{Path: path, Value: value})
	})
	for i := range params {
		for j := range claims {
			if matchesPath(claims[j].Path, params[i].Path) {
				params[i].Claim = &claims[j]
				break
			}
		}
	}
	slices.SortStableFunc(params, func(a, b PayloadParameter) int {
		return claimIndex(claims, a.Claim) - claimIndex(claims, b.Claim)
	})
	return params
}

func claimIndex(claims []TransactionDataClaim, claim *TransactionDataClaim) int {
	for i := range claims {
		if &claims[i] == claim {
			return i
		}
	}
	return len(claims)
}

// walkLeaves visits the leaves of value in key order.
func walkLeaves(value any, path []any, visit func([]any, any)) {
	switch v := value.(type) {
	case map[string]any:
		for _, key := range slices.Sorted(maps.Keys(v)) {
			walkLeaves(v[key], append(slices.Clip(path), key), visit)
		}
	case []any:
		for i, item := range v {
			walkLeaves(item, append(slices.Clip(path), i), visit)
		}
	case nil:
	default:
		visit(path, v)
	}
}

// matchesPath reports whether the claim path pattern selects path. A null
// component selects every array element (SD-JWT VC §5.6.1).
func matchesPath(pattern, path []any) bool {
	if len(pattern) != len(path) {
		return false
	}
	for i, component := range pattern {
		index, isIndex := path[i].(int)
		switch c := component.(type) {
		case string:
			if key, ok := path[i].(string); !ok || key != c {
				return false
			}
		case nil:
			if !isIndex {
				return false
			}
		case float64:
			if !isIndex || float64(index) != c {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// PayloadSchema is the schema of the payload of typ. A string in schema
// names the schema (§3.2 step 3), such as urn:eudi:sca:payment:1 of §4.3. An
// object in schema and a document from schema_uri are JSON Schemas.
func (m *Metadata) PayloadSchema(typ string) (name string, document json.RawMessage) {
	if retrieved := m.Retrieved[typ].Schema; retrieved != nil {
		return "", retrieved
	}
	embedded := m.TransactionDataTypes[typ].Schema
	if json.Unmarshal(embedded, &name) == nil {
		return name, nil
	}
	return "", embedded
}
