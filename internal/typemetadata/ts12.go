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
	"strings"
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

// UILabels is the UI label catalogue of the transaction data type typ,
// embedded or retrieved from ui_labels_uri.
func (m *Metadata) UILabels(typ string) map[string][]UILabel {
	if labels := m.TransactionDataTypes[typ].UILabels; labels != nil {
		return labels
	}
	return m.RetrievedUILabels[typ]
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
	// Visualisation is 1 to 4. A wallet applies 3 when it is absent.
	Visualisation int `json:"visualisation,omitempty"`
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

// UILabel is a localised UI element string (EUDI TS12 v1.0.1 §3.3.3).
type UILabel struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// LabelText is the English label, or the first one.
func LabelText(labels []UILabel) string {
	for _, label := range labels {
		if label.Lang == "en" || strings.HasPrefix(label.Lang, "en-") {
			return label.Value
		}
	}
	if len(labels) == 0 {
		return ""
	}
	return labels[0].Value
}

// MissingUILabels reports whether a catalogue that ui_labels_uri references
// is not retrieved yet.
func (m *Metadata) MissingUILabels() bool {
	for typ, entry := range m.TransactionDataTypes {
		if entry.UILabelsURI != "" && m.UILabels(typ) == nil {
			return true
		}
	}
	return false
}

// UILabelFindings checks the UI label catalogues of an SCA Attestation
// against EUDI TS12 v1.0.1 §3.3.3 and §4.1.
func (m *Metadata) UILabelFindings() findings.List {
	if !m.IsSCA() {
		return nil
	}
	var list findings.List
	for _, typ := range slices.Sorted(maps.Keys(m.TransactionDataTypes)) {
		entry := m.TransactionDataTypes[typ]
		if entry.UILabels != nil && entry.UILabelsURI != "" {
			list = append(list, findings.TS12.Protocol("§4.1").Newf("transaction_data_types[%s] has both ui_labels and ui_labels_uri", typ))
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
