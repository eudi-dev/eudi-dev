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
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const paymentType = "urn:eudi:sca:payment:1"

const uiLabelsCatalogue = `{"affirmative_action_label":[{"lang":"en","value":"Confirm payment"}],"transaction_title":[{"lang":"en","value":"Your payment"}]}`

const claimsCatalogue = `[{"path":["payload","payee","name"],"visualisation":1,"display":[{"locale":"en","label":"Payee"},{"locale":"de","label":"Empfänger"}]}]`

func scaTypeServer(t *testing.T, paymentEntry string) *typeServer {
	t.Helper()
	return newTypeServer(t, map[string]string{
		"/type":   `{"vct":"{base}/type","category":"urn:eu:europa:ec:eudi:sua:sca","transaction_data_types":{"` + paymentType + `":` + paymentEntry + `}}`,
		"/labels": uiLabelsCatalogue,
		"/claims": claimsCatalogue,
	})
}

// EUDI TS12 v1.0.1 §4.1: ui_labels_uri "references a JSON document
// containing a catalogue". §4.1.2: the wallet "SHALL verify the integrity of
// the retrieved document" when the credential has an #integrity claim for it.
func TestResolveRetrievesTheUILabelsOfUILabelsURI(t *testing.T) {
	ts := scaTypeServer(t, `{"schema":"`+paymentType+`","ui_labels_uri":"{base}/labels"}`)
	claim := "transaction_data_types['" + paymentType + "'].ui_labels_uri"
	tests := []struct {
		name      string
		integrity string
		want      string
	}{
		{"without an integrity claim", "", "Confirm payment"},
		{"with a matching integrity claim", sri(uiLabelsCatalogue), "Confirm payment"},
		{"with a mismatching integrity claim", sri("other"), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var failed []string
			resolver := ts.resolver()
			resolver.OnRetrieval = func(r Retrieval) {
				if r.Err != nil {
					failed = append(failed, r.URL)
				}
			}
			integrity := IntegrityClaims{}
			if tt.integrity != "" {
				integrity.References = map[string]string{claim: tt.integrity}
			}
			metadata, err := resolver.Resolve(ts.URL+"/type", integrity)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			labels := metadata.UILabels(paymentType)
			got := ""
			if values := labels[LabelAffirmativeAction]; len(values) > 0 {
				got = values[0].Value
			}
			if got != tt.want {
				t.Errorf("affirmative_action_label = %q, want %q", got, tt.want)
			}
			if missing := tt.want == ""; metadata.MissingDocuments() != missing || (len(failed) > 0) != missing {
				t.Errorf("MissingDocuments = %v, failed retrievals %v", metadata.MissingDocuments(), failed)
			}
		})
	}
}

// §4.1: claims_uri "references a JSON document containing an array of
// objects" with the claim metadata. §4.1.2 applies as for ui_labels_uri.
func TestResolveRetrievesTheClaimsOfClaimsURI(t *testing.T) {
	ts := scaTypeServer(t, `{"schema":"`+paymentType+`","claims_uri":"{base}/claims"}`)
	claim := "transaction_data_types['" + paymentType + "'].claims_uri"
	for _, tt := range []struct {
		name      string
		integrity string
		want      string
	}{
		{"without an integrity claim", "", "Empfänger"},
		{"with a matching integrity claim", sri(claimsCatalogue), "Empfänger"},
		{"with a mismatching integrity claim", sri("other"), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			integrity := IntegrityClaims{}
			if tt.integrity != "" {
				integrity.References = map[string]string{claim: tt.integrity}
			}
			metadata, err := ts.resolver().Resolve(ts.URL+"/type", integrity)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			got := ""
			if claims := metadata.TransactionClaims(paymentType); len(claims) == 1 && len(claims[0].Display) == 2 {
				got = claims[0].Display[1].Label
			}
			if got != tt.want {
				t.Errorf("label = %q, want %q", got, tt.want)
			}
			if missing := tt.want == ""; metadata.MissingDocuments() != missing {
				t.Errorf("MissingDocuments = %v, want %v", metadata.MissingDocuments(), missing)
			}
		})
	}
}

const paymentSchema = `{"type":"object","required":["amount"]}`

// §4.1: schema_uri "references a [JSON Schema] defining the structure of the
// payload object". §4.1.2 applies as for ui_labels_uri.
func TestResolveRetrievesTheSchemaOfSchemaURI(t *testing.T) {
	ts := scaTypeServer(t, `{"schema_uri":"{base}/schema"}`)
	ts.docs["/schema"] = paymentSchema
	claim := "transaction_data_types['" + paymentType + "'].schema_uri"
	for _, tt := range []struct {
		name      string
		integrity string
		want      string
	}{
		{"without an integrity claim", "", paymentSchema},
		{"with a matching integrity claim", sri(paymentSchema), paymentSchema},
		{"with a mismatching integrity claim", sri("other"), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			integrity := IntegrityClaims{}
			if tt.integrity != "" {
				integrity.References = map[string]string{claim: tt.integrity}
			}
			metadata, err := ts.resolver().Resolve(ts.URL+"/type", integrity)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if name, document := metadata.PayloadSchema(paymentType); name != "" || string(document) != tt.want {
				t.Errorf("PayloadSchema = %q, %s, want the document %s", name, document, tt.want)
			}
			if missing := tt.want == ""; metadata.MissingDocuments() != missing {
				t.Errorf("MissingDocuments = %v, want %v", metadata.MissingDocuments(), missing)
			}
		})
	}
}

// §3.2 step 3 takes the schema URI from schema. §4.3 names the built-in
// types by URN.
func TestPayloadSchema(t *testing.T) {
	for _, tt := range []struct {
		name       string
		schema     string
		schemaName string
		document   string
	}{
		{"a URN", `"` + paymentType + `"`, paymentType, ""},
		{"a URL", `"https://issuer.example/schema"`, "https://issuer.example/schema", ""},
		{"a schema object", `{"type":"object"}`, "", `{"type":"object"}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			metadata := &Metadata{TransactionDataTypes: map[string]TransactionDataType{paymentType: {Schema: []byte(tt.schema)}}}
			name, document := metadata.PayloadSchema(paymentType)
			if name != tt.schemaName || string(document) != tt.document {
				t.Errorf("PayloadSchema = %q, %s, want %q, %s", name, document, tt.schemaName, tt.document)
			}
		})
	}
}

// §3.3.1: the dialog shows every leaf parameter of the payload with the
// level of its claim metadata, and level 3 when the metadata sets none.
func TestPayloadParameters(t *testing.T) {
	metadata := &Metadata{TransactionDataTypes: map[string]TransactionDataType{paymentType: {Claims: []TransactionDataClaim{
		{Path: []any{"payload", "payee", "name"}, Visualisation: 1},
		{Path: []any{"payload", "amount"}},
		{Path: []any{"payload", "items", nil, "id"}, Visualisation: 4},
		{Path: []any{"payload", "codes", float64(1)}, Visualisation: 2},
	}}}}
	data := map[string]any{
		"type": paymentType,
		"payload": map[string]any{
			"amount":   12.5,
			"currency": "EUR",
			"payee":    map[string]any{"name": "Acme", "id": "DE01"},
			"items":    []any{map[string]any{"id": "a"}, map[string]any{"id": "b"}},
			"codes":    []any{"x", "y"},
			"note":     nil,
		},
	}
	var got []string
	for _, param := range metadata.PayloadParameters(paymentType, data) {
		level := 3
		if param.Claim != nil {
			level = param.Claim.Level()
		}
		got = append(got, fmt.Sprintf("%s=%v@%d", PathString(param.Path), param.Value, level))
	}
	want := []string{
		"payload.payee.name=Acme@1",
		"payload.amount=12.5@3",
		"payload.items[0].id=a@4",
		"payload.items[1].id=b@4",
		"payload.codes[1]=y@2",
		"payload.codes[0]=x@3",
		"payload.currency=EUR@3",
		"payload.payee.id=DE01@3",
	}
	if !slices.Equal(got, want) {
		t.Errorf("parameters =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A catalogue without integrity metadata limits the freshness of the
// metadata like a Type Metadata document does (§5.3.4).
func TestResolveLimitsTheFreshnessByTheUILabels(t *testing.T) {
	ts := scaTypeServer(t, `{"schema":"`+paymentType+`","ui_labels_uri":"{base}/labels"}`)
	ts.header.Set("Cache-Control", "max-age=60")
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	resolver := ts.resolver()
	resolver.Now = func() time.Time { return now }

	vctIntegrity := sri(ts.body(ts.docs["/type"]))
	metadata, err := resolver.Resolve(ts.URL+"/type", IntegrityClaims{VCT: vctIntegrity})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if want := now.Add(time.Minute); !metadata.Expires.Equal(want) {
		t.Errorf("Expires = %v, want %v", metadata.Expires, want)
	}

	pinned := IntegrityClaims{VCT: vctIntegrity, References: map[string]string{"transaction_data_types['" + paymentType + "'].ui_labels_uri": sri(uiLabelsCatalogue)}}
	if metadata, err = resolver.Resolve(ts.URL+"/type", pinned); err != nil || !metadata.Expires.IsZero() {
		t.Errorf("Resolve with integrity for every document: Expires = %v, err = %v, want no expiry", metadata.Expires, err)
	}
}

// §4.1: ui_labels "MUST NOT be used if ui_labels_uri is present". The
// embedded catalogue applies, and the wallet retrieves nothing.
func TestResolveKeepsTheEmbeddedUILabelsNextToUILabelsURI(t *testing.T) {
	ts := scaTypeServer(t, `{"schema":"`+paymentType+`","ui_labels_uri":"{base}/missing","ui_labels":{"affirmative_action_label":[{"lang":"en","value":"Pay"}]}}`)
	metadata, err := ts.resolver().Resolve(ts.URL+"/type", IntegrityClaims{})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got := metadata.UILabels(paymentType)[LabelAffirmativeAction]; len(got) != 1 || got[0].Value != "Pay" {
		t.Errorf("affirmative_action_label = %+v, want the embedded label", got)
	}
	if list := metadata.TransactionDataFindings(); len(list) != 1 || !strings.Contains(list[0].String(), "has both ui_labels and ui_labels_uri") {
		t.Errorf("findings = %v, want the §4.1 finding", list.Texts())
	}
}

// §3.3.3: affirmative_action_label is REQUIRED, every entry has lang and
// value, and the values have maximum lengths. §3.3.2: a claim has a
// visualisation between 1 and 4 and labels with a language. §4.1: an
// embedded member excludes its _uri counterpart.
func TestTransactionDataFindings(t *testing.T) {
	sca := func(labels map[string][]UILabel) *Metadata {
		return &Metadata{Category: SCACategory, TransactionDataTypes: map[string]TransactionDataType{paymentType: {UILabels: labels}}}
	}
	confirm := []UILabel{{Lang: "en", Value: "Confirm"}}
	withClaim := func(claim TransactionDataClaim) *Metadata {
		return &Metadata{Category: SCACategory, TransactionDataTypes: map[string]TransactionDataType{paymentType: {Claims: []TransactionDataClaim{claim}}}}
	}
	tests := []struct {
		name     string
		metadata *Metadata
		want     string
	}{
		{"complete labels", sca(map[string][]UILabel{LabelAffirmativeAction: confirm, LabelSecurityHint: {{Lang: "en", Value: strings.Repeat("x", 250)}}}), ""},
		{"no affirmative label", sca(map[string][]UILabel{LabelDenialAction: {{Lang: "en", Value: "Cancel"}}}), "have no affirmative_action_label"},
		{"an entry without lang", sca(map[string][]UILabel{LabelAffirmativeAction: {{Value: "Confirm"}}}), "has an entry without lang or value"},
		{"a long title", sca(map[string][]UILabel{LabelAffirmativeAction: confirm, LabelTransactionTitle: {{Lang: "de", Value: strings.Repeat("ä", 51)}}}), `the transaction_title of urn:eudi:sca:payment:1 in "de" has 51 characters, more than the maximum of 50`},
		{"no catalogue", sca(nil), ""},
		{"schema and schema_uri", &Metadata{Category: SCACategory, TransactionDataTypes: map[string]TransactionDataType{paymentType: {Schema: []byte(`"` + paymentType + `"`), SchemaURI: "https://issuer.example/schema"}}}, "has both schema and schema_uri"},
		{"claims and claims_uri", &Metadata{Category: SCACategory, TransactionDataTypes: map[string]TransactionDataType{paymentType: {Claims: []TransactionDataClaim{}, ClaimsURI: "https://issuer.example/claims"}}}, "has both claims and claims_uri"},
		{"a visualisation out of range", withClaim(TransactionDataClaim{Path: []any{"payload", "amount"}, Visualisation: 5}), "the claim payload.amount of urn:eudi:sca:payment:1 has the visualisation 5"},
		{"a display entry without a label", withClaim(TransactionDataClaim{Path: []any{"payload", "amount"}, Display: []TransactionDataClaimDisplay{{Lang: "en"}}}), "has a display entry without a language or label"},
		{"a display entry with locale only", withClaim(TransactionDataClaim{Path: []any{"payload", "amount"}, Display: []TransactionDataClaimDisplay{{Locale: "en", Label: "Amount"}}}), ""},
		{"labels of a credential that is no SCA Attestation", &Metadata{TransactionDataTypes: map[string]TransactionDataType{paymentType: {UILabels: map[string][]UILabel{}}}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list := tt.metadata.TransactionDataFindings()
			if tt.want == "" {
				if len(list) > 0 {
					t.Errorf("findings = %v, want none", list.Texts())
				}
				return
			}
			if len(list) != 1 || !strings.Contains(list[0].String(), tt.want) {
				t.Errorf("findings = %v, want one with %q", list.Texts(), tt.want)
			}
		})
	}
}

func TestIntegrityClaimsOf(t *testing.T) {
	claims := IntegrityClaimsOf(map[string]any{
		"vct":           "https://issuer.example/type",
		"vct#integrity": "sha256-a",
		"transaction_data_types['" + paymentType + "'].ui_labels_uri#integrity": "sha256-b",
		"name": "Alice",
	})
	if claims.VCT != "sha256-a" || claims.reference(paymentType, "ui_labels_uri") != "sha256-b" || len(claims.References) != 1 {
		t.Errorf("IntegrityClaimsOf = %+v", claims)
	}
}
