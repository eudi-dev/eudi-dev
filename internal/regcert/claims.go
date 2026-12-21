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

package regcert

import (
	"encoding/json"
	"strings"

	"github.com/eudi-dev/eudi-dev/v3/internal/jsonutil"
	"github.com/eudi-dev/eudi-dev/v3/internal/locale"
)

func numberClaim(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

func nonEmptyList(v any) bool {
	list, ok := v.([]any)
	return ok && len(list) > 0
}

// ETSI TS 119 475 permits one or more contact addresses.
func hasContact(v any) bool {
	if jsonutil.Text(v) != "" {
		return true
	}
	return nonEmptyList(v)
}

func hasSupervisoryAuthority(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	return jsonutil.Text(m["email"]) != "" || jsonutil.Text(m["phone"]) != "" || jsonutil.Text(m["uri"]) != ""
}

// InfoEntries reads a verifier_info or issuer_info array. Plain request
// parameters carry verifier_info as a JSON string. issuer_info has the
// structure of verifier_info (ETSI TS 119 472-3 V1.1.1 ISS-MDATA-REG_CERT-4.2.3-03).
func InfoEntries(payload map[string]any, name string) []map[string]any {
	if payload == nil {
		return nil
	}
	raw := payload[name]
	if encoded, ok := raw.(string); ok && encoded != "" {
		var decoded any
		if err := json.Unmarshal([]byte(encoded), &decoded); err == nil {
			raw = decoded
		}
	}
	list, _ := raw.([]any)
	entries := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if entry, ok := item.(map[string]any); ok {
			entries = append(entries, entry)
		}
	}
	return entries
}

// purposeTexts reads purposes. Certificate entries use value, and the TS5
// data model uses content. An array of entries with lang is one purpose in
// several languages. Plain strings are purposes without a language tag.
func purposeTexts(raw any) []locale.Text {
	switch value := raw.(type) {
	case string:
		if v := strings.TrimSpace(value); v != "" {
			return []locale.Text{locale.Plain(v)}
		}
	case []any:
		var texts []locale.Text
		var translations locale.Text
		for _, item := range value {
			switch entry := item.(type) {
			case string:
				if v := strings.TrimSpace(entry); v != "" {
					texts = append(texts, locale.Plain(v))
				}
			case []any:
				// srv_description nests each description in its own array
				// (ETSI TS 119 475 V1.2.1 Annex C).
				texts = append(texts, purposeTexts(entry)...)
			case map[string]any:
				text, _ := entry["value"].(string)
				if text == "" {
					text, _ = entry["content"].(string)
				}
				if text = strings.TrimSpace(text); text != "" {
					lang, _ := entry["lang"].(string)
					translations = append(translations, locale.Translation{Lang: lang, Value: text})
				}
			}
		}
		if len(translations) > 0 {
			texts = append(texts, translations)
		}
		return texts
	}
	return nil
}
