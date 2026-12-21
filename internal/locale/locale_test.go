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

package locale

import "testing"

func TestTextIn(t *testing.T) {
	german := Text{{"de", "Bezahlen"}, {"en", "Pay"}, {"fr", "Payer"}}
	for _, tc := range []struct {
		name   string
		accept string
		text   Text
		want   string
	}{
		{"no header falls back to English", "", german, "Pay"},
		{"exact language", "fr", german, "Payer"},
		{"region matches the bare language", "de-AT,de;q=0.9", german, "Bezahlen"},
		{"bare language matches a region", "de", Text{{"en", "Pay"}, {"de-DE", "Bezahlen"}}, "Bezahlen"},
		{"quality order", "fr;q=0.5,de;q=0.8", german, "Bezahlen"},
		{"q=0 excludes a language", "de;q=0,fr", german, "Payer"},
		{"only excluded languages fall back to English", "de;q=0", german, "Pay"},
		{"malformed header falls back to English", "!!!", german, "Pay"},
		{"wildcard falls back to English", "*", german, "Pay"},
		{"unrelated language falls back to English", "ja", german, "Pay"},
		{"low confidence match is no match", "zh-TW", Text{{"en", "Pay"}, {"zh-CN", "付款"}}, "Pay"},
		{"without English the first entry", "ja", Text{{"de", "Bezahlen"}, {"fr", "Payer"}}, "Bezahlen"},
		{"English region counts as English", "ja", Text{{"de", "Bezahlen"}, {"en-GB", "Pay"}}, "Pay"},
		{"unparseable tags are skipped", "de", Text{{"not a tag", "?"}, {"de", "Bezahlen"}}, "Bezahlen"},
		{"plain string", "de", Plain("Pay"), "Pay"},
		{"empty text", "de", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.text.In(tc.accept); got != tc.want {
				t.Errorf("In(%q) = %q, want %q", tc.accept, got, tc.want)
			}
		})
	}
}
