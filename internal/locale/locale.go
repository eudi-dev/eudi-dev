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

// Package locale picks the translation that matches the user's languages.
// Browsers send them in Accept-Language (RFC 9110 §12.5.4). Translations
// carry BCP 47 language tags (RFC 5646).
package locale

import "golang.org/x/text/language"

// Pick returns the entry whose language best matches accept, an
// Accept-Language value. Matches below High confidence, such as zh-TW for
// zh-CN, do not count. Without a match it returns the first English entry,
// else the first entry. ok is false for no entries.
func Pick[T any](accept string, entries []T, lang func(T) string) (entry T, ok bool) {
	if len(entries) == 0 {
		return entry, false
	}
	var supported []language.Tag
	var indices []int
	for i, e := range entries {
		tag, err := language.Parse(lang(e))
		if err != nil {
			continue
		}
		supported = append(supported, tag)
		indices = append(indices, i)
	}
	if desired, _, err := language.ParseAcceptLanguage(accept); err == nil && len(desired) > 0 && len(supported) > 0 {
		if _, i, confidence := language.NewMatcher(supported).Match(desired...); confidence >= language.High {
			return entries[indices[i]], true
		}
	}
	for i, tag := range supported {
		if base, _ := tag.Base(); base.String() == "en" {
			return entries[indices[i]], true
		}
	}
	return entries[0], true
}

// Translation is a string in one language. A string without a language tag
// has an empty Lang.
type Translation struct {
	Lang  string `json:"lang,omitempty"`
	Value string `json:"value"`
}

// Text is a string in one or more languages.
type Text []Translation

// Plain is a string without a language tag.
func Plain(value string) Text {
	return Text{{Value: value}}
}

// In returns the translation that matches accept, as Pick chooses it.
func (t Text) In(accept string) string {
	chosen, _ := Pick(accept, t, func(t Translation) string { return t.Lang })
	return chosen.Value
}

// Strings returns each text in the language that matches accept.
func Strings(texts []Text, accept string) []string {
	out := make([]string, len(texts))
	for i, text := range texts {
		out[i] = text.In(accept)
	}
	return out
}
