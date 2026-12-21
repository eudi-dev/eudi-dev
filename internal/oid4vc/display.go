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

package oid4vc

import "github.com/eudi-dev/eudi-dev/v3/internal/locale"

// CredentialDisplay is an OpenID4VCI 1.0 §12.2.4 display entry in the flat
// form stored with a credential in the wallet, so the card renders without
// contacting the issuer. An image field holds a data URI or an "asset:"
// reference fetched once at issuance. With --adhoc-display-images it holds the
// issuer's https URL instead.
type CredentialDisplay struct {
	Name            string `json:"name,omitempty"`
	Description     string `json:"description,omitempty"`
	Locale          string `json:"locale,omitempty"`
	LogoURI         string `json:"logo_uri,omitempty"`
	LogoAltText     string `json:"logo_alt_text,omitempty"`
	BackgroundColor string `json:"background_color,omitempty"`
	TextColor       string `json:"text_color,omitempty"`
	BackgroundURI   string `json:"background_uri,omitempty"`
	// Translations holds the name and description of every display entry,
	// so the wallet shows the language its user asks for. The images and
	// colors are those of the entry in Name.
	Translations []DisplayTranslation `json:"translations,omitempty"`
}

// DisplayTranslation is the text of one display entry.
type DisplayTranslation struct {
	Locale      string `json:"locale,omitempty"`
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
}

// In returns a copy whose text is the translation matching accept, an
// Accept-Language value.
func (d CredentialDisplay) In(accept string) CredentialDisplay {
	if chosen, ok := locale.Pick(accept, d.Translations, func(t DisplayTranslation) string { return t.Locale }); ok {
		d.Name, d.Description, d.Locale = chosen.Name, chosen.Description, chosen.Locale
	}
	d.Translations = nil
	return d
}
