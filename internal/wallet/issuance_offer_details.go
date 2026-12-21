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
	"context"
	"sort"

	"github.com/eudi-dev/eudi-dev/v3/internal/consent"
	"github.com/eudi-dev/eudi-dev/v3/internal/dcql"
	"github.com/eudi-dev/eudi-dev/v3/internal/findings"
	"github.com/eudi-dev/eudi-dev/v3/internal/locale"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vc"
)

// describeCredentialOffer shows the offer's own details even when issuer
// metadata cannot be fetched. refusal holds the ARF findings when every
// offered configuration has some. The user picks one configuration, so an
// offer with one acceptable configuration is still shown.
func (w *Wallet) describeCredentialOffer(ctx context.Context, offer *oid4vc.CredentialOffer) (details *consent.OfferDetails, refusal findings.List) {
	if offer == nil {
		return nil, nil
	}
	details = &consent.OfferDetails{
		Issuer: offer.CredentialIssuer,
		Grant:  describeOfferGrant(offer.Grants),
	}
	if offer.Grants.RequiresTxCode() {
		details.TxCode = true
		details.TxCodeHint = offer.Grants.TxCodeHint()
		details.TxCodeInputMode, _ = offer.Grants.TxCode["input_mode"].(string)
		details.TxCodeDescription, _ = offer.Grants.TxCode["description"].(string)
		if length, ok := numericValue(offer.Grants.TxCode["length"]); ok {
			details.TxCodeLength = int(length)
		}
	}

	// The dialog lists the metadata problems. The flow reports them and, in
	// strict mode, refuses.
	images := newOfferImages(ctx)
	var freshness findings.List
	collect := func(problem findings.Finding) error { freshness = append(freshness, problem); return nil }
	metadata, signerChain, err := fetchIssuerMetadataDocument(w.HTTPClient(), offer.CredentialIssuer, w.ARFChecks(), collect)
	if err != nil {
		details.MetadataError = err.Error()
	} else {
		details.IssuerNames, details.IssuerLogo = issuerDisplay(metadata)
		details.IssuerName = details.IssuerNames.In("")
		details.NotificationEndpoint, _ = metadata["notification_endpoint"].(string)
		details.IssuerLogo = w.embedDisplayImage(images, details.IssuerLogo, "issuer_logo")
		details.ARFFindings = w.issuerARFCheck(metadata, signerChain, offer.CredentialConfigurationIDs)
		refusal = details.ARFFindings
		for _, id := range offer.CredentialConfigurationIDs {
			if len(w.issuerARFCheck(metadata, signerChain, []string{id})) == 0 {
				refusal = nil
			}
		}
		details.Findings = append(append(append(freshness, details.ARFFindings...), w.issuerARFAdvisories(metadata)...), w.catalogueFindings(metadata, offer.CredentialConfigurationIDs)...)
	}

	for _, id := range offer.CredentialConfigurationIDs {
		details.Credentials = append(details.Credentials, w.describeConfiguration(images, metadata, id))
	}
	details.Findings = append(details.Findings, images.problems...)
	return details, refusal
}

func describeOfferGrant(grants oid4vc.OfferGrants) string {
	switch {
	case grants.PreAuthorizedCode != "":
		return "pre-authorized code"
	case grants.AuthorizationCode != "" || grants.IssuerState != "":
		return "authorization code"
	default:
		return ""
	}
}

func numericValue(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	}
	return 0, false
}

// issuerDisplay returns the issuer's name in every language and the logo of
// the default display entry (OpenID4VCI 1.0 §12.2.4).
func issuerDisplay(metadata map[string]any) (names locale.Text, logo string) {
	names = displayText(metadata["display"], "name", 0)
	if entry, ok := defaultDisplayEntry(metadata["display"]); ok {
		if logoObj, ok := entry["logo"].(map[string]any); ok {
			logo, _ = logoObj["uri"].(string)
		}
	}
	return names, logo
}

// describeConfiguration keeps unknown configuration IDs, so consent still shows
// everything offered.
func (w *Wallet) describeConfiguration(images *offerImages, metadata map[string]any, id string) consent.OfferedCredential {
	out := consent.OfferedCredential{ID: id}
	configs, _ := metadata["credential_configurations_supported"].(map[string]any)
	config, _ := configs[id].(map[string]any)
	if config == nil {
		return out
	}
	out.Format, _ = config["format"].(string)
	out.VCT, _ = config["vct"].(string)
	out.DocType, _ = config["doctype"].(string)
	// OID4VCI 1.0 §12.2.4 puts the display array and the claims array under
	// credential_metadata, one level below the configuration.
	credentialMetadata, _ := config["credential_metadata"].(map[string]any)
	if entry, ok := defaultDisplayEntry(credentialMetadata["display"]); ok {
		out.Name, _ = entry["name"].(string)
		out.Description, _ = entry["description"].(string)
	}
	out.Claims, out.ClaimDisplayTexts = configurationClaims(credentialMetadata["claims"])
	for path, text := range out.ClaimDisplayTexts {
		if out.ClaimDisplayNames == nil {
			out.ClaimDisplayNames = map[string]string{}
		}
		out.ClaimDisplayNames[path] = text.In("")
	}
	out.Display = w.resolveCredentialDisplay(images, metadata, id)
	return out
}

// displayEntries returns the entries of an OpenID4VCI 1.0 §12.2 display array.
func displayEntries(raw any) []map[string]any {
	list, _ := raw.([]any)
	var entries []map[string]any
	for _, item := range list {
		if entry, ok := item.(map[string]any); ok {
			entries = append(entries, entry)
		}
	}
	return entries
}

func entryLocale(entry map[string]any) string {
	tag, _ := entry["locale"].(string)
	return tag
}

// defaultDisplayEntry is the entry the wallet keeps when it does not know its
// user's languages, as locale.Pick chooses it.
func defaultDisplayEntry(raw any) (map[string]any, bool) {
	return locale.Pick("", displayEntries(raw), entryLocale)
}

// displayText collects one member of every display entry. A positive
// maxRunes bounds each value.
func displayText(raw any, member string, maxRunes int) locale.Text {
	var text locale.Text
	for _, entry := range displayEntries(raw) {
		value, _ := entry[member].(string)
		if maxRunes > 0 {
			value = boundDisplayText(value, maxRunes)
		}
		if value != "" {
			text = append(text, locale.Translation{Lang: entryLocale(entry), Value: value})
		}
	}
	return text
}

// configurationClaims lists the claim paths of a configuration and the
// display names of its claims in every language. OID4VCI 1.0 uses an array of objects with a "path". Earlier
// drafts use a nested object keyed by claim name. Issuers publish both.
func configurationClaims(raw any) (paths []string, displayNames map[string]locale.Text) {
	addDisplayName := func(path string, claim map[string]any) {
		name := displayText(claim["display"], "name", maxDisplayNameRunes)
		if len(name) == 0 {
			return
		}
		if displayNames == nil {
			displayNames = map[string]locale.Text{}
		}
		displayNames[path] = name
	}
	switch claims := raw.(type) {
	case []any:
		for _, entry := range claims {
			claim, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			path, ok := claim["path"].([]any)
			if !ok || len(path) == 0 {
				continue
			}
			name := dcql.ClaimPathString(path)
			paths = append(paths, name)
			addDisplayName(name, claim)
		}
	case map[string]any:
		for name, entry := range claims {
			paths = append(paths, name)
			if claim, ok := entry.(map[string]any); ok {
				addDisplayName(name, claim)
			}
		}
		sort.Strings(paths)
	}
	return paths, displayNames
}
