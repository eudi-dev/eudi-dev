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

// Package typemetadata retrieves and processes SD-JWT VC Type Metadata
// (draft-ietf-oauth-sd-jwt-vc-19 §5). A type is retrievable when its vct is
// an HTTPS URL (§5.3.1). The package has no registry, so a chain that extends
// a URN type cannot be processed.
package typemetadata

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/eudi-dev/eudi-dev/v3/internal/findings"
	"github.com/eudi-dev/eudi-dev/v3/internal/format"
)

// Document is a Type Metadata document (§5.2).
type Document struct {
	VCT              string    `json:"vct"`
	Name             string    `json:"name,omitempty"`
	Description      string    `json:"description,omitempty"`
	Extends          string    `json:"extends,omitempty"`
	ExtendsIntegrity string    `json:"extends#integrity,omitempty"`
	Display          []Display `json:"display,omitempty"`
	Claims           []Claim   `json:"claims,omitempty"`
	// Category and TransactionDataTypes are EUDI TS12 v1.0.1 §4.1 members.
	Category             string                         `json:"category,omitempty"`
	TransactionDataTypes map[string]TransactionDataType `json:"transaction_data_types,omitempty"`
}

// Display is the display metadata of a type for one locale (§5.5).
type Display struct {
	Locale      string `json:"locale"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// Claim is the metadata of the claims selected by Path (§5.6).
type Claim struct {
	Path      []any          `json:"path"`
	Display   []ClaimDisplay `json:"display,omitempty"`
	Mandatory *bool          `json:"mandatory,omitempty"`
	SD        string         `json:"sd,omitempty"`
	SVGID     string         `json:"svg_id,omitempty"`
}

// ClaimDisplay is the display metadata of a claim for one locale (§5.6.2).
type ClaimDisplay struct {
	Locale      string `json:"locale"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
}

// Metadata is the Type Metadata of a type after applying its extensions
// (§5.4).
type Metadata struct {
	// Types lists the type and every type it extends, nearest first.
	Types   []string  `json:"types"`
	Display []Display `json:"display,omitempty"`
	Claims  []Claim   `json:"claims,omitempty"`
	// Category and TransactionDataTypes come from the nearest type that sets
	// them.
	Category             string                         `json:"category,omitempty"`
	TransactionDataTypes map[string]TransactionDataType `json:"transaction_data_types,omitempty"`
	// Retrieved holds the documents linked from transaction_data_types, by
	// transaction data type.
	Retrieved map[string]RetrievedDocuments `json:"retrieved,omitempty"`
	// Expires is when the documents must be retrieved again (RFC 9111). It is
	// zero when integrity metadata covers every document (§5.3.4).
	Expires time.Time `json:"expires,omitzero"`
}

// Stale reports whether the metadata is past its freshness lifetime.
func (m *Metadata) Stale(now time.Time) bool {
	return !m.Expires.IsZero() && !now.Before(m.Expires)
}

// Retrieval is one document request, for the activity log.
type Retrieval struct {
	URL    string
	Status int
	Body   string
	Err    error
}

// RetrievalError means the Type Metadata is not available. The wallet does
// not require Type Metadata, so the credential stays usable without it.
type RetrievalError struct{ finding findings.Finding }

func (e *RetrievalError) Error() string             { return e.finding.String() }
func (e *RetrievalError) Finding() findings.Finding { return e.finding }

// ProcessingError means the Type Metadata was retrieved but its processing
// failed. §5.7 and §7.4 require rejecting the credential.
type ProcessingError struct{ finding findings.Finding }

func (e *ProcessingError) Error() string             { return e.finding.String() }
func (e *ProcessingError) Finding() findings.Finding { return e.finding }

// retrievalErrorf and processingErrorf cite a section of SD-JWT VC. An empty
// section marks a limit of this wallet.
func retrievalErrorf(section, format string, args ...any) error {
	return &RetrievalError{finding: sdJWTVCFinding(section, fmt.Sprintf(format, args...))}
}

func processingErrorf(section, format string, args ...any) error {
	return &ProcessingError{finding: sdJWTVCFinding(section, fmt.Sprintf(format, args...))}
}

func sdJWTVCFinding(section, text string) findings.Finding {
	if section == "" {
		return findings.Uncited(text)
	}
	return findings.SDJWTVC.Protocol(section).New(text)
}

// IsRetrievable reports whether Type Metadata can be retrieved for vct
// (§5.3.1).
func IsRetrievable(vct string) bool {
	u, err := url.Parse(vct)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

const (
	// maxChain bounds the extends chain. §7.4 forbids cycles, and the bound
	// also stops a long chain.
	maxChain = 10
	// maxRedirects is the redirect limit §3 requires.
	maxRedirects = 5
)

// Resolver retrieves Type Metadata.
type Resolver struct {
	Client *http.Client
	// OnRetrieval, if set, receives every document request.
	OnRetrieval func(Retrieval)
	// Now defaults to time.Now.
	Now func() time.Time
}

// Resolve retrieves the Type Metadata of vct and of every type it extends,
// and applies the extensions. It also retrieves the documents linked from
// transaction_data_types (EUDI TS12 v1.0.1 §4.1). integrity holds
// the #integrity claims of the credential.
func (r Resolver) Resolve(vct string, integrity IntegrityClaims) (*Metadata, error) {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	var docs []Document
	var expires time.Time
	seen := map[string]bool{}
	ref, refIntegrity := vct, integrity.VCT
	for {
		if seen[ref] {
			return nil, processingErrorf("§7.4", "the type %s extends itself through %s", vct, ref)
		}
		if len(docs) == maxChain {
			return nil, processingErrorf("", "the type %s extends more than %d types, the most this wallet follows", vct, maxChain)
		}
		seen[ref] = true
		doc, lifetime, err := r.fetch(ref, refIntegrity, now())
		if err != nil {
			return nil, err
		}
		if refIntegrity == "" {
			expires = earliest(expires, lifetime)
		}
		docs = append(docs, doc)
		if doc.Extends == "" {
			break
		}
		ref, refIntegrity = doc.Extends, doc.ExtendsIntegrity
	}
	m, err := merge(docs, expires)
	if err != nil {
		return nil, err
	}
	r.retrieveTransactionDocuments(m, integrity, now())
	return m, nil
}

// retrieveTransactionDocuments retrieves the payload schema, the claim
// metadata and the UI label catalogue linked from each transaction data
// type. A document that is not available leaves the type
// without it, and the wallet tries again at the next refresh.
func (r Resolver) retrieveTransactionDocuments(m *Metadata, integrity IntegrityClaims, now time.Time) {
	for typ, entry := range m.TransactionDataTypes {
		retrieved := m.Retrieved[typ]
		if entry.SchemaURI != "" && entry.Schema == nil {
			retrieveInto(r, m, entry.SchemaURI, integrity.reference(typ, "schema_uri"), "payload schema", now, &retrieved.Schema)
		}
		if entry.ClaimsURI != "" && entry.Claims == nil {
			retrieveInto(r, m, entry.ClaimsURI, integrity.reference(typ, "claims_uri"), "claim metadata", now, &retrieved.Claims)
		}
		if entry.UILabelsURI != "" && entry.UILabels == nil {
			retrieveInto(r, m, entry.UILabelsURI, integrity.reference(typ, "ui_labels_uri"), "UI labels", now, &retrieved.UILabels)
		}
		if retrieved.Schema != nil || retrieved.Claims != nil || retrieved.UILabels != nil {
			if m.Retrieved == nil {
				m.Retrieved = map[string]RetrievedDocuments{}
			}
			m.Retrieved[typ] = retrieved
		}
	}
}

// retrieveInto decodes the document at ref into target. A failed retrieval
// leaves target unchanged.
func retrieveInto[T any](r Resolver, m *Metadata, ref, integrity, noun string, now time.Time, target *T) {
	var document T
	lifetime, err := r.get(ref, integrity, noun, now, func(body []byte) error {
		return json.Unmarshal(body, &document)
	})
	if err != nil {
		return
	}
	if integrity == "" {
		m.Expires = earliest(m.Expires, lifetime)
	}
	*target = document
}

// earliest is the earlier of two freshness lifetimes. Zero means none.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

// fetch retrieves one Type Metadata document (§3, §5.3.1) and returns it with
// the end of its freshness lifetime.
func (r Resolver) fetch(ref, integrity string, now time.Time) (Document, time.Time, error) {
	var doc Document
	lifetime, err := r.get(ref, integrity, "Type Metadata", now, func(body []byte) error {
		parsed, err := parseDocument(body)
		if processing := (*ProcessingError)(nil); errors.As(err, &processing) {
			return err
		}
		if err != nil {
			return retrievalErrorf("§5.2", "the Type Metadata at %s: %v", ref, err)
		}
		// §5.3: the vct of the document must be identical to the reference.
		if parsed.VCT != ref {
			return retrievalErrorf("§5.3", "the Type Metadata at %s describes the type %q", ref, parsed.VCT)
		}
		doc = parsed
		return nil
	})
	return doc, lifetime, err
}

// get retrieves a JSON document over HTTPS (§3, §5.3.1), checks it against
// integrity (§6) and hands it to parse. It returns the end of the document's
// freshness lifetime. noun names the document in errors.
func (r Resolver) get(ref, integrity, noun string, now time.Time, parse func([]byte) error) (time.Time, error) {
	if !IsRetrievable(ref) {
		return time.Time{}, retrievalErrorf("§5.3.1", "the wallet retrieves %s only from an HTTPS URL, not from %s", noun, ref)
	}
	client := *r.Client
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return fmt.Errorf("more than %d redirects", maxRedirects)
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("a redirect to %s does not use HTTPS", req.URL.Redacted())
		}
		return nil
	}
	retrieval := Retrieval{URL: ref}
	report := func(err error) error {
		retrieval.Err = err
		if r.OnRetrieval != nil {
			r.OnRetrieval(retrieval)
		}
		return err
	}

	req, err := http.NewRequest(http.MethodGet, ref, nil)
	if err != nil {
		return time.Time{}, report(retrievalErrorf("§5.3.1", "requesting %s: %v", ref, err))
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return time.Time{}, report(retrievalErrorf("§5.3.1", "retrieving %s: %v", ref, err))
	}
	defer resp.Body.Close()
	retrieval.Status = resp.StatusCode
	body, err := format.ReadRemoteBody(resp.Body, noun)
	retrieval.Body = string(body)
	if err != nil {
		return time.Time{}, report(retrievalErrorf("§3", "reading %s: %v", ref, err))
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return time.Time{}, report(retrievalErrorf("§3", "%s answered with HTTP %d", ref, resp.StatusCode))
	}
	if mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); mediaType != "application/json" {
		return time.Time{}, report(retrievalErrorf("§5.3.1", "%s has the media type %q, not application/json", ref, resp.Header.Get("Content-Type")))
	}
	if integrity != "" {
		if err := VerifyIntegrity(body, integrity); err != nil {
			return time.Time{}, report(retrievalErrorf("§6", "the %s at %s: %v", noun, ref, err))
		}
	}
	if err := parse(body); err != nil {
		var processing *ProcessingError
		var retrieval *RetrievalError
		if !errors.As(err, &processing) && !errors.As(err, &retrieval) {
			err = retrievalErrorf("", "the %s at %s: %v", noun, ref, err)
		}
		return time.Time{}, report(err)
	}
	return freshUntil(resp.Header, now), report(nil)
}

// freshUntil is the end of the freshness lifetime of a response (RFC 9111
// §4.2.1). A response without max-age or Expires is stale at once.
func freshUntil(header http.Header, now time.Time) time.Time {
	for _, directive := range strings.Split(header.Get("Cache-Control"), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(directive), "=")
		switch strings.ToLower(name) {
		case "no-store", "no-cache":
			return now
		case "max-age":
			if seconds, err := time.ParseDuration(strings.Trim(value, `"`) + "s"); err == nil && seconds > 0 {
				return now.Add(seconds)
			}
			return now
		}
	}
	if expires, err := http.ParseTime(header.Get("Expires")); err == nil && expires.After(now) {
		return expires
	}
	return now
}

// merge applies the extensions of docs, nearest type first (§5.4).
func merge(docs []Document, expires time.Time) (*Metadata, error) {
	m := &Metadata{Expires: expires}
	for _, doc := range docs {
		m.Types = append(m.Types, doc.VCT)
	}
	for i := len(docs) - 1; i >= 0; i-- {
		doc := docs[i]
		// §5.5.2: a type with its own display ignores the extended display.
		if doc.Display != nil {
			m.Display = doc.Display
		}
		if doc.Category != "" {
			m.Category = doc.Category
		}
		if doc.TransactionDataTypes != nil {
			m.TransactionDataTypes = doc.TransactionDataTypes
		}
		for _, claim := range doc.Claims {
			j := pathIndex(m.Claims, claim.Path)
			if j < 0 {
				m.Claims = append(m.Claims, claim)
				continue
			}
			combined, err := combine(m.Claims[j], claim)
			if err != nil {
				return nil, processingErrorf("§5.6.5.1", "%s %v", doc.VCT, err)
			}
			m.Claims[j] = combined
		}
	}
	return m, nil
}

func pathIndex(claims []Claim, path []any) int {
	for i, claim := range claims {
		if reflect.DeepEqual(claim.Path, path) {
			return i
		}
	}
	return -1
}

// combine applies the claim metadata of an extending type to the extended
// one (§5.6.5). The properties of child take precedence, and their contents
// are never merged.
func combine(base, child Claim) (Claim, error) {
	out := base
	if child.Display != nil {
		out.Display = child.Display
	}
	if child.Mandatory != nil {
		if base.Mandatory != nil && *base.Mandatory && !*child.Mandatory {
			return Claim{}, fmt.Errorf("makes the mandatory claim %s optional", PathString(child.Path))
		}
		out.Mandatory = child.Mandatory
	}
	if child.SD != "" {
		if (base.SD == SDAlways || base.SD == SDNever) && child.SD != base.SD {
			return Claim{}, fmt.Errorf("changes sd of the claim %s from %s to %s", PathString(child.Path), base.SD, child.SD)
		}
		out.SD = child.SD
	}
	if child.SVGID != "" {
		out.SVGID = child.SVGID
	}
	return out, nil
}

// The sd values of §5.6.4.
const (
	SDAlways  = "always"
	SDAllowed = "allowed"
	SDNever   = "never"
)

// claimError is a §5.6 violation of a claims property. section is the
// violated subsection, such as "§5.6.1".
type claimError struct{ section, text string }

func claimErrorf(section, format string, args ...any) *claimError {
	return &claimError{section: section, text: fmt.Sprintf(format, args...)}
}

var svgID = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// checkClaims checks the claims property of one document against §5.6 and
// its subsections.
func checkClaims(doc Document) *claimError {
	ids := map[string]bool{}
	for _, claim := range doc.Claims {
		if err := checkPath(claim.Path); err != nil {
			return err
		}
		name := PathString(claim.Path)
		for _, display := range claim.Display {
			if display.Locale == "" || display.Label == "" {
				return claimErrorf("§5.6.2", "the display of the claim %s needs a locale and a label", name)
			}
		}
		switch claim.SD {
		case "", SDAlways, SDAllowed, SDNever:
		default:
			return claimErrorf("§5.6.4", "the claim %s has the sd value %q", name, claim.SD)
		}
		if claim.SVGID != "" {
			if !svgID.MatchString(claim.SVGID) || ids[claim.SVGID] {
				return claimErrorf("§5.6", "the svg_id %q of the claim %s is not a unique identifier of letters, digits and underscores", claim.SVGID, name)
			}
			ids[claim.SVGID] = true
		}
	}
	return nil
}

// checkPath checks a claim path (§5.6.1): "a non-empty array of strings, null
// values, or non-negative integers".
func checkPath(path []any) *claimError {
	if len(path) == 0 {
		return claimErrorf("§5.6.1", "a claim path is empty")
	}
	for _, component := range path {
		switch c := component.(type) {
		case string, nil:
		case float64:
			if c < 0 || c != float64(int(c)) {
				return claimErrorf("§5.6.1", "the claim path %s has the component %v", PathString(path), c)
			}
		default:
			return claimErrorf("§5.6.1", "the claim path %s has the component %v", PathString(path), c)
		}
	}
	return nil
}

// PathString renders a claim path for messages, such as address.city or
// degrees[].type.
func PathString(path []any) string {
	var b strings.Builder
	for _, component := range path {
		switch c := component.(type) {
		case string:
			if b.Len() > 0 {
				b.WriteByte('.')
			}
			b.WriteString(c)
		case nil:
			b.WriteString("[]")
		default:
			fmt.Fprintf(&b, "[%v]", c)
		}
	}
	return b.String()
}
