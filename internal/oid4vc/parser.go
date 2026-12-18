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

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/eudi-dev/eudi-dev/v3/internal/format"
	"github.com/eudi-dev/eudi-dev/v3/internal/jsonutil"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vc/scheme"
)

// ErrUnsupportedRequestURIMethod is a request_uri_method other than get or
// post. OpenID4VP 1.0 §8.5 answers it with invalid_request_uri_method.
var ErrUnsupportedRequestURIMethod = errors.New("unsupported request_uri_method")

// ErrUnrecognizedInput is input that is neither a credential offer nor an
// authorization request in any supported encoding.
var ErrUnrecognizedInput = errors.New("not an OpenID4VCI offer or OpenID4VP request")

// ErrInvalidCredentialOffer is an offer that breaks OpenID4VCI 1.0 §4.1. The
// wallet cannot tell which credentials or which grant the issuer means.
var ErrInvalidCredentialOffer = errors.New("invalid credential offer")

// MaxOfferedConfigurations is the most credential configurations one offer
// may list.
const MaxOfferedConfigurations = 32

func Parse(raw string) (RequestType, any, error) {
	return ParseWithOptions(raw, ParseOptions{})
}

func ParseWithOptions(raw string, opts ParseOptions) (RequestType, any, error) {
	raw = strings.TrimSpace(raw)

	if scheme.IsIssuance(raw) {
		return parseVCIURI(raw, opts)
	}
	if scheme.IsPresentation(raw) {
		return parseVPURI(raw, opts)
	}

	if strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "http://") {
		return parseHTTPURL(raw, opts)
	}

	// RFC 7515 §7.1: a compact JWS is base64url text, which never starts
	// with "{". A JSON object can hold two dots in its strings.
	if strings.HasPrefix(raw, "{") {
		return parseJSONInput(raw)
	}

	if format.IsJWT(raw) {
		return parseJWTInput(raw)
	}

	return 0, nil, fmt.Errorf("%w: expected a URI, URL, JWT or JSON object", ErrUnrecognizedInput)
}

// URIQueryValues parses a request URI's query with RFC 3986 semantics.
// Percent escapes are decoded and "+" stays a literal plus. Authorization
// requests and credential offers travel as links and QR codes. Their values
// carry literal plus signs, such as "dc+sd-jwt" in a dcql_query.
func URIQueryValues(u *url.URL) url.Values {
	values := url.Values{}
	for _, part := range strings.Split(u.RawQuery, "&") {
		if part == "" {
			continue
		}
		key, value, _ := strings.Cut(part, "=")
		if decoded, err := url.PathUnescape(key); err == nil {
			key = decoded
		}
		if decoded, err := url.PathUnescape(value); err == nil {
			value = decoded
		}
		values.Add(key, value)
	}
	return values
}

// DeriveResponseURI fills an absent response_uri for the redirect_uri client
// id prefix. OID4VP 1.0 §5.9.3 makes the prefix value the response endpoint.
// A verifier may omit the parameter for the direct_post response modes.
func DeriveResponseURI(clientID, responseMode, responseURI string) string {
	if responseURI != "" {
		return responseURI
	}
	if responseMode != "direct_post" && responseMode != "direct_post.jwt" {
		return ""
	}
	if value, ok := strings.CutPrefix(clientID, "redirect_uri:"); ok && value != "" {
		return value
	}
	return ""
}

// EncodeURIQuery is the counterpart of URIQueryValues. A space becomes %20, so
// a receiver that reads "+" as a literal plus sees the original text.
func EncodeURIQuery(values url.Values) string {
	return strings.ReplaceAll(values.Encode(), "+", "%20")
}

func parseVCIURI(raw string, opts ParseOptions) (RequestType, any, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return TypeVCI, nil, fmt.Errorf("parsing VCI URI: %w", err)
	}
	return parseVCIParams(URIQueryValues(u), opts)
}

func parseVPURI(raw string, opts ParseOptions) (RequestType, any, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return TypeVP, nil, fmt.Errorf("parsing VP URI: %w", err)
	}
	return parseVPParams(URIQueryValues(u), opts)
}

func parseHTTPURL(raw string, opts ParseOptions) (RequestType, any, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return 0, nil, fmt.Errorf("parsing URL: %w", err)
	}
	q := URIQueryValues(u)
	if q.Has("credential_offer") || q.Has("credential_offer_uri") {
		return parseVCIParams(q, opts)
	}
	return parseVPParams(q, opts)
}

func parseVCIParams(q url.Values, opts ParseOptions) (RequestType, any, error) {
	var offerJSON []byte

	// §4.1: "The Credential Offer contains a single URI query parameter,
	// either credential_offer or credential_offer_uri".
	if q.Has("credential_offer") && q.Has("credential_offer_uri") {
		return TypeVCI, nil, fmt.Errorf("%w: OpenID4VCI 1.0 §4.1 allows either credential_offer or credential_offer_uri, and the offer carries both", ErrInvalidCredentialOffer)
	}
	if inline := q.Get("credential_offer"); inline != "" {
		offerJSON = []byte(inline)
	} else if uri := q.Get("credential_offer_uri"); uri != "" {
		fetched, err := format.FetchURL(uri, opts.HTTPClient)
		if err != nil {
			return TypeVCI, nil, fmt.Errorf("fetching credential_offer_uri: %w", err)
		}
		offerJSON = []byte(fetched)
	} else {
		return TypeVCI, nil, fmt.Errorf("VCI URI has no credential_offer or credential_offer_uri parameter")
	}

	return parseVCIJSON(offerJSON)
}

func parseVCIJSON(data []byte) (RequestType, any, error) {
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return TypeVCI, nil, fmt.Errorf("parsing credential offer JSON: %w", err)
	}

	offer := &CredentialOffer{FullJSON: m}

	offer.CredentialIssuer = jsonutil.GetString(m, "credential_issuer")

	// OpenID4VCI 1.0 §4.1.1: credential_configuration_ids is "A non-empty
	// array of unique strings". The wallet drops repeated ids and caps the
	// count, because each id costs metadata lookups and image fetches.
	if ids := jsonutil.GetArray(m, "credential_configuration_ids"); ids != nil {
		seen := make(map[string]bool, len(ids))
		for _, id := range ids {
			if s, ok := id.(string); ok && !seen[s] {
				seen[s] = true
				offer.CredentialConfigurationIDs = append(offer.CredentialConfigurationIDs, s)
			}
		}
		if len(offer.CredentialConfigurationIDs) > MaxOfferedConfigurations {
			return TypeVCI, nil, fmt.Errorf("%w: the offer lists %d credential configurations, and this wallet accepts at most %d", ErrInvalidCredentialOffer, len(offer.CredentialConfigurationIDs), MaxOfferedConfigurations)
		}
	}

	if grants := jsonutil.GetMap(m, "grants"); grants != nil {
		if preAuth := jsonutil.GetMap(grants, "urn:ietf:params:oauth:grant-type:pre-authorized_code"); preAuth != nil {
			offer.Grants.PreAuthorizedCode = jsonutil.GetString(preAuth, "pre-authorized_code")
			// §4.1.1 marks pre-authorized_code REQUIRED in this grant.
			if offer.Grants.PreAuthorizedCode == "" {
				return TypeVCI, nil, fmt.Errorf("%w: OpenID4VCI 1.0 §4.1.1: the pre-authorized_code grant has no pre-authorized_code", ErrInvalidCredentialOffer)
			}
			if txCode := jsonutil.GetMap(preAuth, "tx_code"); txCode != nil {
				offer.Grants.TxCode = txCode
			}
		}
		if authCode := jsonutil.GetMap(grants, "authorization_code"); authCode != nil {
			offer.Grants.IssuerState = jsonutil.GetString(authCode, "issuer_state")
			offer.Grants.AuthorizationCode = jsonutil.GetString(authCode, "authorization_code")
		}
	}

	return TypeVCI, offer, nil
}

// ParseAuthorizationParams parses the parameters of an authorization request.
// It fetches request_uri and applies a request object like ParseWithOptions.
func ParseAuthorizationParams(q url.Values, opts ParseOptions) (*AuthorizationRequest, error) {
	_, req, err := parseVPParams(q, opts)
	if err != nil {
		return nil, err
	}
	return req.(*AuthorizationRequest), nil
}

func parseVPParams(q url.Values, opts ParseOptions) (RequestType, any, error) {
	req := &AuthorizationRequest{
		FullParams: make(map[string]string),
	}

	for key := range q {
		req.FullParams[key] = q.Get(key)
	}

	req.ClientID = q.Get("client_id")
	req.ResponseType = q.Get("response_type")
	req.ResponseMode = q.Get("response_mode")
	req.Nonce = q.Get("nonce")
	req.State = q.Get("state")
	req.RedirectURI = q.Get("redirect_uri")
	req.ResponseURI = DeriveResponseURI(req.ClientID, req.ResponseMode, q.Get("response_uri"))
	req.Scope = q.Get("scope")
	req.RequestURIMethod = q.Get("request_uri_method") // OID4VP 1.0 §5.10
	if cm := q.Get("client_metadata"); cm != "" {
		var m map[string]any
		if err := json.Unmarshal([]byte(cm), &m); err == nil {
			req.ClientMetadata = m
		}
	}

	// This runs before any Request Object is resolved. A signed object then
	// replaces the whole parameter set.
	if dq := q.Get("dcql_query"); dq != "" {
		var m map[string]any
		if err := json.Unmarshal([]byte(dq), &m); err == nil {
			req.DCQLQuery = m
		}
	}

	if requestURI := q.Get("request_uri"); requestURI != "" {
		if opts.BeforeRequestURIFetch != nil {
			if err := opts.BeforeRequestURIFetch(q); err != nil {
				return TypeVP, nil, err
			}
		}
		req.RequestURI = requestURI
		method := req.RequestURIMethod
		if method == "" {
			method = "get"
		}
		// OID4VP 1.0 §5.1: "Two case-sensitive valid values are defined in
		// this specification: get and post." The wallet fetches nothing for
		// another value.
		if method != "get" && method != "post" {
			return TypeVP, nil, fmt.Errorf("%w %q", ErrUnsupportedRequestURIMethod, method)
		}

		var fetched string
		var err error
		if opts.FetchRequestURI != nil {
			fetched, err = opts.FetchRequestURI(requestURI, method, req.ClientID)
		} else {
			fetched, err = format.FetchURL(requestURI, opts.HTTPClient)
		}
		if err != nil {
			return TypeVP, nil, fmt.Errorf("fetching request_uri: %w", err)
		}
		if format.IsJWT(fetched) {
			header, payload, _, err := format.ParseJWTParts(fetched)
			if err != nil {
				return TypeVP, nil, fmt.Errorf("parsing request object JWT: %w", err)
			}
			req.RequestObject = &RequestObjectJWT{Raw: fetched, Header: header, Payload: payload}
			if err := applyRequestObjectPayload(req, payload); err != nil {
				return TypeVP, nil, err
			}
		}
	}

	if requestJWT := q.Get("request"); requestJWT != "" {
		header, payload, _, err := format.ParseJWTParts(requestJWT)
		if err != nil {
			return TypeVP, nil, fmt.Errorf("parsing request JWT: %w", err)
		}
		req.RequestObject = &RequestObjectJWT{Raw: requestJWT, Header: header, Payload: payload}
		if err := applyRequestObjectPayload(req, payload); err != nil {
			return TypeVP, nil, err
		}
	}

	return TypeVP, req, nil
}

// applyRequestObjectPayload replaces the request parameters with the claims of
// the Request Object. RFC 9101 §6.3: "The authorization server MUST only use
// the parameters in the Request Object, even if the same parameter is provided
// in the query parameter." OID4VP 1.0 §5.10.1 says the same for
// request_uri_method post. A parameter missing from the signed object stays
// absent.
//
// request_uri and request_uri_method describe the transport and are kept.
func applyRequestObjectPayload(req *AuthorizationRequest, payload map[string]any) error {
	innerClientID, _ := payload["client_id"].(string)
	// "The Client Identifier value in the client_id Authorization Request
	// parameter and the Request Object client_id claim value MUST be
	// identical, including the Client Identifier Prefix."
	if req.ClientID != "" && innerClientID != req.ClientID {
		return fmt.Errorf("request object client_id %q does not match outer client_id %q", innerClientID, req.ClientID)
	}

	str := func(key string) string {
		v, _ := payload[key].(string)
		return v
	}
	req.ClientID = innerClientID
	req.ResponseType = str("response_type")
	req.ResponseMode = str("response_mode")
	req.Nonce = str("nonce")
	req.State = str("state")
	req.RedirectURI = str("redirect_uri")
	req.ResponseURI = DeriveResponseURI(req.ClientID, req.ResponseMode, str("response_uri"))
	req.Scope = str("scope")

	req.DCQLQuery, _ = payload["dcql_query"].(map[string]any)
	req.ClientMetadata, _ = payload["client_metadata"].(map[string]any)

	return nil
}

func parseJWTInput(raw string) (RequestType, any, error) {
	header, payload, _, err := format.ParseJWTParts(raw)
	if err != nil {
		return 0, nil, fmt.Errorf("parsing JWT: %w", err)
	}

	if _, ok := payload["credential_issuer"]; ok {
		data, err := json.Marshal(payload)
		if err != nil {
			return TypeVCI, nil, fmt.Errorf("marshaling JWT payload: %w", err)
		}
		_, offer, err := parseVCIJSON(data)
		return TypeVCI, offer, err
	}

	if _, ok := payload["client_id"]; ok {
		rt, req := buildVPFromJWT(raw, header, payload)
		return rt, req, nil
	}
	if _, ok := payload["response_type"]; ok {
		rt, req := buildVPFromJWT(raw, header, payload)
		return rt, req, nil
	}

	return 0, nil, fmt.Errorf("JWT payload does not contain VCI or VP markers (credential_issuer, client_id, response_type)")
}

func buildVPFromJWT(raw string, header, payload map[string]any) (RequestType, *AuthorizationRequest) {
	req := &AuthorizationRequest{
		RequestObject: &RequestObjectJWT{Raw: raw, Header: header, Payload: payload},
		FullParams:    make(map[string]string),
	}
	_ = applyRequestObjectPayload(req, payload)
	return TypeVP, req
}

func parseJSONInput(raw string) (RequestType, any, error) {
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return 0, nil, fmt.Errorf("parsing JSON: %w", err)
	}

	if _, ok := m["credential_issuer"]; ok {
		return parseVCIJSON([]byte(raw))
	}

	// Unsigned Digital Credentials API requests have no client_id (OID4VP 1.0 Appendix
	// A.2). Their request fields identify them.
	for _, marker := range []string{"client_id", "dcql_query", "response_type"} {
		if _, ok := m[marker]; ok {
			return TypeVP, AuthorizationRequestFromJSON(m), nil
		}
	}

	return 0, nil, fmt.Errorf("JSON does not contain VCI or VP markers (credential_issuer, client_id, dcql_query, response_type)")
}

// AuthorizationRequestFromJSON reads the parameters of an unsigned
// authorization request that arrives as a JSON object.
func AuthorizationRequestFromJSON(m map[string]any) *AuthorizationRequest {
	req := &AuthorizationRequest{
		FullJSON:   m,
		FullParams: make(map[string]string),
	}

	req.ClientID = jsonutil.GetString(m, "client_id")
	req.ResponseType = jsonutil.GetString(m, "response_type")
	req.ResponseMode = jsonutil.GetString(m, "response_mode")
	req.Nonce = jsonutil.GetString(m, "nonce")
	req.State = jsonutil.GetString(m, "state")
	req.RedirectURI = jsonutil.GetString(m, "redirect_uri")
	req.ResponseURI = DeriveResponseURI(req.ClientID, req.ResponseMode, jsonutil.GetString(m, "response_uri"))
	req.Scope = jsonutil.GetString(m, "scope")
	if cm := jsonutil.GetMap(m, "client_metadata"); cm != nil {
		req.ClientMetadata = cm
	}

	if dq := jsonutil.GetMap(m, "dcql_query"); dq != nil {
		req.DCQLQuery = dq
	}

	return req
}
