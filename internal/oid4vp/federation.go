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

package oid4vp

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	josev4 "github.com/go-jose/go-jose/v4"
	"github.com/idfoundry/fapigo/fapihttp"
	"github.com/idfoundry/fapigo/federation"

	"github.com/eudi-dev/eudi-dev/v3/internal/format"
	"github.com/eudi-dev/eudi-dev/v3/internal/jsonutil"
	"github.com/eudi-dev/eudi-dev/v3/internal/jws"
)

const (
	openIDFederationPrefix         = "openid_federation"
	federationVerifierRole         = "openid_credential_verifier"
	federationResolutionTimeout    = 10 * time.Second
	federationFetchTimeout         = 5 * time.Second
	federationMaxStatementBytes    = 1 << 20
	federationMaxStatementLifetime = 7 * 24 * time.Hour
)

// FederationConfig supplies public Federation keys and HTTPS origins out of band.
// AllowedOrigins covers the anchor and RP configurations and the fetch endpoint.
type FederationConfig struct {
	TrustAnchors   []federation.TrustAnchor
	AllowedOrigins []string
	// TLSCAPEM extends the system roots of the Federation client only.
	TLSCAPEM []byte
	// AllowLoopbackHTTPS enables HTTPS for explicit loopback origins.
	AllowLoopbackHTTPS bool
}

// FederationVerifier verifies Request Object signatures using a direct
// Federation trust chain. Presentation is governed by ValidateAuthorizationRequest.
type FederationVerifier struct {
	resolver *federation.Resolver
	anchors  map[string][]federationKey
	http     federationHTTPClient
}

func NewFederationVerifier(config FederationConfig) (*FederationVerifier, error) {
	var loopback []string
	if config.AllowLoopbackHTTPS {
		// fapigo's broad switch also permits *.localhost. Authorize only the
		// explicit localhost name and numeric loopback origins in this profile.
		for _, origin := range config.AllowedOrigins {
			u, err := url.Parse(origin)
			if err == nil && (strings.EqualFold(u.Hostname(), "localhost") || net.ParseIP(u.Hostname()).IsLoopback()) {
				loopback = append(loopback, u.Hostname())
			}
		}
	}
	roots, err := federationTLSRoots(config.TLSCAPEM)
	if err != nil {
		return nil, err
	}
	client, err := fapihttp.NewClient(fapihttp.TransportConfig{
		DialTimeout:          federationFetchTimeout,
		TLSHandshakeTimeout:  federationFetchTimeout,
		AllowedLoopbackHosts: loopback,
	})
	if err != nil {
		return nil, err
	}
	client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
	return newFederationVerifier(config, client, fapihttp.Config{AllowedLoopbackHosts: loopback})
}

func federationTLSRoots(data []byte) (*x509.CertPool, error) {
	if data == nil {
		return nil, nil
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("loading Federation system roots: %w", err)
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, fmt.Errorf("Federation TLS CA file is empty")
	}
	for len(data) != 0 {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || !bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, fmt.Errorf("Federation TLS CA file requires public PEM certificates")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return nil, fmt.Errorf("invalid certificate in Federation TLS CA file")
		}
		roots.AddCert(cert)
		data = bytes.TrimSpace(rest)
	}
	return roots, nil
}

// IsFederationClientID identifies the exact Client Identifier Prefix.
func IsFederationClientID(clientID string) bool {
	return strings.HasPrefix(clientID, openIDFederationPrefix+":")
}

func (v *FederationVerifier) verifyDiagnosticRequest(req *Request) error {
	if req.RequestURI != "" || req.Source == SourceDCAPI || IsDCAPIResponseMode(req.ResponseMode) || IsInteractiveAuthorizationResponseMode(req.ResponseMode) {
		return fmt.Errorf("this diagnostic supports only by-value Request Objects outside browser and interactive authorization APIs")
	}
	if req.RequestObject == nil || req.FullParams["request"] == "" || req.FullParams["request"] != req.RequestObject.Raw {
		return fmt.Errorf("a signed by-value request parameter is required")
	}
	if v == nil {
		return fmt.Errorf("Federation trust is not configured")
	}
	return v.VerifyRequestObject(context.Background(), req.ClientID, req.RequestObject.Raw)
}

// VerifyRequestObject checks the signature and client_id binding of compact
// against the resolved verifier metadata after verifying the anchor's statements.
func (v *FederationVerifier) VerifyRequestObject(ctx context.Context, clientID, compact string) error {
	if v == nil || v.resolver == nil {
		return fmt.Errorf("OpenID Federation verifier is unavailable")
	}
	prefix, entityID, ok := strings.Cut(clientID, ":")
	if !ok || prefix != openIDFederationPrefix {
		return fmt.Errorf("expected an openid_federation client identifier")
	}
	header, _, _, err := format.ParseJWTParts(compact)
	if err != nil {
		return fmt.Errorf("reading Federation Request Object: %w", err)
	}
	if !format.JOSETypeIs(jsonutil.GetString(header, "typ"), format.TypeRequestObject) {
		return fmt.Errorf("Federation Request Object requires typ %q", format.TypeRequestObject)
	}
	if !slices.Contains(jws.SupportedAlgorithms, josev4.SignatureAlgorithm(jsonutil.GetString(header, "alg"))) {
		return fmt.Errorf("Federation Request Object requires a supported signing algorithm")
	}

	verifierKeys, err := v.resolveVerifierKeys(ctx, entityID)
	if err != nil {
		return err
	}
	payload, err := verifyWithFederationKeys(compact, header, verifierKeys)
	if err != nil {
		return fmt.Errorf("verifying Federation Request Object: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return fmt.Errorf("reading verified Request Object claims: %w", err)
	}
	if jsonutil.GetString(claims, "client_id") != clientID {
		return fmt.Errorf("Request Object client_id does not match the Federation client identifier")
	}
	return nil
}

func newFederationVerifier(config FederationConfig, client fapihttp.HTTPClient, httpConfig fapihttp.Config) (*FederationVerifier, error) {
	httpClient := federationHTTPClient{client: client}
	for _, origin := range config.AllowedOrigins {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			u.RawQuery != "" || u.ForceQuery || strings.ContainsAny(origin, "#*") ||
			(u.EscapedPath() != "" && u.EscapedPath() != "/") || strings.HasSuffix(u.Host, ":") {
			return nil, fmt.Errorf("invalid HTTPS Federation origin %q", origin)
		}
		if u.Port() != "" {
			if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
				return nil, fmt.Errorf("invalid port in Federation origin %q", origin)
			}
		}
		httpClient.origins = append(httpClient.origins, u)
	}
	if len(httpClient.origins) == 0 {
		return nil, fmt.Errorf("OpenID Federation requires at least one authorized HTTPS origin")
	}
	httpConfig.MaxResponseBytes = federationMaxStatementBytes
	httpConfig.RequestTimeout = federationFetchTimeout
	httpConfig.MaxRedirects = 0
	fetcher, err := fapihttp.New(httpClient, httpConfig)
	if err != nil {
		return nil, err
	}

	anchors := make([]federation.TrustAnchor, 0, len(config.TrustAnchors))
	anchorKeys := make(map[string][]federationKey, len(config.TrustAnchors))
	for _, anchor := range config.TrustAnchors {
		if err := httpClient.authorizeEntity(anchor.EntityID); err != nil {
			return nil, fmt.Errorf("configuring Federation trust anchor: %w", err)
		}
		if _, exists := anchorKeys[anchor.EntityID]; exists {
			return nil, fmt.Errorf("duplicate Federation trust anchor %q", anchor.EntityID)
		}
		keySet, err := parseFederationJWKS(anchor.JWKS)
		if err != nil {
			return nil, fmt.Errorf("invalid keys for Federation trust anchor %q: %w", anchor.EntityID, err)
		}
		anchorKeys[anchor.EntityID] = keySet
		anchor.JWKS = bytes.Clone(anchor.JWKS)
		anchors = append(anchors, anchor)
	}
	resolver, err := federation.NewResolver(federation.Config{
		TrustAnchors: anchors,
		Limits: federation.Limits{
			MaxPathLength:        1,
			MaxAuthorityHints:    1,
			MaxStatementLifetime: federationMaxStatementLifetime,
		},
	}, federation.Dependencies{HTTP: fetcher, Clock: federation.SystemClock{}})
	if err != nil {
		return nil, err
	}
	return &FederationVerifier{resolver: resolver, anchors: anchorKeys, http: httpClient}, nil
}

func (v *FederationVerifier) resolveVerifierKeys(ctx context.Context, entityID string) ([]federationKey, error) {
	if err := v.http.authorizeEntity(entityID); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, federationResolutionTimeout)
	defer cancel()
	resolved, err := v.resolver.Resolve(ctx, entityID)
	if err != nil {
		return nil, fmt.Errorf("resolving Federation verifier: %w", err)
	}
	anchorKeys, configured := v.anchors[resolved.TrustAnchor]
	if !configured || resolved.EntityID != entityID || entityID == resolved.TrustAnchor ||
		!slices.Equal(resolved.Chain, []string{entityID, resolved.TrustAnchor}) || len(resolved.Tokens) != 3 {
		return nil, fmt.Errorf("expected a direct Federation trust chain for the client identifier")
	}
	// Federation 1.0 §4 uses out-of-band keys for both statements the TA signs.
	// fapigo checks the Subordinate Statement with keys from the TA configuration.
	for _, token := range resolved.Tokens[1:] {
		header, _, _, err := format.ParseJWTParts(token)
		if err != nil {
			return nil, fmt.Errorf("reading Federation trust anchor statement: %w", err)
		}
		if _, err := verifyWithFederationKeys(token, header, anchorKeys); err != nil {
			return nil, fmt.Errorf("verifying Federation trust anchor statement with configured keys: %w", err)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !resolved.ExpiresAt.After(time.Now()) {
		return nil, fmt.Errorf("Federation trust chain expired during resolution")
	}

	raw, found := resolved.Metadata[federationVerifierRole]
	if !found {
		return nil, fmt.Errorf("Federation metadata does not authorize role %q", federationVerifierRole)
	}
	var metadata map[string]json.RawMessage
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return nil, fmt.Errorf("invalid Federation verifier metadata: %w", err)
	}
	jwks, found := metadata["jwks"]
	if !found {
		return nil, fmt.Errorf("resolved Federation verifier metadata requires jwks")
	}
	keySet, err := parseFederationJWKS(jwks)
	if err != nil {
		return nil, fmt.Errorf("invalid keys in resolved Federation verifier metadata: %w", err)
	}
	return keySet, nil
}

type federationHTTPClient struct {
	client  fapihttp.HTTPClient
	origins []*url.URL
}

func (c federationHTTPClient) Do(req *http.Request) (*http.Response, error) {
	if err := c.authorize(req.URL); err != nil {
		return nil, err
	}
	return c.client.Do(req)
}

func (c federationHTTPClient) authorizeEntity(id string) error {
	if strings.Contains(id, "*") {
		return fmt.Errorf("Federation Entity IDs cannot contain wildcards")
	}
	if err := federation.ValidEntityID(id); err != nil {
		return err
	}
	u, err := url.Parse(id)
	if err != nil {
		return err
	}
	return c.authorize(u)
}

func (c federationHTTPClient) authorize(u *url.URL) error {
	if u.Scheme == "https" && u.User == nil && u.Fragment == "" && slices.ContainsFunc(c.origins, func(origin *url.URL) bool {
		return format.SameOrigin(origin, u)
	}) {
		return nil
	}
	return fmt.Errorf("Federation destination origin %q is not authorized", u.Scheme+"://"+u.Host)
}

type federationKey struct {
	jwk        josev4.JSONWebKey
	operations []string
}

func parseFederationJWKS(raw json.RawMessage) ([]federationKey, error) {
	var set map[string]json.RawMessage
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, err
	}
	rawKeys, found := set["keys"]
	if !found {
		return nil, fmt.Errorf("JWKS requires a keys member")
	}
	var members []json.RawMessage
	if err := json.Unmarshal(rawKeys, &members); err != nil {
		return nil, err
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("JWKS requires a public key")
	}
	keys := make([]federationKey, 0, len(members))
	for _, rawKey := range members {
		var key josev4.JSONWebKey
		if err := key.UnmarshalJSON(rawKey); err != nil {
			return nil, err
		}
		if !key.IsPublic() || !key.Valid() {
			return nil, fmt.Errorf("JWKS requires valid public keys")
		}
		// go-jose matches JWK names exactly and leaves key_ops to the caller.
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(rawKey, &fields); err != nil {
			return nil, err
		}
		var operations []string
		if rawOps, found := fields["key_ops"]; found {
			if err := json.Unmarshal(rawOps, &operations); err != nil {
				return nil, err
			}
		}
		keys = append(keys, federationKey{jwk: key, operations: operations})
	}
	return keys, nil
}

func verifyWithFederationKeys(compact string, header map[string]any, keys []federationKey) ([]byte, error) {
	kid := jsonutil.GetString(header, "kid")
	if _, present := header["kid"]; present && kid == "" {
		return nil, fmt.Errorf("invalid key identifier in protected header")
	}
	alg := jsonutil.GetString(header, "alg")
	var matching *josev4.JSONWebKey
	for _, key := range keys {
		if kid != "" && key.jwk.KeyID != kid || key.jwk.Algorithm != "" && key.jwk.Algorithm != alg ||
			key.jwk.Use != "" && key.jwk.Use != "sig" || key.operations != nil && !slices.Contains(key.operations, "verify") {
			continue
		}
		if matching != nil {
			return nil, fmt.Errorf("ambiguous signing key in Federation JWKS")
		}
		matching = &key.jwk
	}
	if matching == nil {
		return nil, fmt.Errorf("no matching signing key in Federation JWKS")
	}
	return jws.Verify(compact, matching.Key)
}
