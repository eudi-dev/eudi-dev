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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/idfoundry/fapigo/fapihttp"
	"github.com/idfoundry/fapigo/federation"

	"github.com/eudi-dev/eudi-dev/v3/internal/findings"
	"github.com/eudi-dev/eudi-dev/v3/internal/format"
	"github.com/eudi-dev/eudi-dev/v3/internal/jws"
	"github.com/eudi-dev/eudi-dev/v3/internal/keys"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vc"
)

func TestFederationRequestObjectUsesResolvedVerifierKeys(t *testing.T) {
	fixture := newFederationFixture(t, nil)
	verifier := fixture.verifier(t)

	if err := verifier.VerifyRequestObject(t.Context(), fixture.clientID, fixture.requestObject(t, "jar", fixture.jarKey)); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		kid  string
		key  *ecdsa.PrivateKey
	}{
		{"RP Federation key", "rp", fixture.rp.key},
		{"RP key replaced by metadata policy", "self-published", fixture.unattestedKey},
		{"extraneous signing key", "extraneous", federationTestKey(t)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			jar := fixture.requestObject(t, tt.kid, tt.key)
			if err := verifier.VerifyRequestObject(t.Context(), fixture.clientID, jar); err == nil {
				t.Fatal("accepted a JAR signed with a key outside the resolved application JWKS")
			}
		})
	}

	jar := fixture.requestObject(t, "jar", fixture.jarKey)
	if err := verifier.VerifyRequestObject(t.Context(), fixture.clientID, alterFederationSignature(t, jar)); err == nil {
		t.Fatal("accepted a JAR with an altered signature")
	}
	otherClient := *fixture
	otherClient.clientID += "/other"
	if err := verifier.VerifyRequestObject(t.Context(), fixture.clientID, otherClient.requestObject(t, "jar", fixture.jarKey)); err == nil {
		t.Fatal("accepted a JAR whose signed client_id differs from the requested identifier")
	}
}

func TestFederationRequestObjectRequiresExactClientIDClaim(t *testing.T) {
	fixture := newFederationFixture(t, nil)
	verifier := fixture.verifier(t)
	for _, tt := range []struct {
		name        string
		payload     string
		wantRefusal bool
	}{
		{"exact client_id", fmt.Sprintf(`{"client_id":%q}`, fixture.clientID), false},
		{"only CLIENT_ID", fmt.Sprintf(`{"CLIENT_ID":%q}`, fixture.clientID), true},
		{"incompatible client_id followed by matching CLIENT_ID", fmt.Sprintf(`{"client_id":%q,"CLIENT_ID":%q}`, fixture.clientID+"/other", fixture.clientID), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Preserve member order so the alias follows the exact claim in the signed bytes.
			header := map[string]any{"typ": format.TypeRequestObject, "alg": "ES256", "kid": "jar"}
			jar, err := jws.Sign(header, json.RawMessage(tt.payload), fixture.jarKey)
			if err != nil {
				t.Fatal(err)
			}
			err = verifier.VerifyRequestObject(t.Context(), fixture.clientID, jar)
			if !tt.wantRefusal {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "Request Object client_id does not match") {
				t.Fatalf("want a refusal at the verified client_id binding, got %v", err)
			}
		})
	}
}

func TestFederationVerifierMetadataRequiresExactJWKSNames(t *testing.T) {
	for _, tt := range []struct {
		name      string
		jwksField string
		keysField string
		wantError string
	}{
		{"only JWKS", "JWKS", "keys", "resolved Federation verifier metadata requires jwks"},
		{"only KEYS", "jwks", "KEYS", "JWKS requires a keys member"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := newFederationFixture(t, func(f *federationFixture) {
				delete(f.subordinate.claims, "metadata_policy")
				f.rp.claims["metadata"] = map[string]any{
					federationVerifierRole: map[string]any{
						tt.jwksField: map[string]any{tt.keysField: []any{federationPublicJWK(t, "jar", f.jarKey)}},
					},
				}
			})
			if err := fixture.verify(t, fixture.verifier(t)); err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Fatalf("want refusal because %s, got %v", tt.wantError, err)
			}
		})
	}
}

func TestFederationJWKAliasesCannotOverrideKeySelection(t *testing.T) {
	for _, tt := range []struct {
		name        string
		restriction any
		aliasValue  string
	}{
		{"kid", "different-key", `"jar"`},
		{"alg", "ES384", `"ES256"`},
		{"use", "enc", `"sig"`},
		{"key_ops", []string{"sign"}, `["verify"]`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := newFederationFixture(t, func(f *federationFixture) {
				key := federationPublicJWK(t, "jar", f.jarKey)
				key[tt.name] = tt.restriction
				raw, err := json.Marshal(key)
				if err != nil {
					t.Fatal(err)
				}
				// Place the conflicting alias last in the authenticated JWK.
				jwks := json.RawMessage(fmt.Sprintf(`{"keys":[%s,%q:%s}]}`, raw[:len(raw)-1], strings.ToUpper(tt.name), tt.aliasValue))
				f.subordinate.claims["metadata_policy"] = map[string]any{
					federationVerifierRole: map[string]any{"jwks": map[string]any{"value": jwks}},
				}
			})
			if err := fixture.verify(t, fixture.verifier(t)); err == nil || !strings.Contains(err.Error(), "no matching signing key in Federation JWKS") {
				t.Fatalf("want refusal by the explicit %s restriction, got %v", tt.name, err)
			}
		})
	}
}

func TestFederationRequiresOutOfBandKeyForSubordinateStatement(t *testing.T) {
	for _, tt := range []struct {
		name        string
		unpinnedKey bool
	}{
		{"signed with configured key A", false},
		{"signed with dynamically advertised key B", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := newFederationFixture(t, func(f *federationFixture) {
				keyB := federationTestKey(t)
				f.anchor.claims["jwks"] = federationJWKS(t, federationPublicJWK(t, "ta", f.anchor.key), federationPublicJWK(t, "ta-b", keyB))
				if tt.unpinnedKey {
					f.subordinate.kid, f.subordinate.key = "ta-b", keyB
				}
			})
			verifier := fixture.verifier(t)
			if !tt.unpinnedKey {
				if err := fixture.verify(t, verifier); err != nil {
					t.Fatal(err)
				}
				return
			}
			if _, err := verifier.resolver.Resolve(t.Context(), fixture.entityID()); err != nil {
				t.Fatalf("the vector must reach the out-of-band check: %v", err)
			}
			resolvedKeys, err := verifier.resolveVerifierKeys(t.Context(), fixture.entityID())
			if err == nil || resolvedKeys != nil {
				t.Fatal("accepted a Subordinate Statement signed by a dynamically advertised TA key")
			}
			if err := fixture.verify(t, verifier); err == nil {
				t.Fatal("verified a JAR under the rejected trust chain")
			}
		})
	}
}

func TestFederationRejectsInvalidTrustChains(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*federationFixture)
	}{
		{"unconfigured trust anchor", func(f *federationFixture) { f.config.TrustAnchors[0].EntityID += "/unknown" }},
		{"altered statement signature", func(f *federationFixture) { f.subordinate.alterSignature = true }},
		{"future statement", func(f *federationFixture) { f.subordinate.claims["iat"] = time.Now().Add(time.Hour).Unix() }},
		{"wrong configured pin", func(f *federationFixture) {
			f.config.TrustAnchors[0].JWKS = federationJWKS(t, federationPublicJWK(t, "ta", federationTestKey(t)))
		}},
		{"expired statement", func(f *federationFixture) { f.subordinate.claims["exp"] = time.Now().Add(-time.Second).Unix() }},
		{"different entity identifier", func(f *federationFixture) { f.rp.claims["sub"] = f.entityID() + "/" }},
		{"missing verifier role", func(f *federationFixture) { delete(f.rp.claims, "metadata") }},
		{"incompatible metadata policy", func(f *federationFixture) {
			f.subordinate.claims["metadata_policy"] = json.RawMessage(`{"openid_credential_verifier":{"required_parameter":{"essential":true}}}`)
		}},
		{"entity type disallowed by constraint", func(f *federationFixture) {
			f.subordinate.claims["constraints"] = json.RawMessage(`{"allowed_entity_types":["openid_provider"]}`)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := newFederationFixture(t, tt.change)
			verifier := fixture.verifier(t)
			jar := fixture.requestObject(t, "jar", fixture.jarKey)
			if err := verifier.VerifyRequestObject(t.Context(), fixture.clientID, jar); err == nil {
				t.Fatal("verified a JAR under an invalid trust chain")
			}
		})
	}
}

func TestFederationDoesNotProceedFromIntermediateToTrustAnchor(t *testing.T) {
	var reachedAnchor atomic.Bool
	fixture := newFederationFixture(t, func(f *federationFixture) {
		intermediateID := f.config.TrustAnchors[0].EntityID
		rootID := f.server.URL + "/root"
		rootKey := federationTestKey(t)
		rootJWKS := federationJWKS(t, federationPublicJWK(t, "root", rootKey))
		f.anchor.claims["authority_hints"] = []string{rootID}
		f.config.TrustAnchors[0] = federation.TrustAnchor{EntityID: rootID, JWKS: rootJWKS}
		root := federationStatementFixture{key: rootKey, kid: "root", claims: map[string]any{
			"iss": rootID, "sub": rootID, "jwks": rootJWKS,
			"iat": f.anchor.claims["iat"], "exp": f.anchor.claims["exp"],
			"metadata": federationAnchorMetadata(f.server.URL + "/root-fetch"),
		}}
		serveRoot := root.handler(t)
		f.mux.HandleFunc("/root"+federation.WellKnownPath, func(w http.ResponseWriter, r *http.Request) {
			reachedAnchor.Store(true)
			serveRoot(w, r)
		})
		root.claims["sub"], root.claims["jwks"] = intermediateID, f.anchor.claims["jwks"]
		delete(root.claims, "metadata")
		f.mux.HandleFunc("/root-fetch", root.handler(t))
	})
	if err := fixture.verify(t, fixture.verifier(t)); err == nil || reachedAnchor.Load() {
		t.Fatalf("intermediate chain: error = %v, contacted the next hop = %t", err, reachedAnchor.Load())
	}
}

func TestFederationTransportRejectsUnauthorizedFetchOriginBeforeSend(t *testing.T) {
	var sent atomic.Bool
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sent.Store(true)
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(destination.Close)
	fixture := newFederationFixture(t, func(f *federationFixture) {
		f.anchor.claims["metadata"] = federationAnchorMetadata(destination.URL)
	})
	err := fixture.verifier(t).VerifyRequestObject(t.Context(), fixture.clientID, fixture.requestObject(t, "jar", fixture.jarKey))
	wantError := fmt.Sprintf("Federation destination origin %q is not authorized", destination.URL)
	if err == nil || !strings.Contains(err.Error(), wantError) || sent.Load() {
		t.Fatalf("unauthorized fetch origin: error = %v, received HTTP request = %t", err, sent.Load())
	}
}

func TestFederationTransportFailsClosed(t *testing.T) {
	t.Run("redirect to the same origin", func(t *testing.T) {
		var followed atomic.Bool
		fixture := newFederationFixture(t, func(f *federationFixture) {
			f.serveRP = func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/redirected", http.StatusFound)
			}
			f.mux.HandleFunc("/redirected", func(w http.ResponseWriter, _ *http.Request) {
				followed.Store(true)
				w.WriteHeader(http.StatusBadRequest)
			})
		})
		err := fixture.verify(t, fixture.verifier(t))
		if !errors.Is(err, fapihttp.ErrTooManyRedirects) || followed.Load() {
			t.Fatalf("redirect: error = %v, followed = %t", err, followed.Load())
		}
	})

	t.Run("configured origin with forbidden IP", func(t *testing.T) {
		var sent atomic.Bool
		fixture := newFederationFixture(t, func(f *federationFixture) {
			f.serveRP = func(w http.ResponseWriter, _ *http.Request) {
				sent.Store(true)
				w.WriteHeader(http.StatusBadRequest)
			}
		})
		verifier, err := NewFederationVerifier(fixture.config)
		if err != nil {
			t.Fatal(err)
		}
		if err := fixture.verify(t, verifier); !errors.Is(err, fapihttp.ErrSSRFBlocked) || sent.Load() {
			t.Fatalf("forbidden IP: error = %v, received HTTP request = %t", err, sent.Load())
		}
	})

	t.Run("forbidden IP at the dial", func(t *testing.T) {
		fixture := newFederationFixture(t, nil)
		client, err := fapihttp.NewClient(fapihttp.TransportConfig{
			DialTimeout: federationFetchTimeout, TLSHandshakeTimeout: federationFetchTimeout,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Let only the URL pre-check pass so the actual dial must reject loopback.
		verifier, err := newFederationVerifier(fixture.config, client, fapihttp.Config{AllowLoopbackHosts: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := fixture.verify(t, verifier); !errors.Is(err, fapihttp.ErrSSRFBlocked) {
			t.Fatalf("forbidden IP at the dial: %v", err)
		}
	})

	t.Run("size limit", func(t *testing.T) {
		fixture := newFederationFixture(t, func(f *federationFixture) {
			f.serveRP = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", federation.EntityStatementContentType)
				_, _ = fmt.Fprint(w, strings.Repeat("x", federationMaxStatementBytes+1))
			}
		})
		if err := fixture.verify(t, fixture.verifier(t)); !errors.Is(err, fapihttp.ErrResponseTooLarge) {
			t.Fatalf("oversized response: %v", err)
		}
	})

	t.Run("deadline", func(t *testing.T) {
		fixture := newFederationFixture(t, func(f *federationFixture) {
			f.serveRP = func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
		})
		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer cancel()
		if err := fixture.verifier(t).VerifyRequestObject(ctx, fixture.clientID, fixture.requestObject(t, "jar", fixture.jarKey)); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("deadline: %v", err)
		}
	})

	t.Run("unavailable resolver", func(t *testing.T) {
		fixture := newFederationFixture(t, func(f *federationFixture) {
			f.serveRP = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }
		})
		if err := fixture.verify(t, fixture.verifier(t)); !errors.Is(err, fapihttp.ErrUnexpectedStatus) {
			t.Fatalf("service unavailable: %v", err)
		}
		var verifier *FederationVerifier
		if err := fixture.verify(t, verifier); err == nil {
			t.Fatal("a missing verifier accepted the JAR")
		}
	})
}

type federationFixture struct {
	server        *httptest.Server
	mux           *http.ServeMux
	config        FederationConfig
	clientID      string
	anchor        federationStatementFixture
	rp            federationStatementFixture
	subordinate   federationStatementFixture
	jarKey        *ecdsa.PrivateKey
	unattestedKey *ecdsa.PrivateKey
	serveRP       http.HandlerFunc
}

type federationStatementFixture struct {
	claims         map[string]any
	key            *ecdsa.PrivateKey
	kid            string
	alterSignature bool
}

func newFederationFixture(t *testing.T, change func(*federationFixture)) *federationFixture {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	taID, rpID := server.URL+"/ta", server.URL+"/rp"
	taKey, rpKey, jarKey, selfPublishedKey := federationTestKey(t), federationTestKey(t), federationTestKey(t), federationTestKey(t)
	taJWKS := federationJWKS(t, federationPublicJWK(t, "ta", taKey))
	rpJWKS := federationJWKS(t, federationPublicJWK(t, "rp", rpKey))
	jarJWKS := federationJWKS(t, federationPublicJWK(t, "jar", jarKey))
	now := time.Now()
	claims := func(iss, sub string, jwks json.RawMessage) map[string]any {
		return map[string]any{"iss": iss, "sub": sub, "iat": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(), "jwks": jwks}
	}
	f := &federationFixture{
		server: server, mux: mux, clientID: openIDFederationPrefix + ":" + rpID,
		config: FederationConfig{
			TrustAnchors:   []federation.TrustAnchor{{EntityID: taID, JWKS: taJWKS}},
			AllowedOrigins: []string{server.URL},
		},
		anchor:      federationStatementFixture{claims: claims(taID, taID, taJWKS), key: taKey, kid: "ta"},
		rp:          federationStatementFixture{claims: claims(rpID, rpID, rpJWKS), key: rpKey, kid: "rp"},
		subordinate: federationStatementFixture{claims: claims(taID, rpID, rpJWKS), key: taKey, kid: "ta"},
		jarKey:      jarKey, unattestedKey: selfPublishedKey,
	}
	f.anchor.claims["metadata"] = federationAnchorMetadata(server.URL + "/fetch")
	f.rp.claims["authority_hints"] = []string{taID}
	f.rp.claims["metadata"] = map[string]any{
		federationVerifierRole: map[string]any{"jwks": federationJWKS(t, federationPublicJWK(t, "self-published", selfPublishedKey))},
	}
	f.subordinate.claims["metadata_policy"] = map[string]any{
		federationVerifierRole: map[string]any{"jwks": map[string]any{"value": jarJWKS}},
	}
	f.subordinate.claims["constraints"] = json.RawMessage(`{"max_path_length":0,"allowed_entity_types":["openid_credential_verifier"]}`)
	if change != nil {
		change(f)
	}

	if f.serveRP == nil {
		f.serveRP = f.rp.handler(t)
	}
	mux.HandleFunc("/rp"+federation.WellKnownPath, f.serveRP)
	mux.HandleFunc("/ta"+federation.WellKnownPath, f.anchor.handler(t))
	subordinate := f.subordinate.handler(t)
	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("sub") != rpID {
			http.NotFound(w, r)
			return
		}
		subordinate(w, r)
	})
	return f
}

func (f *federationFixture) verifier(t *testing.T) *FederationVerifier {
	t.Helper()
	client, err := fapihttp.NewClient(fapihttp.TransportConfig{
		DialTimeout: federationFetchTimeout, TLSHandshakeTimeout: federationFetchTimeout, AllowLoopbackHosts: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(f.server.Certificate())
	client.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	t.Cleanup(client.CloseIdleConnections)
	verifier, err := newFederationVerifier(f.config, client, fapihttp.Config{AllowLoopbackHosts: true})
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func (f *federationFixture) entityID() string {
	return strings.TrimPrefix(f.clientID, openIDFederationPrefix+":")
}

func (f *federationFixture) verify(t *testing.T, verifier *FederationVerifier) error {
	t.Helper()
	return verifier.VerifyRequestObject(t.Context(), f.clientID, f.requestObject(t, "jar", f.jarKey))
}

func (f *federationFixture) requestObject(t *testing.T, kid string, key *ecdsa.PrivateKey) string {
	t.Helper()
	inline := federationJWKS(t, federationPublicJWK(t, kid, key))
	jar, err := jws.Sign(map[string]any{"typ": format.TypeRequestObject, "alg": "ES256", "kid": kid}, map[string]any{
		"client_id": f.clientID, "response_type": "vp_token", "response_mode": "direct_post",
		"nonce": "nonce", "response_uri": f.server.URL + "/response", "aud": "https://self-issued.me/v2",
		"dcql_query": sdjwtVCTQuery("urn:example:pid"), "client_metadata": map[string]any{"jwks": inline},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return jar
}

func (doc federationStatementFixture) handler(t *testing.T) http.HandlerFunc {
	t.Helper()
	token, err := jws.Sign(map[string]any{"typ": "entity-statement+jwt", "alg": "ES256", "kid": doc.kid}, doc.claims, doc.key)
	if err != nil {
		t.Fatal(err)
	}
	if doc.alterSignature {
		token = alterFederationSignature(t, token)
	}
	return func(w http.ResponseWriter, _ *http.Request) { federation.WriteEntityStatement(w, token) }
}

func federationAnchorMetadata(fetchEndpoint string) map[string]any {
	return map[string]any{"federation_entity": map[string]string{"federation_fetch_endpoint": fetchEndpoint}}
}

func federationTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func federationPublicJWK(t *testing.T, kid string, key *ecdsa.PrivateKey) map[string]any {
	t.Helper()
	raw, err := keys.PublicJWK(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	raw["kid"], raw["alg"], raw["use"] = kid, "ES256", "sig"
	return raw
}

func federationJWKS(t *testing.T, keySet ...map[string]any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"keys": keySet})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func alterFederationSignature(t *testing.T, signed string) string {
	t.Helper()
	parts := strings.Split(signed, ".")
	signature, err := format.DecodeBase64URL(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	signature[0] ^= 1
	parts[2] = format.EncodeBase64URL(signature)
	return strings.Join(parts, ".")
}

func TestFederationDiagnosticFindings(t *testing.T) {
	fixture := newFederationFixture(t, nil)
	verifier := fixture.verifier(t)
	valid := fixture.requestObject(t, "jar", fixture.jarKey)
	for _, strict := range []bool{false, true} {
		for _, tc := range []struct {
			name, jar                     string
			enabled, configured, verified bool
		}{
			{"off", valid, false, true, false}, {"valid", valid, true, true, true},
			{"invalid", alterFederationSignature(t, valid), true, true, false}, {"unconfigured", valid, true, false, false},
		} {
			t.Run(fmt.Sprintf("strict=%v/%s", strict, tc.name), func(t *testing.T) {
				parsed, err := ParseAuthorizationRequestWithOptions("openid4vp://authorize?"+url.Values{"client_id": {fixture.clientID}, "request": {tc.jar}}.Encode(), oid4vc.ParseOptions{})
				if err != nil {
					t.Fatal(err)
				}
				req := RequestFrom(parsed)
				checks := Checks{Strict: strict, OpenIDFederation: tc.enabled}
				if tc.configured {
					checks.FederationVerifier = verifier
				}
				list, err := ValidateAuthorizationRequest(checks, req)
				if req.FederationSignatureVerified != tc.verified {
					t.Fatalf("signature verified=%v, want %v", req.FederationSignatureVerified, tc.verified)
				}
				if strict && !tc.verified {
					if err == nil {
						t.Fatal("strict accepted unchecked signature")
					}
					list = findings.Of(err)
				} else if err != nil {
					t.Fatal(err)
				}
				if !tc.verified && len(list) == 0 {
					t.Fatal("missing diagnostic finding")
				}
			})
		}
	}
}
