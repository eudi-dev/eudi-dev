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
	"debug/buildinfo"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/idfoundry/fapigo/fapihttp"

	"github.com/eudi-dev/eudi-dev/v3/internal/format"
	"github.com/eudi-dev/eudi-dev/v3/internal/jws"
	"github.com/eudi-dev/eudi-dev/v3/internal/mock"
	"github.com/eudi-dev/eudi-dev/v3/internal/netaddr"
	"github.com/eudi-dev/eudi-dev/v3/internal/remote"
)

func TestFederationCLI(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "eudi-dev")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "../..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building Wallet CLI: %v\n%s", err, out)
	}
	info, err := buildinfo.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	race := false
	for _, setting := range info.Settings {
		if setting.Key == "-race" {
			race = setting.Value == "true"
		}
	}
	if slices.Contains(strings.Fields(os.Getenv("GOFLAGS")), "-race") && !race {
		t.Fatal("missing race instrumentation")
	}
	t.Logf("Wallet CLI build %s, race instrumentation=%t", info.GoVersion, race)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	var resolutions, posts, jarFetches atomic.Int32
	var blockResolution atomic.Bool
	entered, release := make(chan struct{}, 1), make(chan struct{})
	f := newFederationFixture(t, func(f *federationFixture) {
		handler := f.rp.handler(t)
		f.serveRP = func(w http.ResponseWriter, r *http.Request) {
			resolutions.Add(1)
			if blockResolution.Load() {
				entered <- struct{}{}
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			handler(w, r)
		}
	})
	jar := f.requestObject(t, "jar", f.jarKey)
	f.mux.HandleFunc("/response", func(w http.ResponseWriter, r *http.Request) { posts.Add(1); w.WriteHeader(http.StatusOK) })
	f.mux.HandleFunc("/jar", func(w http.ResponseWriter, r *http.Request) { jarFetches.Add(1); _, _ = io.WriteString(w, jar) })
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.server.Certificate().Raw})
	writeCLIFile(t, dir, "ca.pem", ca)
	cfg := map[string]any{"trust_anchors": []map[string]any{{"entity_id": f.config.TrustAnchors[0].EntityID, "jwks": f.config.TrustAnchors[0].JWKS}}, "allowed_origins": f.config.AllowedOrigins, "tls_ca_file": "ca.pem", "allow_loopback_https": true}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeCLIFile(t, dir, "federation.json", encoded)
	configPath := filepath.Join(dir, "federation.json")
	writeCLIFile(t, dir, "bad.json", []byte(`{"trust_anchors":[],"allowed_origins":["http://example.test"]}`))

	for _, tc := range []struct {
		name  string
		flags []string
		want  string
	}{
		{"check", []string{"--check", "--federation-config", configPath}, ""},
		{"invalid origin", []string{"--check", "--federation-config", filepath.Join(dir, "bad.json")}, "invalid HTTPS Federation origin"},
		{"missing file", []string{"--check", "--federation-config", filepath.Join(dir, "absent")}, "reading Federation JSON"},
		{"demo loopback", []string{"--check", "--demo", "--federation-config", configPath}, "loopback HTTPS is unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := federationWalletCommand(ctx, binary, t.TempDir(), tc.flags...)
			out, err := cmd.CombinedOutput()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("startup check failed: %v", err)
				}
			} else if err == nil || !bytes.Contains(out, []byte(tc.want)) {
				t.Fatalf("expected startup error containing %q, got %v", tc.want, err)
			}
		})
	}
	for _, mode := range []string{"debug", "strict"} {
		t.Run(mode, func(t *testing.T) {
			base, client := launchFederationWallet(t, ctx, binary, []string{"--mode=" + mode, "--openid-federation", "--federation-config", configPath, "--auto-accept", "--tls-verify=false"})
			getLog := func() []struct {
				Success  bool
				Severity string
				Details  map[string]any
				Detail   string
			} {
				t.Helper()
				status, _, body := federationCLIHTTP(t, ctx, client, http.MethodGet, base+"/api/log", "")
				if status != 200 {
					t.Fatal("activity log unavailable")
				}
				var entries []struct {
					Success  bool
					Severity string
					Details  map[string]any
					Detail   string
				}
				if err := json.Unmarshal(body, &entries); err != nil {
					t.Fatal(err)
				}
				return entries
			}
			send := func(raw string, api bool) {
				t.Helper()
				values := url.Values{"client_id": {f.clientID}, "request": {raw}}
				target := base + "/authorize?" + values.Encode()
				method, body := http.MethodGet, ""
				if api {
					method, target = http.MethodPost, base+"/api/presentations"
					data, _ := json.Marshal(map[string]any{"uri": "openid4vp://authorize?" + values.Encode(), "auto_accept": true})
					body = string(data)
				}
				status, _, _ := federationCLIHTTP(t, ctx, client, method, target, body)
				if status != 400 {
					t.Fatalf("diagnostic presentation HTTP %d, want 400", status)
				}
			}
			before := resolutions.Load()
			send(jar, false)
			send(jar, true)
			if resolutions.Load() != before+2 {
				t.Fatal("expected two direct Federation resolutions")
			}
			verified := 0
			for _, e := range getLog() {
				if e.Details["event"] == "federation_signature_verified" && e.Success {
					verified++
				}
			}
			if verified != 2 {
				t.Fatalf("verified signature log events=%d, want 2", verified)
			}
			send(alterFederationSignature(t, jar), true)
			beforeInvalid := resolutions.Load()
			_, claims, _, err := format.ParseJWTParts(jar)
			if err != nil {
				t.Fatal(err)
			}
			payload, _ := json.Marshal(claims)
			unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"oauth-authz-req+jwt"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
			send(unsigned, true)
			if resolutions.Load() != beforeInvalid {
				t.Fatal("unsigned request caused Federation discovery")
			}
			// A signed Digital Credentials API request is outside the qualified subset.
			browserJar, err := jws.Sign(map[string]any{"alg": "ES256", "typ": format.TypeRequestObject, "kid": "jar"}, map[string]any{"client_id": f.clientID, "response_type": "vp_token", "response_mode": "dc_api", "nonce": "nonce", "dcql_query": sdjwtVCTQuery("urn:example:pid"), "expected_origins": []string{"https://verifier.example"}}, f.jarKey)
			if err != nil {
				t.Fatal(err)
			}
			browserBody, _ := json.Marshal(map[string]any{"digital": map[string]any{"requests": []any{map[string]any{"protocol": "openid4vp-v1-signed", "data": browserJar}}}})
			browserRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/dc-api", bytes.NewReader(browserBody))
			if err != nil {
				t.Fatal(err)
			}
			browserRequest.Header.Set("Content-Type", "application/json")
			browserRequest.Header.Set("Origin", "https://verifier.example")
			browserResponse, err := client.Do(browserRequest)
			if err != nil {
				t.Fatal(err)
			}
			browserResponse.Body.Close()
			if browserResponse.StatusCode != 400 || resolutions.Load() != beforeInvalid {
				t.Fatal("Digital Credentials API was treated as qualified Federation")
			}
			// The native parser accepts naked JWT input too; it is outside the by-value request parameter subset.
			rawBody, _ := json.Marshal(map[string]any{"uri": jar, "auto_accept": true})
			status, _, _ := federationCLIHTTP(t, ctx, client, http.MethodPost, base+"/api/presentations", string(rawBody))
			if status != 400 || resolutions.Load() != beforeInvalid {
				t.Fatal("raw JWT was authenticated as a qualified by-value request")
			}

			invalid := false
			after := 0
			for _, e := range getLog() {
				if e.Details["event"] == "federation_signature_verified" {
					after++
				}
				raw, _ := json.Marshal(e.Details)
				if bytes.Contains(raw, []byte("OpenID Federation Request Object signature was not verified")) {
					if mode == "debug" && e.Success && e.Severity == "warning" || mode == "strict" && !e.Success {
						invalid = true
					}
				}
			}
			if !invalid || after != verified {
				t.Fatal("invalid signature did not use native findings or produced a positive result")
			}
			status, _, _ = federationCLIHTTP(t, ctx, client, http.MethodPut, base+"/api/config/conformance", `{"require_arf":true}`)
			if status != 200 {
				t.Fatal("cannot enable ARF")
			}
			send(jar, true)
			arf := false
			for _, e := range getLog() {
				raw, _ := json.Marshal(e.Details)
				if bytes.Contains(raw, []byte("RPA_03")) {
					arf = true
				}
			}
			if !arf {
				t.Fatal("native ARF finding missing")
			}
			// Explicit outer identifiers, including a duplicate, cannot trigger a request_uri fetch.
			fetchesBefore := jarFetches.Load()
			for _, ids := range [][]string{{f.clientID}, {"other", f.clientID}} {
				values := url.Values{"client_id": ids, "request_uri": {f.server.URL + "/jar"}}
				status, _, _ := federationCLIHTTP(t, ctx, client, http.MethodGet, base+"/authorize?"+values.Encode(), "")
				if status != 400 {
					t.Fatal("request_uri was not refused")
				}
			}
			if jarFetches.Load() != fetchesBefore {
				t.Fatal("Federation request_uri reached the destination")
			}
			// Ambiguous by-reference with no outer identifier uses the native fetch but is never authenticated or released.
			before = resolutions.Load()
			values := url.Values{"request_uri": {f.server.URL + "/jar"}}
			status, _, _ = federationCLIHTTP(t, ctx, client, http.MethodGet, base+"/authorize?"+values.Encode(), "")
			if status != 400 || jarFetches.Load() != fetchesBefore+1 || resolutions.Load() != before {
				t.Fatal("by-reference was not kept outside diagnostic trust")
			}
			if posts.Load() != 0 {
				t.Fatal("diagnostic sent a response to the verifier")
			}
			status, _, body := federationCLIHTTP(t, ctx, client, http.MethodGet, base+"/api/requests", "")
			if status != 200 || bytes.Contains(body, []byte(f.clientID)) {
				t.Fatal("diagnostic opened operational consent")
			}
			checkNativeCLIAdvertising(t, ctx, client, base)
			// Toggling off during the diagnostic cannot authorize the pending request.
			if mode == "debug" {
				blockResolution.Store(true)
				completed := make(chan int, 1)
				go func() {
					values := url.Values{"client_id": {f.clientID}, "request": {jar}}
					response, err := client.Get(base + "/authorize?" + values.Encode())
					if err != nil {
						completed <- 0
						return
					}
					response.Body.Close()
					completed <- response.StatusCode
				}()
				select {
				case <-entered:
				case <-time.After(4 * time.Second):
					t.Fatal("resolution did not start")
				}
				status, _, _ = federationCLIHTTP(t, ctx, client, http.MethodPut, base+"/api/config/conformance", `{"openid_federation":false}`)
				close(release)
				blockResolution.Store(false)
				if status != 200 {
					t.Fatal("cannot toggle during resolution")
				}
				select {
				case result := <-completed:
					if result != 400 || posts.Load() != 0 {
						t.Fatal("pending diagnostic released data")
					}
				case <-time.After(12 * time.Second):
					t.Fatal("diagnostic did not finish")
				}
			}
			// A runtime toggle off retains native findings, without resolution.
			status, _, _ = federationCLIHTTP(t, ctx, client, http.MethodPut, base+"/api/config/conformance", `{"openid_federation":false,"require_arf":false,"require_haip":false,"validation_mode":"strict"}`)
			if status != 200 {
				t.Fatal("cannot switch Federation off")
			}
			before = resolutions.Load()
			send(jar, true)
			if resolutions.Load() != before {
				t.Fatal("disabled Federation performed discovery")
			}
			found := false
			for _, e := range getLog() {
				raw, _ := json.Marshal(e.Details)
				if bytes.Contains(raw, []byte("openid_federation: client_id is not supported by this wallet")) {
					found = true
				}
			}
			if !found {
				t.Fatal("native disabled finding missing")
			}
		})
	}
	t.Run("trust configuration alone", func(t *testing.T) {
		base, client := launchFederationWallet(t, ctx, binary, []string{"--mode=strict", "--federation-config", configPath})
		_, _, body := federationCLIHTTP(t, ctx, client, http.MethodGet, base+"/api/config", "")
		var settings map[string]any
		if err := json.Unmarshal(body, &settings); err != nil || settings["openid_federation"] != false {
			t.Fatal("trust configuration activated the toggle")
		}
		before := resolutions.Load()
		values := url.Values{"client_id": {f.clientID}, "request": {jar}}
		status, _, _ := federationCLIHTTP(t, ctx, client, http.MethodGet, base+"/authorize?"+values.Encode(), "")
		if status != 400 || resolutions.Load() != before {
			t.Fatal("disabled Federation caused resolution")
		}
	})
	t.Run("enable during native consent", func(t *testing.T) {
		base, client := launchFederationWallet(t, ctx, binary, []string{"--mode=debug", "--federation-config", configPath, "--tls-verify=false"})
		idJar, err := jws.Sign(map[string]any{"alg": "ES256", "typ": format.TypeRequestObject, "kid": "jar"}, map[string]any{"client_id": f.clientID, "response_type": "id_token", "response_mode": "direct_post", "nonce": "nonce", "response_uri": f.server.URL + "/response", "aud": "https://self-issued.me/v2"}, f.jarKey)
		if err != nil {
			t.Fatal(err)
		}
		for _, decision := range []string{"approve", "deny"} {
			status, _, _ := federationCLIHTTP(t, ctx, client, http.MethodPut, base+"/api/config/conformance", `{"openid_federation":false}`)
			if status != 200 {
				t.Fatal("cannot switch Federation off")
			}
			values := url.Values{"client_id": {f.clientID}, "request": {idJar}}
			status, location, _ := federationCLIHTTP(t, ctx, client, http.MethodGet, base+"/authorize?"+values.Encode(), "")
			id := strings.TrimPrefix(location, "/?request=")
			if status != 303 || id == location || id == "" {
				t.Fatal("native debug consent did not open")
			}
			status, _, _ = federationCLIHTTP(t, ctx, client, http.MethodPut, base+"/api/config/conformance", `{"openid_federation":true}`)
			if status != 200 {
				t.Fatal("cannot enable Federation during consent")
			}
			_, _, body := federationCLIHTTP(t, ctx, client, http.MethodPost, base+"/api/requests/"+id+"/"+decision, `{}`)
			if posts.Load() != 0 || !bytes.Contains(body, []byte("OpenID Federation presentation is unavailable")) {
				t.Fatalf("%s after activation did not refuse delivery", decision)
			}
		}
	})
	t.Run("unconfigured", func(t *testing.T) {
		base, client := launchFederationWallet(t, ctx, binary, []string{"--openid-federation", "--auto-accept"})
		before := resolutions.Load()
		values := url.Values{"client_id": {f.clientID}, "request": {jar}}
		status, _, _ := federationCLIHTTP(t, ctx, client, http.MethodGet, base+"/authorize?"+values.Encode(), "")
		_, _, log := federationCLIHTTP(t, ctx, client, http.MethodGet, base+"/api/log", "")
		if status != 400 || resolutions.Load() != before || !bytes.Contains(log, []byte("Federation trust is not configured")) || bytes.Contains(log, []byte("federation_signature_verified")) {
			t.Fatal("unconfigured experimental Federation did not fail closed")
		}
	})
}

func federationWalletCommand(ctx context.Context, binary, home string, flags ...string) *exec.Cmd {
	args := append([]string{"wallet", "serve", "--storage=memory", "--listen=127.0.0.1", "--no-open", "--no-register", "--no-builtins"}, flags...)
	command := exec.CommandContext(ctx, binary, args...)
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "EUDI_") && !strings.HasPrefix(variable, "GORACE=") {
			command.Env = append(command.Env, variable)
		}
	}
	command.Env = append(command.Env, "EUDI_DEV_HOME="+home, "GORACE=log_path=stderr exitcode=66")
	return command
}

func launchFederationWallet(t *testing.T, ctx context.Context, binary string, flags []string) (string, *http.Client) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	args := append([]string{"--port", strconv.Itoa(port), "--base-url", "https://localhost:" + strconv.Itoa(port), "--mode=debug"}, flags...)
	home := t.TempDir()
	command := federationWalletCommand(ctx, binary, home, args...)
	logPath := filepath.Join(home, "process.log")
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	command.Stdout, command.Stderr = log, log
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	pid := command.Process.Pid
	instancePath := filepath.Join(home, "instances", strconv.Itoa(pid)+".json")
	exited := make(chan error, 1)
	go func() { exited <- command.Wait() }()
	t.Cleanup(func() {
		if err := command.Process.Signal(os.Interrupt); err != nil {
			t.Errorf("sending Wallet CLI PID %d the shutdown signal: %v", pid, err)
		}
		var waitErr error
		select {
		case waitErr = <-exited:
		case <-time.After(5 * time.Second):
			t.Errorf("Wallet CLI PID %d required forced termination", pid)
			if err := command.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
				t.Errorf("terminating Wallet CLI PID %d: %v", pid, err)
			}
			waitErr = <-exited
		}
		if err := checkFederationWalletExit(logPath, waitErr); err != nil {
			t.Errorf("Wallet CLI PID %d: %v", pid, err)
		}
		if _, err := os.Stat(instancePath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("Wallet CLI PID %d did not remove its instance registration (stat error: %v)", pid, err)
		}
		if !t.Failed() {
			t.Logf("Wallet CLI PID %d: native shutdown, exit 0, registry removed, no race report", pid)
		}
	})
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	deadline := time.NewTimer(6 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-exited:
			exited <- err
			t.Fatalf("Wallet CLI exited before serving: %v", err)
		case <-deadline.C:
			t.Fatal("Wallet CLI did not become ready")
		case <-ticker.C:
			data, err := os.ReadFile(instancePath)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			var instance remote.Instance
			if err := json.Unmarshal(data, &instance); err != nil || instance.PID != pid ||
				instance.URL != netaddr.LocalURL("127.0.0.1", port) || instance.Port != port {
				t.Fatalf("Wallet CLI PID %d did not register the test listener", pid)
			}
			response, err := client.Get(base + "/healthz")
			if err == nil {
				response.Body.Close()
				if response.StatusCode == http.StatusOK {
					return base, client
				}
			}
		}
	}
}

func checkFederationWalletExit(logPath string, waitErr error) error {
	var result error
	if waitErr != nil {
		result = fmt.Errorf("unexpected exit: %w", waitErr)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		return errors.Join(result, fmt.Errorf("reading Wallet CLI log: %w", err))
	}
	if bytes.Contains(log, []byte("WARNING: DATA RACE")) {
		return errors.Join(result, errors.New("race detector reported a data race"))
	}
	return result
}

func TestFederationWalletExitChecks(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "process.log")
	log, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.invalid-wallet-flag")
	child.Stdout, child.Stderr = log, log
	waitErr := child.Run()
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if err := checkFederationWalletExit(logPath, waitErr); !errors.As(err, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("expected the child's exit status 2 to fail the check, got %v", err)
	}
	t.Log("child exit status 2 was rejected")

	writeCLIFile(t, filepath.Dir(logPath), filepath.Base(logPath), []byte("WARNING: DATA RACE\n"))
	if err := checkFederationWalletExit(logPath, nil); err == nil {
		t.Fatal("a race report with a zero exit status passed the check")
	}
	t.Log("race report in a zero-exit log was rejected")
}

func federationCLIHTTP(t *testing.T, ctx context.Context, client *http.Client, method, target, body string) (int, string, []byte) {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, response.Header.Get("Location"), raw
}

func writeCLIFile(t *testing.T, dir, name string, value []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), value, 0o600); err != nil {
		t.Fatal(err)
	}
}

func checkNativeCLIAdvertising(t *testing.T, ctx context.Context, client *http.Client, base string) {
	t.Helper()
	metadata := make(chan []string, 1)
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var meta struct {
			Prefixes []string `json:"client_id_prefixes_supported"`
		}
		if r.Method == http.MethodPost && r.ParseForm() == nil &&
			json.Unmarshal([]byte(r.PostForm.Get("wallet_metadata")), &meta) == nil {
			metadata <- meta.Prefixes
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer legacy.Close()
	values := url.Values{"client_id": {"legacy-test-client"}, "request_uri": {legacy.URL}, "request_uri_method": {"post"}}
	federationCLIHTTP(t, ctx, client, http.MethodGet, base+"/authorize?"+values.Encode(), "")
	select {
	case prefixes := <-metadata:
		if len(prefixes) == 0 || slices.Contains(prefixes, "openid_federation") {
			t.Fatal("the default Wallet advertised Federation or omitted its native prefixes")
		}
	default:
		t.Fatal("the default Wallet did not send its native POST metadata")
	}
}

func TestFederationProductionTransport(t *testing.T) {
	f := newFederationFixture(t, nil)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.server.Certificate().Raw})
	wrongCA, err := mock.GenerateRootCACert(federationTestKey(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, entity, want string
		loopback           bool
		ca                 []byte
	}{
		{name: "HTTPS with CA and loopback", loopback: true, ca: ca},
		{name: "loopback by default blocked", ca: ca, want: "SSRF"},
		{name: "hostname mismatch", entity: strings.Replace(f.entityID(), "127.0.0.1", "localhost", 1), loopback: true, ca: ca, want: "certificate"},
		{name: "DNS loopback at dial", entity: strings.Replace(f.entityID(), "127.0.0.1", "localhost", 1), ca: ca, want: "SSRF"},
		{name: "untrusted CA", loopback: true, ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wrongCA.Raw}), want: "unknown authority"},
		{name: "HTTP", entity: strings.Replace(f.entityID(), "https://", "http://", 1), loopback: true, ca: ca, want: "https"},
		{name: "other port", entity: "https://127.0.0.1:1/rp", loopback: true, ca: ca, want: "not authorized"},
		{name: "DNS outside allowlist", entity: "https://unlisted.invalid/rp", loopback: true, ca: ca, want: "not authorized"},
		{name: "private IP at dial", entity: "https://192.168.0.1/rp", loopback: true, ca: ca, want: "SSRF"},
		{name: "link local at dial", entity: "https://169.254.169.254/rp", loopback: true, ca: ca, want: "SSRF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := f.config
			config.AllowLoopbackHTTPS, config.TLSCAPEM = tc.loopback, tc.ca
			if tc.name == "private IP at dial" || tc.name == "link local at dial" || tc.name == "hostname mismatch" || tc.name == "DNS loopback at dial" {
				config.AllowedOrigins = append(slices.Clone(config.AllowedOrigins), strings.TrimSuffix(tc.entity, "/rp"))
			}
			verifier, err := NewFederationVerifier(config)
			if err != nil {
				t.Fatal(err)
			}
			if tc.entity == "" {
				err = f.verify(t, verifier)
			} else {
				_, err = verifier.resolveVerifierKeys(t.Context(), tc.entity)
			}
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if tc.want == "SSRF" {
				if !errors.Is(err, fapihttp.ErrSSRFBlocked) {
					t.Fatalf("want protected transport refusal, got %v", err)
				}
			} else if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("want refusal containing %q, got %v", tc.want, err)
			}
		})
	}
	t.Run("redirect on trust fetch", func(t *testing.T) {
		var redirected atomic.Int32
		f := newFederationFixture(t, func(f *federationFixture) {
			f.mux.HandleFunc("/unexpected", func(http.ResponseWriter, *http.Request) { redirected.Add(1) })
			f.serveRP = func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/unexpected", http.StatusTemporaryRedirect)
			}
		})
		f.config.AllowLoopbackHTTPS, f.config.TLSCAPEM = true, ca
		v, err := NewFederationVerifier(f.config)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.verify(t, v); err == nil || !strings.Contains(err.Error(), "redirect") || redirected.Load() != 0 {
			t.Fatalf("trust redirect not refused before following it: %v", err)
		}
	})
}
