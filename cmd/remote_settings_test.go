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

package cmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/eudi-dev/eudi-dev/v3/internal/experimental"

	"github.com/spf13/cobra"

	"github.com/eudi-dev/eudi-dev/v3/internal/mock"
	"github.com/eudi-dev/eudi-dev/v3/internal/remote"
	"github.com/eudi-dev/eudi-dev/v3/internal/trustedlists"
	"github.com/eudi-dev/eudi-dev/v3/internal/wallet"
)

func runWalletListWithMode(t *testing.T, mode string) error {
	t.Helper()
	t.Cleanup(func() {
		walletValidationMode = string(wallet.ValidationModeDebug)
		walletCmd.PersistentFlags().Lookup("mode").Changed = false
	})
	rootCmd.SetArgs([]string{"wallet", "list", "--mode", mode})
	return rootCmd.Execute()
}

// A running wallet applies its settings to every step of a flow. A flag with
// the wallet's own value changes nothing, so only a differing flag fails.
func TestRunningWalletRefusesOnlyDifferingModeOnTheRemoteRoute(t *testing.T) {
	resetRemoteTestState(t)
	url, _ := startRemoteTestWallet(t)
	if _, err := remote.SetActive(url); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = remote.SetActive("") })

	if err := runWalletListWithMode(t, "debug"); err != nil {
		t.Fatalf("the wallet's own mode was refused: %v", err)
	}
	err := runWalletListWithMode(t, "strict")
	if err == nil || !strings.Contains(err.Error(), "--mode is debug on the running wallet") {
		t.Fatalf("a differing mode: %v", err)
	}
}

// The outbound HTTP flags follow the same rule as --mode on every managed
// command.
func TestRunningWalletRefusesOnlyDifferingTLSVerify(t *testing.T) {
	resetRemoteTestState(t)
	url, _ := startRemoteTestWallet(t)
	flag := walletCmd.PersistentFlags().Lookup("tls-verify")
	t.Cleanup(func() { _ = flag.Value.Set(flag.DefValue); flag.Changed = false })
	run := func(value string) error {
		flag.Changed = false
		rootCmd.SetArgs([]string{"wallet", "list", "--remote", url, "--tls-verify=" + value})
		return rootCmd.Execute()
	}
	if err := run("false"); err != nil {
		t.Fatalf("the wallet's own --tls-verify was refused: %v", err)
	}
	if err := run("true"); err == nil || !strings.Contains(err.Error(), "--tls-verify is off on the running wallet") {
		t.Fatalf("a differing --tls-verify: %v", err)
	}
}

func TestRunningWalletRefusesOnlyDifferingModeOnTheLocalServerRoute(t *testing.T) {
	resetRemoteTestState(t)
	useLocalTestWallet(t)
	url, _ := startRemoteTestWallet(t)
	if err := remote.RegisterInstance(remote.Instance{
		PID: os.Getpid(), Port: portFromURL(t, url), URL: url,
		WalletDir: wallet.NewWalletStore(walletDir).Dir, StartedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	if err := runWalletListWithMode(t, "debug"); err != nil {
		t.Fatalf("the wallet's own mode was refused: %v", err)
	}
	if err := runWalletListWithMode(t, "strict"); err == nil || !strings.Contains(err.Error(), "--mode is debug") {
		t.Fatalf("a differing mode: %v", err)
	}
}

func testCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test RP CA"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// The conformance flags of accept and scan compare with the running wallet's
// settings and trusted lists.
func TestRunningWalletComparesConformanceFlags(t *testing.T) {
	resetRemoteTestState(t)
	trusted := testCAPEM(t)
	holderKey, _ := mock.GenerateKey()
	issuerKey, _ := mock.GenerateKey()
	w := wallet.New(holderKey, issuerKey, false)
	w.RequireHAIP = true
	w.TrustSettings.RelyingPartyCAPEM = trusted
	srv := wallet.NewServer(w, 0, nil)
	srv.ShutdownFunc = func() {}
	addr, err := srv.ListenAndServeBackground()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Shutdown)
	c := remote.NewClient(addr)

	same := walletConformance{settings: wallet.ConformanceSettings{ValidationMode: wallet.ValidationModeDebug, RequireHAIP: true}, trust: trustedlists.Settings{RelyingPartyCAPEM: trusted}}
	if err := checkRemoteSettings(c, []string{"--haip", "--relying-party-ca"}, same); err != nil {
		t.Fatalf("flags with the wallet's own values were refused: %v", err)
	}

	differ := walletConformance{settings: wallet.ConformanceSettings{ValidationMode: wallet.ValidationModeDebug}, trust: trustedlists.Settings{RelyingPartyCAPEM: testCAPEM(t)}}
	err = checkRemoteSettings(c, []string{"--haip", "--relying-party-ca"}, differ)
	if err == nil || !strings.Contains(err.Error(), "--haip is set on the running wallet") || !strings.Contains(err.Error(), "--relying-party-ca names 1 CA certificates the running wallet does not trust") {
		t.Fatalf("differing flags: %v", err)
	}

	w.SetConformance(wallet.ConformanceSettings{ValidationMode: wallet.ValidationModeDebug, Settings: experimental.Settings{TransactionData: true}})
	transactionData := walletConformance{settings: w.Conformance()}
	if err := checkRemoteSettings(c, []string{"--experimental", "--transaction-data", "--delegate-sd-jwt"}, transactionData); err != nil {
		t.Fatalf("experimental flags with the wallet's own values were refused: %v", err)
	}
	all := transactionData
	all.settings.DelegateSDJWT = true
	if err := checkRemoteSettings(c, []string{"--experimental"}, all); err == nil || !strings.Contains(err.Error(), "--experimental: Delegate SD-JWT is off on the running wallet") {
		t.Fatalf("--experimental against a wallet without Delegate SD-JWT: %v", err)
	}
	if err := checkRemoteSettings(c, []string{"--delegate-sd-jwt"}, all); err == nil || !strings.Contains(err.Error(), "--delegate-sd-jwt is off on the running wallet") {
		t.Fatalf("--delegate-sd-jwt against a wallet without it: %v", err)
	}
}

// accept, scan and serve share the conformance flags, and the flags apply
// every setting to the wallet.
func TestConformanceFlagsApplyEverySetting(t *testing.T) {
	for _, cmd := range []*cobra.Command{walletAcceptCmd(), walletScanCmd(), walletServeCmd()} {
		for _, name := range conformanceFlagNames() {
			if cmd.Flags().Lookup(name) == nil {
				t.Errorf("%s has no --%s", cmd.Name(), name)
			}
		}
	}

	cmd := &cobra.Command{Use: "accept"}
	flags := addConformanceFlags(cmd)
	if err := cmd.ParseFlags([]string{"--haip", "--arf", "--require-encrypted-request", "--client-attestation", "--vci-version", "1.1", "--key-attestation-level", "none", "--key-attestation-proof-key", "none"}); err != nil {
		t.Fatal(err)
	}
	conformance, err := flags.resolve()
	if err != nil {
		t.Fatal(err)
	}
	w := newTestServeWallet(t)
	conformance.apply(w)
	got := w.Conformance()
	if !got.RequireHAIP || !got.RequireARF || !got.RequireEncryptedRequest || !got.ForceClientAttestation || got.VCIVersion != wallet.VCIVersion11 || got.KeyAttestationLevel != "none" || got.KeyAttestationProofKey != wallet.ProofKeyNone {
		t.Errorf("applied %+v", got)
	}
}

// wallet serve warns on stderr about each experimental feature that has an
// effect.
const (
	transactionDataWarning = "warning: Transaction data is experimental (--transaction-data). Its behavior can change in any release.\n"
	delegateSDJWTWarning   = "warning: Delegate SD-JWT is experimental (--delegate-sd-jwt). Its behavior can change in any release.\n"
)

// --experimental turns on every experimental feature. A feature flag on the
// command wins. The settings keep each switch, and wallet serve warns once
// about each feature that has an effect.
func TestExperimentalFlagsSetTheFeaturesAndWarnOnStderr(t *testing.T) {
	for _, tc := range []struct {
		args            []string
		transactionData bool
		delegateSDJWT   bool
		federation      bool
	}{
		{nil, false, false, false},
		{[]string{"--transaction-data"}, true, false, false},
		{[]string{"--transaction-data", "--delegate-sd-jwt"}, true, true, false},
		{[]string{"--delegate-sd-jwt"}, false, true, false},
		{[]string{"--experimental"}, true, true, true},
		{[]string{"--experimental", "--delegate-sd-jwt=false"}, true, false, true},
		{[]string{"--experimental", "--transaction-data=false"}, false, true, true},
		{[]string{"--experimental=false", "--transaction-data"}, true, false, false},
		{[]string{"--openid-federation"}, false, false, true},
		{[]string{"--experimental", "--openid-federation=false"}, true, true, false},
	} {
		cmd, opts := walletServeCmdWithOptions()
		var stderr bytes.Buffer
		cmd.SetErr(&stderr)
		if err := cmd.ParseFlags(tc.args); err != nil {
			t.Fatal(err)
		}
		conformance, err := serveConformance(cmd, opts)
		if err != nil {
			t.Fatal(err)
		}
		want := ""
		if tc.transactionData {
			want += transactionDataWarning
			if tc.delegateSDJWT {
				want += delegateSDJWTWarning
			}
		}
		if tc.federation {
			want += "warning: OpenID Federation is experimental (--openid-federation). Its behavior can change in any release.\n"
		}
		if stderr.String() != want {
			t.Errorf("%v: stderr %q, want %q", tc.args, stderr.String(), want)
		}
		if s := conformance.settings; s.TransactionData != tc.transactionData || s.DelegateSDJWT != tc.delegateSDJWT || s.OpenIDFederation != tc.federation {
			t.Errorf("%v: settings %+v", tc.args, s.Settings)
		}
	}
}

// --arf turns on --haip, because the ARF builds on HAIP. An explicit --haip
// value wins.
func TestARFFlagTurnsOnHAIP(t *testing.T) {
	for _, tc := range []struct {
		args []string
		haip bool
	}{
		{[]string{"--arf"}, true},
		{[]string{"--arf", "--haip=false"}, false},
	} {
		cmd := &cobra.Command{Use: "accept"}
		flags := addConformanceFlags(cmd)
		if err := cmd.ParseFlags(tc.args); err != nil {
			t.Fatal(err)
		}
		conformance, err := flags.resolve()
		if err != nil {
			t.Fatal(err)
		}
		if conformance.settings.RequireHAIP != tc.haip || !conformance.settings.RequireARF {
			t.Errorf("%v: require_haip=%v require_arf=%v, want %v and true", tc.args, conformance.settings.RequireHAIP, conformance.settings.RequireARF, tc.haip)
		}
	}
}
