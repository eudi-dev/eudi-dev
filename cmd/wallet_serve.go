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
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/eudi-dev/eudi-dev/v3/internal/config"
	"github.com/eudi-dev/eudi-dev/v3/internal/credtemplate"
	"github.com/eudi-dev/eudi-dev/v3/internal/demorp"
	"github.com/eudi-dev/eudi-dev/v3/internal/experimental"
	"github.com/eudi-dev/eudi-dev/v3/internal/format"
	"github.com/eudi-dev/eudi-dev/v3/internal/imprint"
	"github.com/eudi-dev/eudi-dev/v3/internal/keys"
	"github.com/eudi-dev/eudi-dev/v3/internal/netaddr"
	"github.com/eudi-dev/eudi-dev/v3/internal/news"
	"github.com/eudi-dev/eudi-dev/v3/internal/oid4vp"
	"github.com/eudi-dev/eudi-dev/v3/internal/provider"
	"github.com/eudi-dev/eudi-dev/v3/internal/registrar"
	"github.com/eudi-dev/eudi-dev/v3/internal/remote"
	"github.com/eudi-dev/eudi-dev/v3/internal/serverlog"
	"github.com/eudi-dev/eudi-dev/v3/internal/statuslist"
	"github.com/eudi-dev/eudi-dev/v3/internal/storage"
	"github.com/eudi-dev/eudi-dev/v3/internal/txtemplate"
	"github.com/eudi-dev/eudi-dev/v3/internal/urlhandler"
	"github.com/eudi-dev/eudi-dev/v3/internal/wallet"
	"github.com/eudi-dev/eudi-dev/v3/internal/web"
	"github.com/eudi-dev/eudi-dev/v3/internal/webui"
)

type walletServeOptions struct {
	Port                     int
	Listen                   string
	AllowPrivateNetworks     bool
	AutoAccept               bool
	CredFiles                []string
	CredentialsFile          string
	CatalogFile              string
	RelyingPartiesFile       string
	TemplatesFile            string
	TransactionTemplatesFile string
	ConfigDir                string
	ConfigReload             time.Duration
	Check                    bool
	PID                      bool
	KeyPath                  string
	IssuerKey                string
	SessionTranscript        string
	Register                 bool
	NoRegister               bool
	StatusList               bool
	StatusListTTL            time.Duration
	StatusListLifetime       time.Duration
	BaseURL                  string
	Docker                   bool
	PreferredFormat          string
	Conformance              *conformanceFlags
	FederationConfig         string
	AdhocDisplayImages       bool
	DemoIssuerClientAuth     string
	DemoIssuerKeyAttest      string
	VCIClientID              string
	VCIRedirectURI           string
	IssuerName               string
	NoBuiltins               bool
	Demo                     bool
	DemoReset                string
	ImprintFile              string
	Theme                    string
	NewsFile                 string
	ConsentAPI               bool
	LegacyConsentAPI         bool
	Detached                 bool
	ServeTLS                 bool
	DemoVerifierIssuerCAs    []string
	DemoIssuerIdentity       demoIdentityFlags
	DemoVerifierIdentity     demoIdentityFlags
	LogFormat                string
}

func walletServeCmd() *cobra.Command {
	cmd, _ := walletServeCmdWithOptions()
	return cmd
}

// Return the options so tests exercise the same flag parsing and demo defaults as the
// command.
func walletServeCmdWithOptions() (*cobra.Command, *walletServeOptions) {
	var opts walletServeOptions

	cmd := &cobra.Command{
		Use:   "serve",
		Args:  cobra.NoArgs,
		Short: "Start the wallet server with its web UI",
		Long: `Start a persistent wallet server with a web UI for managing credentials and handling OID4VP/OID4VCI flows.

Capabilities:
  - Web UI for credentials, consent, the registrar and the trusted lists
  - OID4VP authorization endpoint (/authorize)
  - OID4VCI credential offer endpoint (/credential-offer)
  - Trusted list endpoints (/api/trustlist and /api/trustlists)
  - Demo issuer (/issuer/) and demo verifier (/verifier/)
  - Decoder (/decoder/)
  - Activity log

--register also registers the URL scheme handlers, so links with these schemes
open this wallet: openid4vp://, eudi-openid4vp://, haip-vp://, eu-eaap://,
openid-credential-offer://, haip-vci:// and eu-eaa-offer://.

Every flag can also be set as EUDI_DEV_<FLAG>, such as EUDI_DEV_BASE_URL for --base-url. A flag on the command line wins.`,
		PreRunE: func(cmd *cobra.Command, args []string) error {
			consentAPIFlag := cmd.Flags().Changed("consent-api")
			legacyConsentAPIFlag := cmd.Flags().Changed("demo-consent-api")
			consentAPIFlagValue := opts.ConsentAPI
			legacyConsentAPIFlagValue := opts.LegacyConsentAPI
			if err := applyServeEnv(cmd.Flags(), &opts); err != nil {
				return err
			}
			// The compatibility flag has a separate environment variable. Resolve
			// the shared policy after reading both, with an explicit flag taking
			// precedence over the other spelling's environment variable.
			if consentAPIFlag {
				opts.ConsentAPI = consentAPIFlagValue
			} else if legacyConsentAPIFlag {
				opts.ConsentAPI = legacyConsentAPIFlagValue
			} else if cmd.Flags().Changed("consent-api") {
				// The canonical environment variable already set opts.ConsentAPI.
			} else if cmd.Flags().Changed("demo-consent-api") {
				opts.ConsentAPI = opts.LegacyConsentAPI
			} else {
				opts.ConsentAPI = !opts.Demo
			}
			// The root command applies --no-color before the environment is read.
			applyNoColor()
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rejectJSON("wallet serve runs until stopped. Use --log-format json for JSON log records"); err != nil {
				return err
			}
			return runWalletServe(cmd, &opts)
		},
	}

	cmd.Flags().IntVar(&opts.Port, "port", config.DefaultWalletPort, "Wallet server port")
	addListenFlag(cmd, &opts.Listen, "--docker binds 0.0.0.0 unless this flag or the variable is set. ")
	cmd.Flags().BoolVar(&opts.AutoAccept, "auto-accept", false, "Approve presentations and credential offers without asking. --demo ignores $EUDI_DEV_AUTO_ACCEPT and takes this flag from the command line only")
	cmd.Flags().StringSliceVar(&opts.CredFiles, "credential", nil, "Import a credential from a file (repeatable)")
	cmd.Flags().StringVar(&opts.CredentialsFile, "credentials", "", "Credentials to issue or import on every start and after a demo reset: a YAML or JSON file, a directory of such files, or '-' for stdin")
	cmd.Flags().StringVar(&opts.CatalogFile, "catalog", "", "Attestation types to pre-register in the catalogue on every start and after a demo reset: a YAML or JSON file, a directory of such files, or '-' for stdin")
	cmd.Flags().StringVar(&opts.RelyingPartiesFile, "relying-parties", "", "Relying parties to register with the wallet's registrar on every start and after a demo reset: a YAML or JSON file, a directory of such files, or '-' for stdin")
	cmd.Flags().StringVar(&opts.TemplatesFile, "templates", "", "Credential templates to offer, read-only next to the templates in --templates-dir: a YAML or JSON file, a directory of such files, or '-' for stdin. A file holds one template or several")
	cmd.Flags().StringVar(&opts.TransactionTemplatesFile, "transaction-templates", "", "Transaction templates to offer, read-only next to the stored ones: a YAML or JSON file, a directory of such files, or '-' for stdin. A file holds one template or several")
	cmd.Flags().StringVar(&opts.ConfigDir, "config", "", "Directory with the configuration files: templates, transaction-templates, catalog, relying-parties and credentials, each as a subdirectory or as a .yaml, .yml or .json file of that name. An input can't also be set by its own flag")
	cmd.Flags().BoolVar(&opts.NoBuiltins, "no-builtins", false, "Leave out the built-in templates and the demo verifier. The wallet serves only the content from --config")
	cmd.Flags().DurationVar(&opts.ConfigReload, "config-reload", 0, "Read the configuration files again at this interval, such as 30s, and apply a change once two reads in a row agree. 0 (the default) reads them once at startup")
	cmd.Flags().StringVar(&opts.FederationConfig, "federation-config", "", "JSON file with OpenID Federation trust anchors and allowed HTTPS origins")
	cmd.Flags().BoolVar(&opts.Check, "check", false, "Load the configuration into a fresh wallet in memory, print what it holds and exit without serving")
	cmd.Flags().BoolVar(&opts.PID, "pid", false, "Issue the default PID credentials (SD-JWT VC and mdoc) at startup")
	cmd.Flags().StringVar(&opts.KeyPath, "key", "", "Holder private key file (PEM/JWK). Uses the stored key or auto-generates one if omitted")
	cmd.Flags().StringVar(&opts.IssuerKey, "issuer-key", "", "Issuer key for generated PIDs (PEM/JWK)")
	cmd.Flags().StringVar(&opts.SessionTranscript, "session-transcript", "oid4vp", "mdoc session transcript mode: 'oid4vp' (OID4VP 1.0, default) or 'iso' (ISO 18013-7)")
	cmd.Flags().BoolVar(&opts.Register, "register", false, "Register OS URL scheme handlers (openid4vp://, eudi-openid4vp://, haip-vp://, eu-eaap://, openid-credential-offer://, haip-vci://, eu-eaa-offer://)")
	cmd.Flags().BoolVar(&opts.NoRegister, "no-register", false, "Skip URL scheme registration (overrides --register)")
	cmd.Flags().BoolVar(&opts.StatusList, "status-list", false, "Embed status list references in generated credentials. Credentials requested from the demo issuer without an offer get one too")
	cmd.Flags().DurationVar(&opts.StatusListTTL, "status-list-ttl", statuslist.DefaultTTL, "ttl claim of the wallet's status list token: how long a verifier may cache it, in whole seconds such as 300s or 1h")
	cmd.Flags().DurationVar(&opts.StatusListLifetime, "status-list-lifetime", statuslist.DefaultLifetime, "Time from iat to exp of the wallet's status list token, in whole seconds such as 24h. The wallet signs a fresh token for each request")
	cmd.Flags().StringVar(&opts.BaseURL, "base-url", "", "Public URL of the wallet, optionally with a path prefix such as https://example.com/eudi. The HTTPS endpoints use the same host")
	cmd.Flags().BoolVar(&opts.Docker, "docker", false, "Use host.docker.internal instead of localhost for both HTTP and HTTPS wallet endpoint URLs")
	opts.Conformance = addConformanceFlags(cmd)
	cmd.Flags().StringVar(&opts.PreferredFormat, "preferred-format", "", "Preferred credential format when multiple match: 'dc+sd-jwt', 'mso_mdoc', or 'jwt_vc_json'")
	cmd.Flags().BoolVar(&opts.AdhocDisplayImages, "adhoc-display-images", false, "Store the URL of an issuer's https display image and load the image each time a card shows it, instead of storing the image once. The issuer then sees each view. Data URIs, template images and http URLs are still stored")
	cmd.Flags().StringVar(&opts.DemoIssuerClientAuth, "demo-issuer-client-auth", string(demorp.ClientAuthRequired), "Client authentication at the PAR and token endpoints of the demo issuer: 'required' (HAIP 1.0 §4.4.1, the default) or 'optional', which also accepts wallets without a wallet attestation")
	cmd.Flags().StringVar(&opts.DemoIssuerKeyAttest, "demo-issuer-key-attestation", string(demorp.KeyAttestationOptional), "Key attestation requirement of the demo issuer's credential endpoint: 'optional' (default, also accepts jwt proofs without a key attestation) or 'required' (every proof must carry a key attestation, CIR (EU) 2024/2979 Annex Ib TR_KA-4)")
	cmd.Flags().StringVar(&opts.VCIClientID, "vci-client-id", "", "Fixed client ID for OID4VCI flows. Unset, flows with attestation-based client authentication use a client ID derived from the wallet provider key, and other flows use the wallet origin")
	cmd.Flags().StringVar(&opts.IssuerName, "issuer-name", "", "Display name of the wallet's issuer. Shown on its pages, in its issuer metadata and on issued credentials (default: the demo issuer's name)")
	cmd.Flags().StringVar(&opts.VCIRedirectURI, "vci-redirect-uri", "", "Redirect URI for OpenID4VCI authorization code flows (default /callback of the wallet origin)")
	cmd.Flags().BoolVar(&opts.Demo, "demo", false, "Public demo profile: implies --pid (not with --no-builtins), --mode debug, --haip, --arf, --vci-version 1.1 and the existing transaction data and delegation experimental features (all overridable), disables process/filesystem endpoints, blocks fetches to loopback and private networks unless --allow-private-networks is given, ignores $EUDI_DEV_AUTO_ACCEPT")
	addAllowPrivateNetworksFlag(cmd, &opts.AllowPrivateNetworks, "With --demo it also allows loopback. Keep that off on a host that faces the internet. ")
	cmd.Flags().StringVar(&opts.DemoReset, "demo-reset", "1h", "When to restore the clean demo baseline: an interval (24h), a daily wall-clock time (00:00), or one with a timezone (\"00:00 Europe/Berlin\"). 0 disables. Requires --demo")
	cmd.Flags().StringVar(&opts.Theme, "theme", "", "Theme directory with theme.css, theme.yaml, a logo and a favicon. Missing files and colors come from the built-in theme. See docs/wallet/themes.md")
	cmd.Flags().StringVar(&opts.ImprintFile, "imprint-file", "", "HTML snippet with the site operator's legal notice, served at /imprint (required for public EU hosting)")
	cmd.Flags().BoolVar(&opts.ConsentAPI, "consent-api", false, "Let API and CLI clients answer consent requests. Defaults to false with --demo and true otherwise")
	cmd.Flags().BoolVar(&opts.LegacyConsentAPI, "demo-consent-api", true, "")
	_ = cmd.Flags().MarkHidden("demo-consent-api")
	cmd.Flags().StringVar(&opts.NewsFile, "news-file", "", "HTML snippet with news for visitors of a public demo, shown once in a popup and again from the footer link. Requires --demo")
	cmd.Flags().BoolVar(&opts.ServeTLS, "serve-tls", false, "Serve an https --base-url with the wallet's own TLS certificate instead of an external TLS terminator. The HTTP port stays open too")
	cmd.Flags().StringArrayVar(&opts.DemoVerifierIssuerCAs, "demo-verifier-issuer-ca", nil, "PEM file with extra issuer CA certificates for the demo verifier, in addition to the providers on the wallet's trusted lists (repeatable). Use it for credentials issued outside this wallet, such as in an OIDF conformance suite run")
	addDemoIdentityFlags(cmd, &opts.DemoIssuerIdentity, "issuer", "issuer_info", "metadata")
	addDemoIdentityFlags(cmd, &opts.DemoVerifierIdentity, "verifier", "verifier_info", "request objects")
	cmd.Flags().StringVar(&opts.LogFormat, "log-format", "", "Console output format: 'text' (the default) or 'json' (one JSON record per line on stdout, for log collectors)")
	cmd.Flags().BoolVarP(&opts.Detached, "detached", "d", false, "Run the server as a background process and return once it responds. Output goes to <wallet-dir>/serve.log")
	return cmd, &opts
}

// applyServeEnv sets the serve flags from the environment. A public demo
// approves without asking only when --auto-accept is on the command line. The
// image sets EUDI_DEV_AUTO_ACCEPT=true for local use, so the variable does not
// reach a demo.
func applyServeEnv(flags *pflag.FlagSet, opts *walletServeOptions) error {
	autoAcceptGiven := flags.Changed("auto-accept")
	if err := applyFlagEnv(flags); err != nil {
		return err
	}
	if opts.Demo && !autoAcceptGiven {
		flag := flags.Lookup("auto-accept")
		if err := flag.Value.Set(flag.DefValue); err != nil {
			return err
		}
		flag.Changed = false
	}
	return nil
}

// validateStatusListTiming checks the status list flags. Section 5.1 of
// draft-ietf-oauth-status-list makes ttl a positive number of seconds. The
// wallet writes exp in whole seconds, so a fraction of the lifetime would be cut off.
func validateStatusListTiming(ttl, lifetime time.Duration) error {
	if ttl < time.Second || ttl%time.Second != 0 {
		return fmt.Errorf("--status-list-ttl must be a whole number of seconds and at least 1s, got %s", ttl)
	}
	if lifetime < time.Second || lifetime%time.Second != 0 {
		return fmt.Errorf("--status-list-lifetime must be a whole number of seconds and at least 1s, got %s", lifetime)
	}
	if ttl > lifetime {
		fmt.Fprintf(os.Stderr, "warning: --status-list-ttl %s is longer than --status-list-lifetime %s, so a cached status list token expires before a verifier fetches a new one\n", ttl, lifetime)
	}
	return nil
}

func validateServeTLSBaseURL(baseURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("requires an https --base-url with an explicit port, got %q", baseURL)
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return fmt.Errorf("requires an https --base-url, got %q", baseURL)
	}
	if parsed.Port() == "" {
		return fmt.Errorf("requires an explicit port in --base-url so the TLS listener knows where to bind, got %q", baseURL)
	}
	return nil
}

func loadVerifierTrustAnchors(paths []string) ([]*x509.Certificate, error) {
	var anchors []*x509.Certificate
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		certs, err := keys.ParseCertificatesPEM(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		anchors = append(anchors, certs...)
	}
	return anchors, nil
}

// serveConformance resolves the conformance flags of wallet serve. The demo
// profile changes the defaults of the flags not set on the command line.
func serveConformance(cmd *cobra.Command, opts *walletServeOptions) (walletConformance, error) {
	if opts.Demo {
		f := opts.Conformance
		// The PID baseline needs the built-in PID templates.
		if !cmd.Flags().Changed("pid") && !opts.NoBuiltins {
			opts.PID = true
		}
		if !cmd.Flags().Changed("mode") {
			f.mode = string(wallet.ValidationModeDebug)
		}
		if !cmd.Flags().Changed("haip") {
			f.haip = true
		}
		if !cmd.Flags().Changed("arf") {
			f.arf = true
		}
		if !cmd.Flags().Changed("vci-version") {
			f.vciVersion = string(wallet.VCIVersion11)
		}
		if !cmd.Flags().Changed(experimental.AllFlag) {
			f.experimental = true
		}
	}
	conformance, err := opts.Conformance.resolve()
	if err != nil {
		return walletConformance{}, err
	}
	if opts.Demo && !cmd.Flags().Changed(experimental.AllFlag) && !cmd.Flags().Changed(experimental.OpenIDFederation.Flag) {
		conformance.settings.OpenIDFederation = false
	}
	experimental.Warn(cmd.ErrOrStderr(), conformance.settings.Effective())
	return conformance, nil
}

// servingConfigWarnings flags persisted serving config that cannot work in
// the current environment. It also flags credentials with embedded URLs not
// served by this server. Both situations come from serving config that changed
// after the URLs were persisted or issued.
func servingConfigWarnings(w *wallet.Wallet, port int, docker bool) []string {
	var warnings []string

	if !docker && !runningInDocker() {
		for _, u := range []string{w.BaseURL, w.IssuerURL} {
			if host, _, err := net.SplitHostPort(urlHostPort(u)); err == nil && strings.EqualFold(host, netaddr.DockerHost) {
				warnings = append(warnings,
					fmt.Sprintf("%s uses a Docker hostname but this server does not run in Docker (start with --base-url or --docker to change it)", u))
				break
			}
		}
	}

	served := map[string]bool{}
	// A local port answers under every local host name, [::1] included.
	localPorts := map[string]bool{strconv.Itoa(port): true}
	for _, u := range []string{w.BaseURL, w.IssuerURL} {
		hp := urlHostPort(u)
		served[hp] = hp != ""
		if host, p, err := net.SplitHostPort(hp); err == nil && netaddr.IsLocal(host) {
			localPorts[p] = true
		}
	}
	servedHere := func(hostport string) bool {
		host, p, err := net.SplitHostPort(hostport)
		return served[hostport] || (err == nil && localPorts[p] && netaddr.IsLocal(host))
	}

	var stale []string
	for _, c := range w.GetCredentials() {
		mismatch := false
		if ref := wallet.CredentialStatusRef(c); ref != nil {
			if hp := urlHostPort(ref.URI); hp != "" && isLocalTestHostPort(hp) && !servedHere(hp) {
				mismatch = true
			}
		}
		if iss, ok := c.Claims["iss"].(string); ok {
			if hp := urlHostPort(iss); hp != "" && isLocalTestHostPort(hp) && !servedHere(hp) {
				mismatch = true
			}
		}
		if mismatch {
			stale = append(stale, credLabel(c))
		}
	}
	if len(stale) > 0 {
		warnings = append(warnings,
			fmt.Sprintf("%d credential(s) embed issuer or status list URLs this server does not serve (%s). Validation and status checks fail for them until they are issued again.", len(stale), strings.Join(stale, ", ")))
	}
	return warnings
}

func urlHostPort(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Host
}

// isLocalTestHostPort reports whether eudi-dev generates URLs for this host.
// Foreign issuers keep their own URLs and are never flagged.
func isLocalTestHostPort(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	return netaddr.IsLocal(host)
}

// serveBaseURL picks the base URL of wallet serve: --base-url, or else the
// base URL stored by a previous run (ADR-0019). --docker alone moves a derived origin
// to the Docker host name.
func serveBaseURL(stored, flag string, flagSet, dockerSet bool) string {
	switch {
	case flagSet:
		return strings.TrimSpace(flag)
	case dockerSet:
		return ""
	}
	return strings.TrimSpace(stored)
}

func runningInDocker() bool {
	_, err := os.Stat("/.dockerenv")
	return err == nil
}

func serializeWalletServeArgs(cmd *cobra.Command) ([]string, error) {
	args := []string{}
	// The flag set holds the persistent flags of the parents too. The seed
	// is a secret and travels in the environment.
	cmd.Flags().Visit(func(flag *pflag.Flag) {
		switch flag.Name {
		case "register", "no-register", "detached", "seed":
			return
		}
		if values, ok := flag.Value.(pflag.SliceValue); ok {
			for _, value := range values.GetSlice() {
				args = append(args, "--"+flag.Name, value)
			}
			return
		}
		if flag.Value.Type() == "bool" {
			// Use --name=value to preserve explicit false values such as --haip=false
			// when starting the child.
			args = append(args, "--"+flag.Name+"="+flag.Value.String())
			return
		}
		args = append(args, "--"+flag.Name, flag.Value.String())
	})
	return args, nil
}

// credentialBannerLines lists the credentials as the UI does: one line per
// batch, with the subject attributes counted.
func credentialBannerLines(w *wallet.Wallet) []string {
	var lines []string
	for _, c := range w.ListedCredentials() {
		summary := w.CredentialSummaryWithBatch(c)
		details := fmt.Sprintf("%d claims", credClaimCount(summary))
		if size, ok := docNumber(summary, "batch_size"); ok && size >= 2 {
			details += fmt.Sprintf(", %d copies", int(size))
		}
		lines = append(lines, fmt.Sprintf("[%s] %s (%s)", c.Format, credLabel(c), details))
	}
	return lines
}

func demoWarnings(reachesPrivateNetworks, autoAccept bool) []string {
	var warnings []string
	if reachesPrivateNetworks {
		warnings = append(warnings, fmt.Sprintf("--%s lets this public demo reach loopback and private networks. Any visitor can make it send requests to local and internal services. Set %s=false on a host that faces the internet.", allowPrivateNetworksFlag, allowPrivateNetworksEnv))
	}
	if autoAccept {
		warnings = append(warnings, "--auto-accept lets this public demo present and accept credentials without asking. Visitors see no consent screen.")
	}
	return warnings
}

func demoModeDescription(autoAccept bool, resetSchedule string) string {
	details := []string{"admin API disabled"}
	if autoAccept {
		details = append(details, "auto-accept")
	}
	if resetSchedule != "" {
		details = append(details, resetSchedule)
	}
	return "public demo (" + strings.Join(details, ", ") + ")"
}

// parseDemoReset interprets the --demo-reset value: a duration ("24h", "0"),
// a daily wall-clock time ("00:00"), or one with an explicit zone
// ("00:00 Europe/Berlin"). A wall-clock schedule resets at the same local time
// every day, independent of process restarts.
func parseDemoReset(value string) (wallet.DemoOptions, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return wallet.DemoOptions{}, nil
	}
	if strings.Contains(value, ":") {
		schedule, err := wallet.ParseDailySchedule(value)
		if err != nil {
			return wallet.DemoOptions{}, err
		}
		return wallet.DemoOptions{ResetDaily: schedule}, nil
	}
	interval, err := time.ParseDuration(value)
	if err != nil {
		return wallet.DemoOptions{}, err
	}
	if interval < 0 {
		return wallet.DemoOptions{}, fmt.Errorf("interval must not be negative")
	}
	return wallet.DemoOptions{ResetInterval: interval}, nil
}

func demoResetDescription(opts wallet.DemoOptions) string {
	switch {
	case opts.ResetDaily != nil:
		return fmt.Sprintf("resets daily at %s", opts.ResetDaily)
	case opts.ResetInterval > 0:
		return fmt.Sprintf("resets every %s", opts.ResetInterval)
	default:
		return ""
	}
}

func runWalletServe(cmd *cobra.Command, opts *walletServeOptions) error {
	if err := applyConfigDir(opts); err != nil {
		return err
	}
	var stdinFlags []string
	for _, input := range serveConfigInputs(opts) {
		if *input.path == "-" {
			stdinFlags = append(stdinFlags, input.flag)
		}
	}
	slices.Sort(stdinFlags)
	if opts.Detached && len(stdinFlags) > 0 {
		return fmt.Errorf("a detached server has no stdin, so it can't read %s -", stdinFlags[0])
	}
	if len(stdinFlags) > 1 {
		return fmt.Errorf("only one of %s can read stdin", strings.Join(stdinFlags, ", "))
	}
	if opts.ConfigReload < 0 {
		return fmt.Errorf("--config-reload must not be negative")
	}
	if err := validateStatusListTiming(opts.StatusListTTL, opts.StatusListLifetime); err != nil {
		return err
	}
	if opts.ConfigReload > 0 && len(stdinFlags) > 0 {
		return fmt.Errorf("--config-reload reads the files again, but stdin can be read only once. Pass a file to %s", stdinFlags[0])
	}
	if opts.Check && opts.Detached {
		return fmt.Errorf("--check exits after loading the configuration, so it can't run detached")
	}
	listenHost, err := resolveListenHost(cmd, opts.Listen, opts.Docker)
	if err != nil {
		return err
	}
	localURL := netaddr.LocalURL(listenHost, opts.Port)
	if opts.Detached {
		return spawnDetachedServe(cmd, localURL, opts.Register, opts.NoRegister)
	}
	logFormat, err := serverlog.ParseFormat(opts.LogFormat)
	if err != nil {
		return fmt.Errorf("--log-format: %w", err)
	}
	if logFormat == serverlog.FormatJSON {
		restore, err := serverlog.RedirectProcessOutput(os.Stdout)
		if err != nil {
			return err
		}
		defer restore()
	}
	clientAuthMode, err := demorp.ParseClientAuthMode(opts.DemoIssuerClientAuth)
	if err != nil {
		return fmt.Errorf("--demo-issuer-client-auth: %w", err)
	}
	keyAttestationMode, err := demorp.ParseKeyAttestationMode(opts.DemoIssuerKeyAttest)
	if err != nil {
		return fmt.Errorf("--demo-issuer-key-attestation: %w", err)
	}
	if opts.ServeTLS {
		if err := validateServeTLSBaseURL(opts.BaseURL); err != nil {
			return fmt.Errorf("--serve-tls: %w", err)
		}
	}
	verifierTrustAnchors, err := loadVerifierTrustAnchors(opts.DemoVerifierIssuerCAs)
	if err != nil {
		return fmt.Errorf("--demo-verifier-issuer-ca: %w", err)
	}
	issuerIdentity, err := opts.DemoIssuerIdentity.load("issuer", registrar.IssuerInfoValue)
	if err != nil {
		return err
	}
	verifierIdentity, err := opts.DemoVerifierIdentity.load("verifier", registrar.VerifierInfoValue)
	if err != nil {
		return err
	}
	store, err := openServeStore(opts.Check)
	if err != nil {
		return err
	}
	w, err := store.LoadOrCreate()
	if err != nil {
		return fmt.Errorf("loading wallet: %w", err)
	}
	if templatesDir != "" {
		w.Templates = credtemplate.FileLocation(templatesDir)
	}
	w.Templates.Configured = &credtemplate.Configured{}
	w.TransactionTemplates.Configured = &txtemplate.Configured{}
	w.NoBuiltins = opts.NoBuiltins
	w.Templates.WithoutPredefined = opts.NoBuiltins
	w.TransactionTemplates.WithoutPredefined = opts.NoBuiltins
	if opts.KeyPath != "" {
		holderKey, err := loadWalletECKey(opts.KeyPath, "holder")
		if err != nil {
			return err
		}
		w.HolderKey = holderKey
	}
	if opts.IssuerKey != "" {
		ik, err := loadWalletECKey(opts.IssuerKey, "issuer")
		if err != nil {
			return err
		}
		w.IssuerKey = ik
	}

	if cmd.Flags().Changed("demo-reset") && !opts.Demo {
		return fmt.Errorf("--demo-reset requires --demo")
	}
	if opts.NewsFile != "" && !opts.Demo {
		return fmt.Errorf("--news-file requires --demo")
	}
	if opts.Theme != "" {
		theme, err := webui.LoadTheme(opts.Theme)
		if err != nil {
			return fmt.Errorf("--theme: %w", err)
		}
		webui.UseTheme(theme)
	}
	demoOpts, err := parseDemoReset(opts.DemoReset)
	if err != nil {
		return fmt.Errorf("invalid --demo-reset %q: %w", opts.DemoReset, err)
	}
	conformance, err := serveConformance(cmd, opts)
	if err != nil {
		return err
	}
	conformance.apply(w)
	if opts.FederationConfig != "" || cmd.Flags().Changed("federation-config") {
		if err := configureServeFederation(w, opts.FederationConfig, opts.Demo); err != nil {
			return fmt.Errorf("--federation-config: %w", err)
		}
	}
	if err := applyWalletOutbound(w); err != nil {
		return err
	}

	if opts.AutoAccept {
		w.SetAutoAccept(true)
	}

	if err := applySessionTranscriptMode(w, opts.SessionTranscript); err != nil {
		return err
	}

	if err := w.SetPreferredFormat(opts.PreferredFormat); err != nil {
		return fmt.Errorf("--preferred-format: %w", err)
	}
	// Always hold a request object encryption key so wallet_metadata can offer
	// it. --require-encrypted-request decides whether the Verifier must use it.
	if err := w.EnsureRequestEncryptionKey(); err != nil {
		return err
	}
	if opts.AdhocDisplayImages {
		w.AdhocDisplayImages = true
	}
	if opts.VCIClientID != "" {
		w.VCIClientID = strings.TrimSpace(opts.VCIClientID)
	}
	w.IssuerName = opts.IssuerName
	w.StatusListTTL = opts.StatusListTTL
	w.StatusListLifetime = opts.StatusListLifetime
	if opts.VCIRedirectURI != "" {
		w.VCIRedirectURI = opts.VCIRedirectURI
	}

	baseURL := serveBaseURL(w.BaseURL, opts.BaseURL, cmd.Flags().Changed("base-url"), cmd.Flags().Changed("docker"))
	origin, err := walletOrigin(opts.Port, baseURL, opts.Docker)
	if err != nil {
		return err
	}
	w.BaseURL = baseURL
	if baseURL == "" && opts.StatusList {
		w.BaseURL = origin.Base
	}
	w.IssuerURL = origin.Issuer

	// Default the callback URI to this wallet's origin so authorization code
	// offers work without extra flags. It is required before PAR, where the
	// wallet first sends its attestation.
	if w.VCIRedirectURI == "" {
		w.VCIRedirectURI = origin.Base + "/callback"
	}
	w.ServingOrigin = origin.Base

	// The serving URLs are resolved, so the policy can exempt them.
	operatorURLs := append([]string{w.BaseURL, w.IssuerURL, localURL}, w.TrustSettings.ConfiguredLists...)
	operatorURLs = append(operatorURLs, format.ProxyURLs(format.ProxySettings{HTTPProxy: walletHTTPProxy, HTTPSProxy: walletHTTPSProxy})...)
	reachesPrivateNetworks, err := installFetchPolicy(cmd, opts.AllowPrivateNetworks, opts.Demo, operatorURLs...)
	if err != nil {
		return err
	}

	if err := w.TrustedLists().FileListProblem(); err != nil {
		return fmt.Errorf("--trusted-list: %w", err)
	}
	cfg, err := loadServeConfig(opts)
	if err != nil {
		return err
	}
	// current is the applied configuration. A reload replaces it, and a demo
	// reset applies it again.
	var current atomic.Pointer[serveConfig]
	current.Store(cfg)
	// baseline adds the catalogue entries, the relying parties, the PID and the
	// startup credentials. A demo reset runs it again. On a demo, startup
	// credentials are protected unless an entry says otherwise.
	baselineChanged := false
	baseline := func() error {
		cfg := current.Load()
		_, changed, err := applyServeConfig(w, &serveConfig{templates: cfg.templates, transactionTemplates: cfg.transactionTemplates, catalog: cfg.catalog, relyingParties: cfg.relyingParties}, nil, opts.Demo)
		baselineChanged = baselineChanged || changed
		if err != nil {
			return err
		}
		if opts.PID {
			generate := func() error { return w.GenerateDefaultCredentials(nil, "") }
			if opts.Demo {
				generate = w.GenerateProtectedDefaults
			}
			if err := generate(); err != nil {
				return fmt.Errorf("generating PID credentials: %w", err)
			}
			baselineChanged = true
		}
		if cfg.credentials != nil {
			if err := w.AddFileCredentials(cfg.credentials, opts.Demo); err != nil {
				return fmt.Errorf("adding the credentials of %s: %w", opts.CredentialsFile, err)
			}
			baselineChanged = true
		}
		return nil
	}
	if err := baseline(); err != nil {
		return err
	}
	if opts.Check {
		fmt.Printf("The configuration loads into a fresh wallet:\n")
		for _, line := range cfg.summary(opts) {
			fmt.Printf("  %s\n", line)
		}
		if opts.PID {
			fmt.Printf("  the default PID credentials\n")
		}
		return nil
	}
	if baselineChanged {
		if err := store.Save(w); err != nil {
			return fmt.Errorf("saving wallet: %w", err)
		}
	}
	demoOpts.Baseline = baseline
	demoOpts.ConsentAPI = opts.ConsentAPI

	for _, path := range opts.CredFiles {
		if err := w.ImportCredentialFromFile(path); err != nil {
			return fmt.Errorf("importing credential %s: %w", path, err)
		}
	}
	if len(opts.CredFiles) > 0 {
		if err := store.Save(w); err != nil {
			return fmt.Errorf("saving wallet: %w", err)
		}
	}

	cyan := color.New(color.FgCyan, color.Bold)
	dim := color.New(color.Faint)
	yellow := color.New(color.FgYellow)
	publicHTTPURL := origin.Base
	httpsURL := w.IssuerURL
	issuerViaBaseURL := issuerServedByBaseURL(w.IssuerURL, w.BaseURL)

	cyan.Printf("%s %s\n", config.WalletName, Version)
	dim.Println("───────────────────────────────────────")
	fmt.Printf("  Server:        %s\n", localURL)
	if !netaddr.IsLoopback(listenHost) {
		yellow.Printf("                 bound to %s, open to the network\n", listenHost)
	}
	if publicHTTPURL != localURL {
		dim.Printf("                 %s\n", publicHTTPURL)
	}
	if issuerViaBaseURL {
		fmt.Printf("  Issuer:        %s (served via base URL, external TLS)\n", httpsURL)
		fmt.Printf("  Authorize:     %s/authorize\n", publicHTTPURL)
		fmt.Printf("  Trusted list:  %s/api/trustlist\n", publicHTTPURL)
		fmt.Printf("  Trusted lists: %s%s\n", publicHTTPURL, provider.TrustedListsPath)
	} else {
		fmt.Printf("  HTTPS:         %s\n", httpsURL)
		fmt.Printf("  Authorize:     %s/authorize\n", publicHTTPURL)
		dim.Printf("                 %s/authorize\n", httpsURL)
		fmt.Printf("  Trusted list:  %s/api/trustlist\n", publicHTTPURL)
		dim.Printf("                 %s/api/trustlist\n", httpsURL)
		fmt.Printf("  Trusted lists: %s%s\n", publicHTTPURL, provider.TrustedListsPath)
		dim.Printf("                 %s%s\n", httpsURL, provider.TrustedListsPath)
	}
	fmt.Printf("  Metadata:      %s/.well-known/jwt-vc-issuer\n", httpsURL)
	credentialLines := credentialBannerLines(w)
	fmt.Printf("  Credentials:   %d loaded\n", len(credentialLines))
	fmt.Printf("  Storage:       %s\n", store.Location())
	for i, line := range cfg.summary(opts) {
		label := "  Config:        "
		if i > 0 {
			label = "                 "
		}
		fmt.Printf("%s%s\n", label, line)
	}
	if opts.ConfigReload > 0 {
		dim.Printf("                 read again every %s\n", opts.ConfigReload)
	}
	if source := store.SeedSource(); source != "" {
		fmt.Printf("  Keys:          derived from the %s\n", source)
	}
	if store.SeedSource() == wallet.BuiltInSeedSource && (opts.Demo || store.Backend().Kind() != storage.KindMemory) {
		fmt.Fprintln(os.Stderr, "warning: the keys derive from the public seed eudi-dev. Anyone can derive this wallet's CA. Set EUDI_DEV_SEED to a secret, or to an empty value for random keys.")
	}
	if opts.Demo {
		for _, warning := range demoWarnings(reachesPrivateNetworks, w.AutoAccept) {
			fmt.Fprintln(os.Stderr, "warning: "+warning)
		}
	}
	fmt.Printf("  Validation:    %s\n", w.ValidationMode)
	if opts.Demo {
		fmt.Printf("  Mode:          %s\n", demoModeDescription(w.AutoAccept, demoResetDescription(demoOpts)))
	} else if w.AutoAccept {
		fmt.Printf("  Mode:          auto-accept\n")
	} else {
		fmt.Printf("  Mode:          interactive (consent UI)\n")
	}
	fmt.Printf("  Transcript:    %s\n", w.SessionTranscript)
	if w.VCIFeatureVersion() == wallet.VCIVersion11 {
		fmt.Printf("  OID4VCI:       1.1 draft features used where an issuer offers them\n")
	}
	if w.PreferredFormat != "" {
		fmt.Printf("  Preferred:     %s\n", w.PreferredFormat)
	}
	if w.BaseURL != "" {
		fmt.Printf("  Status List:   %s/api/statuslist\n", publicHTTPURL)
		dim.Printf("                 %s/api/statuslist\n", httpsURL)
	}
	if w.RequireEncryptedRequest {
		fmt.Printf("  Encrypted:     request object encryption required\n")
	}
	if w.TransactionData {
		types := append(slices.Clone(oid4vp.TS12TransactionDataTypes), w.TransactionDataTypes...)
		fmt.Printf("  Transactions:  transaction_data accepted (%s)\n", strings.Join(types, ", "))
	}
	if w.RequireHAIP {
		fmt.Printf("  HAIP:          enforced (presentations: x509_hash, direct_post.jwt, DCQL, signed request object, P-256 response encryption)\n")
		fmt.Printf("                 enforced (issuance needs an https issuer, authorization code offers also PAR, PKCE S256, DPoP and client auth)\n")
	}
	if w.RequireARF {
		fmt.Printf("  ARF:           checked (access and registration certificates of verifiers and issuers, over-asking, revocation)\n")
	}
	for _, warning := range servingConfigWarnings(w, opts.Port, opts.Docker) {
		yellow.Printf("  Warning:       %s\n", warning)
	}

	if opts.Register && !opts.NoRegister {
		serveArgs, err := serializeWalletServeArgs(cmd)
		if err != nil {
			return fmt.Errorf("serializing wallet serve flags for registration: %w", err)
		}
		if reg, err := urlhandler.Register(urlhandler.Options{
			ListenerPort: opts.Port,
			AutoAccept:   w.AutoAccept,
			ServeArgs:    serveArgs,
		}); err != nil {
			yellow.Printf("  Register:      skipped (%s)\n", err)
		} else if reg.Registered {
			fmt.Printf("  Register:      URL scheme handlers registered\n")
			for _, warning := range reg.Warnings {
				yellow.Printf("                 %s\n", warning)
			}
		} else {
			yellow.Printf("  Register:      not supported on this platform (use 'wallet accept <uri>' for copied links)\n")
		}
	}

	dim.Println("───────────────────────────────────────")
	fmt.Println()

	if len(credentialLines) > 0 {
		for _, line := range credentialLines {
			fmt.Println("  " + line)
		}
		fmt.Println()
	}

	var imprintHTML []byte
	if opts.ImprintFile != "" {
		imprintHTML, err = imprint.Load(opts.ImprintFile)
		if err != nil {
			return err
		}
	}

	srv := wallet.NewServer(w, opts.Port, nil)
	srv.SetListenHost(listenHost)
	srv.SetStore(store)
	srv.SetVersion(Version)
	srv.SetImprint(imprintHTML)
	srv.SetOperatorRelyingParties(cfg.relyingParties.Identifiers())
	if opts.NewsFile != "" {
		n, err := news.Load(opts.NewsFile)
		if err != nil {
			return err
		}
		srv.SetNews(n)
	}
	if opts.Demo {
		if err := srv.SetDemo(demoOpts); err != nil {
			return err
		}
	}
	srv.SetConsentAPI(opts.ConsentAPI)
	// Embed the credential decoder UI so stored credentials can be inspected
	// from the wallet UI. Its links refer to a credential by id.
	srv.Mount("/decoder", web.NewMuxWithOptions(web.MuxOptions{
		Version:     Version,
		ImprintHTML: imprintHTML,
		Demo:        opts.Demo,
		Wallet:      w,
		CredentialByID: func(id string) (string, bool) {
			cred, ok := w.GetCredential(id)
			if !ok {
				return "", false
			}
			return cred.Raw, true
		},
	}))
	demoRP := demorp.New(w, func() string {
		if base := strings.TrimSpace(w.BaseURL); base != "" {
			return base
		}
		return localURL
	})
	demoRP.SetClientAuthMode(clientAuthMode)
	demoRP.SetKeyAttestationMode(keyAttestationMode)
	demoRP.SetStatusWithoutOffer(opts.StatusList)
	demoRP.SetVerifierTrustAnchors(verifierTrustAnchors)
	if issuerIdentity != nil {
		demoRP.SetIssuerIdentity(issuerIdentity)
	}
	if verifierIdentity != nil {
		demoRP.SetVerifierIdentity(verifierIdentity)
	}
	w.SetDemoIssuer(demoRP.IssuerID)
	w.SetDemoIssuerVCT(demoRP.IssuedVCT)
	srv.Mount("/issuer", demoRP.IssuerHandler())
	if !opts.NoBuiltins {
		srv.Mount("/verifier", demoRP.VerifierHandler())
	}
	demoRP.HandleWellKnown(srv.Handle)
	if err := srv.CheckBasePath(); err != nil {
		return err
	}
	if err := configureIssuerTLSCertificate(srv, store, w.IssuerURL); err != nil {
		return err
	}
	if issuerViaBaseURL && !opts.ServeTLS {
		// The TLS terminator in front of the base URL serves the issuer
		// origin, so the derived port (443 for a port-less https URL) is
		// not bound locally. With --serve-tls the listener stays on the
		// base URL's own port with the wallet's certificate.
		srv.SetIssuerListenPort(-1)
	}

	logf := func(format string, args ...any) {
		if logFormat == serverlog.FormatJSON {
			log.Printf(format, args...)
			return
		}
		timestamp := time.Now().Format("15:04:05")
		dim.Printf("[%s] ", timestamp)
		fmt.Printf(format+"\n", args...)
	}
	srv.SetLogger(logf)

	// When an interactive request arrives, open the consent UI on a desktop or
	// print its URL on a headless host. A demo host does neither because
	// visitors reach it through the browser redirect.
	if !w.AutoAccept && !opts.Demo {
		srv.SetOnUIRequest(func(requestID string) {
			target := localURL + "/?focus=overview"
			if requestID != "" {
				// Pass the request id so the tab answers this request and no other
				// pending one.
				target += "&request=" + url.QueryEscape(requestID)
			}
			// A tab already watching is told over its event stream, so no
			// second tab is opened. The address is printed either way.
			watched := w.Consents().AttachedUIs() > 0
			if !watched && !noOpen && hasDesktopSession() && openBrowser(target) {
				fmt.Printf("  Opening wallet UI: %s\n", target)
				return
			}
			fmt.Printf("  Waiting for consent at: %s\n", target)
		})
	}

	if opts.Register && !opts.NoRegister {
		fmt.Println("Listening for URL scheme dispatches...")
		fmt.Println()
	}

	// Record this instance so `wallet ps` can discover it and
	// `wallet kill` and POST /api/shutdown can stop it.
	processID := os.Getpid()
	if err := remote.RegisterInstance(remote.Instance{
		PID:       processID,
		Port:      opts.Port,
		URL:       localURL,
		WalletDir: store.Dir,
		StartedAt: time.Now(),
	}); err != nil {
		fmt.Fprintf(os.Stderr, "warning: CLI commands won't find this server, because its instance file can't be written to the home directory or the temp directory. Pass --remote %s to them: %v\n", localURL, err)
	}
	defer remote.UnregisterInstance(processID)

	if opts.ConfigReload > 0 {
		stop := make(chan struct{})
		defer close(stop)
		reload := func(next *serveConfig) error {
			return srv.ApplyConfig(func() (bool, error) {
				applied, changed, err := applyServeConfig(w, next, current.Load(), opts.Demo)
				current.Store(&applied)
				srv.SetOperatorRelyingParties(applied.relyingParties.Identifiers())
				return changed, err
			})
		}
		go watchServeConfig(stop, current.Load, opts.ConfigReload, opts, reload, logf)
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	return serveWallet(srv, signals)
}

// --check loads the configuration into a wallet in memory, so it never
// changes the stored wallet.
func openServeStore(check bool) (*wallet.WalletStore, error) {
	if !check {
		return openStore()
	}
	store, err := wallet.OpenWalletStore(walletDir, string(storage.KindMemory))
	if err != nil {
		return nil, err
	}
	if keySeed != "" {
		store.SetSeed(keySeed)
	}
	return store, nil
}

// serveWallet serves until a signal or POST /api/shutdown. Both stop the
// server gracefully and return, so the deferred cleanup of wallet serve runs.
func serveWallet(srv *wallet.Server, signals <-chan os.Signal) error {
	srv.ShutdownFunc = srv.Shutdown
	return serveUntilSignal(srv, signals)
}

// serveUntilSignal stops the server on a signal, so the deferred cleanup of
// wallet serve removes its instance file.
func serveUntilSignal(srv interface {
	ListenAndServe() error
	Shutdown()
}, signals <-chan os.Signal) error {
	go func() {
		if _, ok := <-signals; ok {
			srv.Shutdown()
		}
	}()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
