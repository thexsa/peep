package cli

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/thexsa/peep/internal/analyzer"
	"github.com/thexsa/peep/internal/certgen"
	"github.com/thexsa/peep/internal/probe"
	"github.com/thexsa/peep/internal/ui"
)

const maxPassphraseFileBytes = 64 * 1024 // 64 KB safety cap for passphrase files

// ---------------------------------------------------------------------------
// Offline CSR Inspection (invoked from finishSingleInspection in root.go)
// ---------------------------------------------------------------------------

type jsonCSRReport struct {
	Type   string `json:"type"`
	File   string `json:"file"`
	Status string `json:"status"`
	*certgen.CSRAnalysis
}

func runCSRInspection(filePath string) error {
	if flagPlainText {
		ui.EnablePlainText()
	}

	keyPath := expandTildePath(strings.TrimSpace(flagKey))
	analysis, err := certgen.InspectCSR(filePath, keyPath, nil)
	if err != nil {
		return emitCLIError(err.Error())
	}

	csrFailed := !analysis.SignatureValid || (analysis.KeyMatch != nil && !analysis.KeyMatch.Matched)
	status := "pass"
	if csrFailed {
		status = "fail"
	} else if len(analysis.Warnings) > 0 {
		status = "warn"
	}

	if flagJSON {
		payload := jsonCSRReport{
			Type:        "csr",
			File:        filePath,
			Status:      status,
			CSRAnalysis: analysis,
		}
		data, mErr := marshalReportJSON(payload)
		if mErr != nil {
			return fmt.Errorf("failed to marshal JSON: %w", mErr)
		}
		fmt.Println(string(data))
	} else {
		renderCSRInspectionReport(filePath, analysis, status)
	}

	if flagFail && csrFailed {
		return newThresholdExitError("CSR verification failed")
	}
	return nil
}

func renderCSRInspectionReport(filePath string, analysis *certgen.CSRAnalysis, status string) {
	var header []string
	header = append(header, ui.Theme.BoldStyle.Render(fmt.Sprintf("  Peeping at local CSR %s", ui.SanitizeUntrusted(filePath))))
	header = append(header, ui.Theme.MutedStyle.Render("  Format: Local PKCS#10 Certificate Signing Request"))

	var statusBadge string
	switch status {
	case "fail":
		statusBadge = ui.Theme.ErrorStyle.Render("[FAIL]")
	case "warn":
		statusBadge = ui.Theme.WarningStyle.Render("[WARN]")
	default:
		statusBadge = ui.Theme.SuccessStyle.Render("[PASS]")
	}
	header = append(header, fmt.Sprintf("  Status: %s", statusBadge))
	fmt.Println(ui.ApplyBorder(header, ui.HeaderBorder))
	fmt.Println()

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("CSR DETAILS"))
	lines = append(lines, "")

	subject := ui.SanitizeUntrusted(analysis.Subject)
	if subject == "" {
		subject = "(empty)"
	}
	lines = append(lines, genKV("Subject", subject))
	if analysis.CommonName != "" {
		lines = append(lines, genKV("Common Name", ui.SanitizeUntrusted(analysis.CommonName)))
	}

	appendSANLines(&lines, analysis.DNSNames, analysis.IPAddresses, analysis.URIs, analysis.EmailAddresses)
	if analysis.ADCSAttributes != "" {
		lines = append(lines, genKV("AD CS Attributes", ui.SanitizeUntrusted(analysis.ADCSAttributes)))
	}

	keyInfo := analysis.KeyType
	if analysis.KeyBits > 0 && !strings.Contains(keyInfo, "bit") {
		keyInfo = fmt.Sprintf("%s (%d bits)", keyInfo, analysis.KeyBits)
	}
	lines = append(lines, genKV("Key", ui.SanitizeUntrusted(keyInfo)))
	lines = append(lines, genKV("SPKI SHA-256", ui.Theme.MutedStyle.Render(formatGenFingerprint(analysis.PublicKeySHA256))))
	if analysis.PublicKeyPin != "" {
		lines = append(lines, genKV("SPKI Pin", ui.Theme.MutedStyle.Render("pin-sha256="+analysis.PublicKeyPin)))
	}
	lines = append(lines, genKV("Signature Alg", ui.SanitizeUntrusted(analysis.SignatureAlgorithm)))

	if analysis.SignatureValid {
		lines = append(lines, genKV("PoP Signature", ui.Theme.SuccessStyle.Render("[PASS] Valid proof-of-possession signature")))
	} else {
		lines = append(lines, genKV("PoP Signature", ui.Theme.ErrorStyle.Render("[FAIL] Invalid proof-of-possession signature")))
	}

	if analysis.KeyMatch != nil && analysis.KeyMatch.Checked {
		if analysis.KeyMatch.Matched {
			lines = append(lines, genKV("Key Match", fmt.Sprintf("%s %s",
				ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(analysis.KeyMatch.Detail))))
		} else {
			lines = append(lines, genKV("Key Match", fmt.Sprintf("%s %s",
				ui.Theme.ErrorStyle.Render("[FAIL]"), ui.SanitizeUntrusted(analysis.KeyMatch.Detail))))
		}
	}

	if len(analysis.Warnings) > 0 {
		lines = append(lines, "")
		lines = append(lines, ui.Theme.BoldStyle.Render(fmt.Sprintf("WARNINGS (%d)", len(analysis.Warnings))))
		for _, w := range analysis.Warnings {
			badge := ui.Theme.WarningStyle.Render("[WARN]")
			if strings.Contains(strings.ToLower(w), "proof-of-possession") {
				badge = ui.Theme.ErrorStyle.Render("[FAIL]")
			}
			lines = append(lines, fmt.Sprintf("  %s %s", badge, ui.SanitizeUntrusted(w)))
		}
	}

	printGenLines(lines)
}

// ---------------------------------------------------------------------------
// peep gen Command Tree & Options
// ---------------------------------------------------------------------------

type genDefaultsFlags struct {
	config         string
	team           string
	subjectProfile string
	noConfig       bool
}

type genInitOptions struct {
	out       string
	format    string
	overwrite bool
}

type genKeyOptions struct {
	alg       string
	keyFormat string
	out       string
	pubOut    string
	toStdout  bool
	encrypt   bool
	passEnv   string
	passFile  string
	overwrite bool
}

type genCSROptions struct {
	defaults     genDefaultsFlags
	sans         []string
	key          string
	keyOut       string
	keyPassEnv   string
	keyPassFile  string
	passEnv      string
	passFile     string
	alg          string
	keyFormat    string
	encrypt      bool
	fromCert     string
	fromLive     string
	adcs         bool
	printCSR     bool
	cn           string
	org          string
	ou           string
	country      string
	state        string
	locality     string
	serialNumber string
	out          string
	outDir       string
	overwrite    bool
}

type genSelfSignedOptions struct {
	defaults  genDefaultsFlags
	sans      []string
	profile   string
	days      int
	alg       string
	key       string
	keyOut    string
	keyFormat string
	encrypt   bool
	passEnv   string
	passFile  string
	cn        string
	org       string
	ou        string
	country   string
	state     string
	locality  string
	crlDPs    []string
	ocspURLs  []string
	aiaURLs   []string
	out       string
	outDir    string
	overwrite bool
}

type genCAOptions struct {
	defaults         genDefaultsFlags
	ca               string
	caKey            string
	caKeyPassEnv     string
	caKeyPassFile    string
	days             int
	pathLen          int
	permittedDomains []string
	excludedDomains  []string
	alg              string
	key              string
	keyOut           string
	keyFormat        string
	encrypt          bool
	passEnv          string
	passFile         string
	org              string
	ou               string
	country          string
	state            string
	locality         string
	crlDPs           []string
	ocspURLs         []string
	aiaURLs          []string
	out              string
	chainOut         string
	outDir           string
	overwrite        bool
}

type genSignOptions struct {
	defaults      genDefaultsFlags
	csr           string
	ca            string
	caKey         string
	caChain       string
	caKeyPassEnv  string
	caKeyPassFile string
	sans          []string
	profile       string
	days          int
	alg           string
	key           string
	keyOut        string
	keyFormat     string
	encrypt       bool
	passEnv       string
	passFile      string
	cn            string
	org           string
	ou            string
	country       string
	state         string
	locality      string
	crlDPs        []string
	ocspURLs      []string
	aiaURLs       []string
	out           string
	fullchainOut  string
	outDir        string
	overwrite     bool
}

type genBundleOptions struct {
	cert            string
	chain           string
	key             string
	keyPassEnv      string
	keyPassFile     string
	format          string
	includeRoot     bool
	p12PassEnv      string
	p12PassFile     string
	p12Passwordless bool
	legacy          bool
	out             string
	overwrite       bool
}

type genTrustOptions struct {
	dryRun    bool
	userStore bool
}

var (
	optGenInit       genInitOptions
	optGenKey        genKeyOptions
	optGenCSR        genCSROptions
	optGenSelfSigned genSelfSignedOptions
	optGenCA         genCAOptions
	optGenSign       genSignOptions
	optGenBundle     genBundleOptions
	optGenTrust      genTrustOptions
)

var genCmd = &cobra.Command{
	Use:   "gen",
	Short: "[beta] Generate keys, CSRs, self-signed certs, local CAs, bundles, and trust entries",
	Long: `Generate cryptographic keys, PKCS#10 CSRs, self-signed certificates,
local Root/Intermediate CAs, CA-signed leaf certificates, server bundles,
and OS trust-store entries -- pure Go, zero OpenSSL required.

Status: Beta -- verify generated artifacts with 'peep <file>' and test in non-production first.

Subcommands:
  init         Scaffold reusable subject defaults and team OU profiles (gen.yaml)
  key          Generate a private key (ECDSA, Ed25519, or RSA)
  csr          Generate a PKCS#10 Certificate Signing Request
  self-signed  Generate a self-signed certificate and private key
  ca           Generate a Root CA or Intermediate CA certificate
  sign         Sign a CSR or mint a CA-signed leaf certificate in one step
  bundle       Package certs/keys into fullchain, HAProxy, DER, or PKCS#12
  trust        Install or uninstall a local CA certificate in the OS trust store

Run 'peep gen --examples' for copy-paste PKI workflows and jq recipes.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if flagExamples {
			renderExamples(genExamples())
			return nil
		}
		return cmd.Help()
	},
}

var genInitCmd = &cobra.Command{
	Use:   "init",
	Short: "Scaffold reusable subject defaults and team OU profiles (gen.yaml / gen.json)",
	Long: `Scaffold a starter peep gen defaults configuration file containing reusable
organization subject defaults (C, ST, L, O) and named team OU profiles
selectable via --team / --subject-profile.

Default location: ~/.config/peep/gen.yaml (Windows: %APPDATA%\peep\gen.yaml).
Override with PEEP_GEN_CONFIG or --config <path>; bypass with --no-config.`,
	Args: cobra.ArbitraryArgs,
	RunE: runGenInit,
}

var genKeyCmd = &cobra.Command{
	Use:   "key",
	Short: "Generate a private key (ECDSA, Ed25519, or RSA)",
	Long: `Generate a new ECDSA, Ed25519, or RSA private key and write it atomically
with restrictive 0600 permissions (or pass --stdout to print PEM to stdout).

Private key bytes are never written to default terminal summaries or --json output.`,
	Args: cobra.ArbitraryArgs,
	RunE: runGenKey,
}

var genCSRCmd = &cobra.Command{
	Use:   "csr [san...]",
	Short: "Generate a PKCS#10 Certificate Signing Request (CSR)",
	Long: `Generate a PKCS#10 Certificate Signing Request with typed SANs (DNS, IP, URI,
email) or clone Subject, SANs, and key algorithm from a local certificate
(--from-cert) or live TLS endpoint (--from-live).

Supports reusable subject defaults & team OU profiles (--team), Microsoft AD CS
Web Enrollment copy-paste attributes (--adcs), and clean CSR PEM output (--print-csr).
Auto-generates a fresh private key (mode 0600) unless --key is supplied, and
automatically verifies Proof-of-Possession and key match on the generated CSR.`,
	Args: cobra.ArbitraryArgs,
	RunE: runGenCSR,
}

var genSelfSignedCmd = &cobra.Command{
	Use:   "self-signed [san...]",
	Short: "Generate a self-signed certificate and private key",
	Long: `Generate a self-signed end-entity certificate (server, client, mtls, or
code-signing profile) alongside a fresh or existing private key, then run
peep's offline self-audit to verify SANs, expiry, and key match.`,
	Args: cobra.ArbitraryArgs,
	RunE: runGenSelfSigned,
}

var genCACmd = &cobra.Command{
	Use:   "ca <common-name>",
	Short: "Generate a Root CA or Intermediate CA certificate",
	Long: `Generate a local Root CA certificate (default: 3650 days, pathlen:1) or,
when --ca and --ca-key are provided, an Intermediate CA certificate
(default: 1825 days, pathlen:0) with optional Name Constraints.`,
	Args: cobra.ArbitraryArgs,
	RunE: runGenCA,
}

var genSignCmd = &cobra.Command{
	Use:   "sign [<csr-file> | <san...>]",
	Short: "Sign a CSR or mint a CA-signed leaf certificate in one step",
	Long: `Sign an external PKCS#10 CSR (--csr or positional CSR file) or mint a fresh
key and CA-signed leaf certificate for the specified SANs in one command.

Always enforces BasicConstraints CA:FALSE on leaf certificates, writes a
wire-order fullchain excluding the root CA, and verifies trust against the CA.`,
	Args: cobra.ArbitraryArgs,
	RunE: runGenSign,
}

var genBundleCmd = &cobra.Command{
	Use:   "bundle",
	Short: "Package certs and keys into fullchain, HAProxy, DER, or PKCS#12",
	Long: `Package local PEM, DER, or PKCS#7 (.p7b/.p7c) certificates and private keys
into wire-order PEM fullchains, combined HAProxy PEM bundles (mode 0600), raw DER
leaf certificates, or PKCS#12 (.p12/.pfx, mode 0600) archives (modern AES-256 or --legacy 3DES).`,
	Args: cobra.ArbitraryArgs,
	RunE: runGenBundle,
}

var genTrustCmd = &cobra.Command{
	Use:   "trust",
	Short: "Install or uninstall a local CA certificate in the OS trust store",
	Long: `Install or uninstall a local CA certificate in the host operating system's
trust store. Refuses non-CA end-entity certificates. Pass --dry-run to inspect
the exact OS trust-store command and target path without modifying the system.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if flagExamples {
			renderExamples(genExamples())
			return nil
		}
		return cmd.Help()
	},
}

var genTrustInstallCmd = &cobra.Command{
	Use:   "install <ca-cert-path>",
	Short: "Install a CA certificate into the OS trust store",
	Args:  cobra.ArbitraryArgs,
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return []string{"pem", "crt", "cer", "der"}, cobra.ShellCompDirectiveFilterFileExt
	},
	RunE: runGenTrustInstall,
}

var genTrustUninstallCmd = &cobra.Command{
	Use:   "uninstall <ca-cert-path>",
	Short: "Remove a CA certificate from the OS trust store",
	Args:  cobra.ArbitraryArgs,
	ValidArgsFunction: func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if len(args) > 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return []string{"pem", "crt", "cer", "der"}, cobra.ShellCompDirectiveFilterFileExt
	},
	RunE: runGenTrustUninstall,
}

func init() {
	initGenInitFlags()
	initGenKeyFlags()
	initGenCSRFlags()
	initGenSelfSignedFlags()
	initGenCAFlags()
	initGenSignFlags()
	initGenBundleFlags()
	initGenTrustFlags()

	genTrustCmd.AddCommand(genTrustInstallCmd, genTrustUninstallCmd)
	genCmd.AddCommand(
		genInitCmd,
		genKeyCmd,
		genCSRCmd,
		genSelfSignedCmd,
		genCACmd,
		genSignCmd,
		genBundleCmd,
		genTrustCmd,
	)
	rootCmd.AddCommand(genCmd)
}

func initGenInitFlags() {
	f := genInitCmd.Flags()
	f.StringVarP(&optGenInit.out, "out", "o", "", "Output config `path` (default: ~/.config/peep/gen.yaml)")
	f.StringVar(&optGenInit.format, "format", "yaml", "Config file format: yaml|json")
	f.BoolVar(&optGenInit.overwrite, "overwrite", false, "Overwrite existing config file")

	_ = genInitCmd.MarkFlagFilename("out", "yaml", "yml", "json")
	_ = genInitCmd.RegisterFlagCompletionFunc("format", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"yaml\tCommented YAML defaults file (default)",
			"json\tPretty-printed JSON defaults file",
		}, cobra.ShellCompDirectiveNoFileComp
	})
}

func addGenDefaultsFlags(cmd *cobra.Command, df *genDefaultsFlags) {
	f := cmd.Flags()
	f.StringVar(&df.config, "config", "", "Subject defaults config `path` (overrides ~/.config/peep/gen.yaml)")
	f.StringVar(&df.team, "team", "", "Named team profile from gen.yaml (e.g. platform, web, app, sre)")
	f.StringVar(&df.subjectProfile, "subject-profile", "", "Alias for --team (named team profile from gen.yaml)")
	f.BoolVar(&df.noConfig, "no-config", false, "Ignore default ~/.config/peep/gen.yaml")

	_ = cmd.MarkFlagFilename("config", "yaml", "yml", "json")
	registerTeamProfileCompletion(cmd, "team")
	registerTeamProfileCompletion(cmd, "subject-profile")
}

func initGenKeyFlags() {
	f := genKeyCmd.Flags()
	f.StringVar(&optGenKey.alg, "alg", string(certgen.KeyAlgECDSAP256), "Key algorithm: ecdsa-p256|ecdsa-p384|ecdsa-p521|ed25519|rsa-2048|rsa-3072|rsa-4096")
	f.StringVar(&optGenKey.keyFormat, "key-format", string(certgen.KeyFormatPKCS8), "Unencrypted PEM format: pkcs8|legacy")
	f.StringVarP(&optGenKey.out, "out", "o", "private.key", "Output private key `path`")
	f.StringVar(&optGenKey.pubOut, "pub-out", "", "Optional output public key PEM `path`")
	f.BoolVar(&optGenKey.toStdout, "stdout", false, "Write private key PEM to stdout instead of a file")
	f.BoolVar(&optGenKey.encrypt, "encrypt", false, "Encrypt private key as PKCS#8 PBES2 (AES-256-CBC)")
	f.StringVar(&optGenKey.passEnv, "passphrase-env", "", "Environment variable `name` holding encryption passphrase")
	f.StringVar(&optGenKey.passFile, "passphrase-file", "", "File `path` holding encryption passphrase")
	f.BoolVar(&optGenKey.overwrite, "overwrite", false, "Overwrite existing output file(s)")

	registerAlgCompletion(genKeyCmd, "alg")
	registerKeyFormatCompletion(genKeyCmd, "key-format")
	_ = genKeyCmd.MarkFlagFilename("out", "key", "pem")
	_ = genKeyCmd.MarkFlagFilename("pub-out", "pub", "pem")
	_ = genKeyCmd.MarkFlagFilename("passphrase-file", "txt", "pass")
}

func initGenCSRFlags() {
	f := genCSRCmd.Flags()
	f.StringSliceVar(&optGenCSR.sans, "san", nil, "Subject Alternative Name (repeatable; DNS, IP, URI, email, or typed prefix)")
	f.StringVarP(&optGenCSR.key, "key", "k", "", "Existing private key `path` (auto-generates fresh key if omitted)")
	f.StringVar(&optGenCSR.keyOut, "key-out", "", "Output `path` for auto-generated private key")
	f.StringVar(&optGenCSR.keyPassEnv, "key-passphrase-env", "", "Environment variable `name` holding passphrase for --key")
	f.StringVar(&optGenCSR.keyPassFile, "key-passphrase-file", "", "File `path` holding passphrase for --key")
	f.StringVar(&optGenCSR.passEnv, "passphrase-env", "", "Environment variable `name` holding passphrase for encrypted key")
	f.StringVar(&optGenCSR.passFile, "passphrase-file", "", "File `path` holding passphrase for encrypted key")
	f.StringVar(&optGenCSR.alg, "alg", string(certgen.KeyAlgECDSAP256), "Key algorithm when auto-generating key")
	f.StringVar(&optGenCSR.keyFormat, "key-format", string(certgen.KeyFormatPKCS8), "Unencrypted key PEM format: pkcs8|legacy")
	f.BoolVar(&optGenCSR.encrypt, "encrypt", false, "Encrypt auto-generated private key as PKCS#8 PBES2")
	f.StringVar(&optGenCSR.fromCert, "from-cert", "", "Clone Subject, SANs, and key algorithm from existing local PEM/DER/PKCS#7 cert `path`")
	f.StringVar(&optGenCSR.fromLive, "from-live", "", "Clone Subject, SANs, and key algorithm from a live TLS endpoint `host[:port]`")
	f.BoolVar(&optGenCSR.adcs, "adcs", false, "Print Microsoft AD CS certsrv Additional Attributes (san:...) and CSR PEM block")
	f.BoolVar(&optGenCSR.printCSR, "print-csr", false, "Print the generated CSR PEM block cleanly to stdout (and include csr_pem in --json)")
	f.StringVar(&optGenCSR.cn, "cn", "", "Subject Common Name (defaults to primary SAN)")
	f.StringVarP(&optGenCSR.org, "org", "O", "", "Subject Organization (O)")
	f.StringVar(&optGenCSR.ou, "ou", "", "Subject Organizational Unit (OU)")
	f.StringVarP(&optGenCSR.country, "country", "C", "", "Subject Country (C)")
	f.StringVar(&optGenCSR.state, "state", "", "Subject State/Province (ST)")
	f.StringVar(&optGenCSR.state, "st", "", "Subject State/Province (ST)")
	_ = f.MarkHidden("st")
	f.StringVarP(&optGenCSR.locality, "locality", "L", "", "Subject Locality/City (L)")
	f.StringVar(&optGenCSR.serialNumber, "serial-number", "", "Subject SerialNumber")
	f.StringVarP(&optGenCSR.out, "out", "o", "", "Output CSR `path` (default: <host>.csr)")
	f.StringVar(&optGenCSR.outDir, "out-dir", "", "Output `dir` for auto-derived filenames")
	f.BoolVar(&optGenCSR.overwrite, "overwrite", false, "Overwrite existing output file(s)")
	addGenDefaultsFlags(genCSRCmd, &optGenCSR.defaults)

	registerAlgCompletion(genCSRCmd, "alg")
	registerKeyFormatCompletion(genCSRCmd, "key-format")
	_ = genCSRCmd.MarkFlagFilename("key", "key", "pem", "der")
	_ = genCSRCmd.MarkFlagFilename("key-out", "key", "pem")
	_ = genCSRCmd.MarkFlagFilename("from-cert", "pem", "crt", "cer", "der", "p7b", "p7c")
	_ = genCSRCmd.MarkFlagFilename("out", "csr", "req", "pem")
	_ = genCSRCmd.MarkFlagFilename("key-passphrase-file", "txt", "pass")
	_ = genCSRCmd.MarkFlagFilename("passphrase-file", "txt", "pass")
	_ = genCSRCmd.MarkFlagDirname("out-dir")
}

func initGenSelfSignedFlags() {
	f := genSelfSignedCmd.Flags()
	f.StringSliceVar(&optGenSelfSigned.sans, "san", nil, "Subject Alternative Name (repeatable; DNS, IP, URI, email)")
	f.StringVar(&optGenSelfSigned.profile, "profile", string(certgen.ProfileServer), "Certificate profile: server|client|mtls|code-signing")
	f.IntVar(&optGenSelfSigned.days, "days", 365, "Validity period in `days`")
	f.StringVar(&optGenSelfSigned.alg, "alg", string(certgen.KeyAlgECDSAP256), "Key algorithm when auto-generating key")
	f.StringVarP(&optGenSelfSigned.key, "key", "k", "", "Existing private key `path` (auto-generates fresh key if omitted)")
	f.StringVar(&optGenSelfSigned.keyOut, "key-out", "", "Output `path` for auto-generated private key")
	f.StringVar(&optGenSelfSigned.keyFormat, "key-format", string(certgen.KeyFormatPKCS8), "Unencrypted key PEM format: pkcs8|legacy")
	f.BoolVar(&optGenSelfSigned.encrypt, "encrypt", false, "Encrypt auto-generated private key as PKCS#8 PBES2")
	f.StringVar(&optGenSelfSigned.passEnv, "passphrase-env", "", "Environment variable `name` holding key passphrase")
	f.StringVar(&optGenSelfSigned.passFile, "passphrase-file", "", "File `path` holding key passphrase")
	f.StringVar(&optGenSelfSigned.cn, "cn", "", "Subject Common Name (defaults to primary SAN)")
	f.StringVarP(&optGenSelfSigned.org, "org", "O", "", "Subject Organization (O)")
	f.StringVar(&optGenSelfSigned.ou, "ou", "", "Subject Organizational Unit (OU)")
	f.StringVarP(&optGenSelfSigned.country, "country", "C", "", "Subject Country (C)")
	f.StringVar(&optGenSelfSigned.state, "state", "", "Subject State/Province (ST)")
	f.StringVar(&optGenSelfSigned.state, "st", "", "Subject State/Province (ST)")
	_ = f.MarkHidden("st")
	f.StringVarP(&optGenSelfSigned.locality, "locality", "L", "", "Subject Locality/City (L)")
	f.StringSliceVar(&optGenSelfSigned.crlDPs, "crl-dp", nil, "CRL Distribution Point URL (repeatable)")
	f.StringSliceVar(&optGenSelfSigned.ocspURLs, "ocsp-url", nil, "OCSP Responder URL (repeatable)")
	f.StringSliceVar(&optGenSelfSigned.aiaURLs, "aia-url", nil, "AIA CA Issuers URL (repeatable)")
	f.StringVarP(&optGenSelfSigned.out, "out", "o", "", "Output certificate `path` (default: <host>.pem)")
	f.StringVar(&optGenSelfSigned.outDir, "out-dir", "", "Output `dir` for auto-derived filenames")
	f.BoolVar(&optGenSelfSigned.overwrite, "overwrite", false, "Overwrite existing output file(s)")
	addGenDefaultsFlags(genSelfSignedCmd, &optGenSelfSigned.defaults)

	registerAlgCompletion(genSelfSignedCmd, "alg")
	registerKeyFormatCompletion(genSelfSignedCmd, "key-format")
	registerProfileCompletion(genSelfSignedCmd, "profile")
	_ = genSelfSignedCmd.MarkFlagFilename("key", "key", "pem", "der")
	_ = genSelfSignedCmd.MarkFlagFilename("key-out", "key", "pem")
	_ = genSelfSignedCmd.MarkFlagFilename("out", "pem", "crt")
	_ = genSelfSignedCmd.MarkFlagFilename("passphrase-file", "txt", "pass")
	_ = genSelfSignedCmd.MarkFlagDirname("out-dir")
}

func initGenCAFlags() {
	f := genCACmd.Flags()
	f.StringVar(&optGenCA.ca, "ca", "", "Parent CA certificate `path` (mints an Intermediate CA when set)")
	f.StringVar(&optGenCA.caKey, "ca-key", "", "Parent CA private key `path` (required with --ca)")
	f.StringVar(&optGenCA.caKeyPassEnv, "ca-key-passphrase-env", "", "Environment variable `name` holding passphrase for --ca-key")
	f.StringVar(&optGenCA.caKeyPassFile, "ca-key-passphrase-file", "", "File `path` holding passphrase for --ca-key")
	f.IntVar(&optGenCA.days, "days", 0, "Validity period in `days` (default: 3650 Root, 1825 Intermediate)")
	f.IntVar(&optGenCA.pathLen, "pathlen", 0, "BasicConstraints pathLenConstraint (default: 1 Root, 0 Intermediate; -1 unconstrained)")
	f.StringSliceVar(&optGenCA.permittedDomains, "permitted-domain", nil, "Name Constraints permitted DNS domain (repeatable)")
	f.StringSliceVar(&optGenCA.excludedDomains, "excluded-domain", nil, "Name Constraints excluded DNS domain (repeatable)")
	f.StringVar(&optGenCA.alg, "alg", string(certgen.KeyAlgECDSAP256), "Key algorithm when auto-generating CA key")
	f.StringVarP(&optGenCA.key, "key", "k", "", "Existing private key `path` for this CA")
	f.StringVar(&optGenCA.keyOut, "key-out", "", "Output `path` for generated CA private key")
	f.StringVar(&optGenCA.keyFormat, "key-format", string(certgen.KeyFormatPKCS8), "Unencrypted key PEM format: pkcs8|legacy")
	f.BoolVar(&optGenCA.encrypt, "encrypt", false, "Encrypt generated CA private key as PKCS#8 PBES2")
	f.StringVar(&optGenCA.passEnv, "passphrase-env", "", "Environment variable `name` holding CA key passphrase")
	f.StringVar(&optGenCA.passFile, "passphrase-file", "", "File `path` holding CA key passphrase")
	f.StringVarP(&optGenCA.org, "org", "O", "", "Subject Organization (O)")
	f.StringVar(&optGenCA.ou, "ou", "", "Subject Organizational Unit (OU)")
	f.StringVarP(&optGenCA.country, "country", "C", "", "Subject Country (C)")
	f.StringVar(&optGenCA.state, "state", "", "Subject State/Province (ST)")
	f.StringVar(&optGenCA.state, "st", "", "Subject State/Province (ST)")
	_ = f.MarkHidden("st")
	f.StringVarP(&optGenCA.locality, "locality", "L", "", "Subject Locality/City (L)")
	f.StringSliceVar(&optGenCA.crlDPs, "crl-dp", nil, "CRL Distribution Point URL (repeatable)")
	f.StringSliceVar(&optGenCA.ocspURLs, "ocsp-url", nil, "OCSP Responder URL (repeatable)")
	f.StringSliceVar(&optGenCA.aiaURLs, "aia-url", nil, "AIA CA Issuers URL (repeatable)")
	f.StringVarP(&optGenCA.out, "out", "o", "", "Output CA certificate `path` (default: root-ca.pem or intermediate-ca.pem)")
	f.StringVar(&optGenCA.chainOut, "chain-out", "", "Output intermediate CA chain `path` (default: ca-chain.pem for Intermediate CA)")
	f.StringVar(&optGenCA.outDir, "out-dir", "", "Output `dir` for auto-derived filenames")
	f.BoolVar(&optGenCA.overwrite, "overwrite", false, "Overwrite existing output file(s)")
	addGenDefaultsFlags(genCACmd, &optGenCA.defaults)

	registerAlgCompletion(genCACmd, "alg")
	registerKeyFormatCompletion(genCACmd, "key-format")
	_ = genCACmd.MarkFlagFilename("ca", "pem", "crt", "cer", "der", "p7b", "p7c")
	_ = genCACmd.MarkFlagFilename("ca-key", "key", "pem", "der")
	_ = genCACmd.MarkFlagFilename("ca-key-passphrase-file", "txt", "pass")
	_ = genCACmd.MarkFlagFilename("key", "key", "pem", "der")
	_ = genCACmd.MarkFlagFilename("key-out", "key", "pem")
	_ = genCACmd.MarkFlagFilename("passphrase-file", "txt", "pass")
	_ = genCACmd.MarkFlagFilename("out", "pem", "crt")
	_ = genCACmd.MarkFlagFilename("chain-out", "pem", "crt")
	_ = genCACmd.MarkFlagDirname("out-dir")
}

func initGenSignFlags() {
	f := genSignCmd.Flags()
	f.StringVar(&optGenSign.csr, "csr", "", "Existing PKCS#10 CSR `path` to sign")
	f.StringVar(&optGenSign.ca, "ca", "", "Signing CA certificate `path` (required)")
	f.StringVar(&optGenSign.caKey, "ca-key", "", "Signing CA private key `path` (required)")
	f.StringVar(&optGenSign.caChain, "ca-chain", "", "Optional extra intermediate CA chain `path`")
	f.StringVar(&optGenSign.caKeyPassEnv, "ca-key-passphrase-env", "", "Environment variable `name` holding passphrase for --ca-key")
	f.StringVar(&optGenSign.caKeyPassFile, "ca-key-passphrase-file", "", "File `path` holding passphrase for --ca-key")
	f.StringSliceVar(&optGenSign.sans, "san", nil, "Subject Alternative Name (repeatable; DNS, IP, URI, email)")
	f.StringVar(&optGenSign.profile, "profile", string(certgen.ProfileServer), "Certificate profile: server|client|mtls|code-signing")
	f.IntVar(&optGenSign.days, "days", 90, "Validity period in `days`")
	f.StringVar(&optGenSign.alg, "alg", string(certgen.KeyAlgECDSAP256), "Key algorithm when minting a leaf key in one-step mode")
	f.StringVarP(&optGenSign.key, "key", "k", "", "Existing leaf private key `path` (one-step mode)")
	f.StringVar(&optGenSign.keyOut, "key-out", "", "Output `path` for generated leaf private key (one-step mode)")
	f.StringVar(&optGenSign.keyFormat, "key-format", string(certgen.KeyFormatPKCS8), "Unencrypted key PEM format: pkcs8|legacy")
	f.BoolVar(&optGenSign.encrypt, "encrypt", false, "Encrypt generated leaf private key as PKCS#8 PBES2")
	f.StringVar(&optGenSign.passEnv, "passphrase-env", "", "Environment variable `name` holding leaf key passphrase")
	f.StringVar(&optGenSign.passFile, "passphrase-file", "", "File `path` holding leaf key passphrase")
	f.StringVar(&optGenSign.cn, "cn", "", "Subject Common Name override")
	f.StringVarP(&optGenSign.org, "org", "O", "", "Subject Organization (O)")
	f.StringVar(&optGenSign.ou, "ou", "", "Subject Organizational Unit (OU)")
	f.StringVarP(&optGenSign.country, "country", "C", "", "Subject Country (C)")
	f.StringVar(&optGenSign.state, "state", "", "Subject State/Province (ST)")
	f.StringVar(&optGenSign.state, "st", "", "Subject State/Province (ST)")
	_ = f.MarkHidden("st")
	f.StringVarP(&optGenSign.locality, "locality", "L", "", "Subject Locality/City (L)")
	f.StringSliceVar(&optGenSign.crlDPs, "crl-dp", nil, "CRL Distribution Point URL (repeatable)")
	f.StringSliceVar(&optGenSign.ocspURLs, "ocsp-url", nil, "OCSP Responder URL (repeatable)")
	f.StringSliceVar(&optGenSign.aiaURLs, "aia-url", nil, "AIA CA Issuers URL (repeatable)")
	f.StringVarP(&optGenSign.out, "out", "o", "", "Output leaf certificate `path` (default: <host>.pem)")
	f.StringVar(&optGenSign.fullchainOut, "fullchain-out", "", "Output wire-order fullchain `path` (default: <host>-fullchain.pem)")
	f.StringVar(&optGenSign.outDir, "out-dir", "", "Output `dir` for auto-derived filenames")
	f.BoolVar(&optGenSign.overwrite, "overwrite", false, "Overwrite existing output file(s)")
	addGenDefaultsFlags(genSignCmd, &optGenSign.defaults)

	registerAlgCompletion(genSignCmd, "alg")
	registerKeyFormatCompletion(genSignCmd, "key-format")
	registerProfileCompletion(genSignCmd, "profile")
	_ = genSignCmd.MarkFlagFilename("csr", "csr", "req", "pem", "der")
	_ = genSignCmd.MarkFlagFilename("ca", "pem", "crt", "cer", "der", "p7b", "p7c")
	_ = genSignCmd.MarkFlagFilename("ca-key", "key", "pem", "der")
	_ = genSignCmd.MarkFlagFilename("ca-chain", "pem", "crt", "cer", "der", "p7b", "p7c")
	_ = genSignCmd.MarkFlagFilename("ca-key-passphrase-file", "txt", "pass")
	_ = genSignCmd.MarkFlagFilename("key", "key", "pem", "der")
	_ = genSignCmd.MarkFlagFilename("key-out", "key", "pem")
	_ = genSignCmd.MarkFlagFilename("passphrase-file", "txt", "pass")
	_ = genSignCmd.MarkFlagFilename("out", "pem", "crt")
	_ = genSignCmd.MarkFlagFilename("fullchain-out", "pem", "crt")
	_ = genSignCmd.MarkFlagDirname("out-dir")
}

func initGenBundleFlags() {
	f := genBundleCmd.Flags()
	f.StringVar(&optGenBundle.cert, "cert", "", "Leaf certificate or bundle `path` (PEM/DER/PKCS#7 .p7b, required)")
	f.StringVar(&optGenBundle.chain, "chain", "", "Optional extra intermediate CA chain `path` (PEM/DER/PKCS#7 .p7b)")
	f.StringVarP(&optGenBundle.key, "key", "k", "", "Private key `path` (required for haproxy and p12; verified against leaf cert if passed with fullchain or der)")
	f.StringVar(&optGenBundle.keyPassEnv, "key-passphrase-env", "", "Environment variable `name` holding passphrase for --key")
	f.StringVar(&optGenBundle.keyPassFile, "key-passphrase-file", "", "File `path` holding passphrase for --key")
	f.StringVar(&optGenBundle.format, "format", "fullchain", "Output bundle format: fullchain|haproxy|der|p12")
	f.BoolVar(&optGenBundle.includeRoot, "include-root", false, "Include self-signed root CA in fullchain PEM output")
	f.StringVar(&optGenBundle.p12PassEnv, "p12-password-env", "", "Environment variable `name` holding PKCS#12 export password")
	f.StringVar(&optGenBundle.p12PassFile, "p12-password-file", "", "File `path` holding PKCS#12 export password")
	f.BoolVar(&optGenBundle.p12Passwordless, "p12-passwordless", false, "Create an unencrypted passwordless PKCS#12 archive")
	f.BoolVar(&optGenBundle.legacy, "legacy", false, "Use legacy 3DES/SHA-1 PKCS#12 profile (older IIS/Java/F5)")
	f.StringVarP(&optGenBundle.out, "out", "o", "", "Output bundle `path` (required)")
	f.BoolVar(&optGenBundle.overwrite, "overwrite", false, "Overwrite existing output file")

	registerBundleFormatCompletion(genBundleCmd, "format")
	_ = genBundleCmd.MarkFlagFilename("cert", "pem", "crt", "cer", "der", "p7b", "p7c")
	_ = genBundleCmd.MarkFlagFilename("chain", "pem", "crt", "cer", "der", "p7b", "p7c")
	_ = genBundleCmd.MarkFlagFilename("key", "key", "pem", "der")
	_ = genBundleCmd.MarkFlagFilename("key-passphrase-file", "txt", "pass")
	_ = genBundleCmd.MarkFlagFilename("p12-password-file", "txt", "pass")
	_ = genBundleCmd.MarkFlagFilename("out", "pem", "der", "p12", "pfx")
}

func initGenTrustFlags() {
	pf := genTrustCmd.PersistentFlags()
	pf.BoolVar(&optGenTrust.dryRun, "dry-run", false, "Print the exact OS trust-store command and target path without modifying system state")
	pf.BoolVar(&optGenTrust.userStore, "user", false, "Target the current user's trust store where supported (macOS login keychain, Windows CurrentUser; unsupported on Linux)")
}

// ---------------------------------------------------------------------------
// Shell Completion Registrations
// ---------------------------------------------------------------------------

func registerAlgCompletion(cmd *cobra.Command, flagName string) {
	_ = cmd.RegisterFlagCompletionFunc(flagName, func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"ecdsa-p256\tECDSA NIST P-256 (default, fast & widely supported)",
			"ecdsa-p384\tECDSA NIST P-384",
			"ecdsa-p521\tECDSA NIST P-521",
			"ed25519\tEd25519 (RFC 8410)",
			"rsa-2048\tRSA 2048-bit",
			"rsa-3072\tRSA 3072-bit",
			"rsa-4096\tRSA 4096-bit",
		}, cobra.ShellCompDirectiveNoFileComp
	})
}

func registerKeyFormatCompletion(cmd *cobra.Command, flagName string) {
	_ = cmd.RegisterFlagCompletionFunc(flagName, func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"pkcs8\tPKCS#8 PRIVATE KEY PEM (default)",
			"legacy\tLegacy PKCS#1 (RSA) or SEC1 (ECDSA) PEM",
		}, cobra.ShellCompDirectiveNoFileComp
	})
}

func registerProfileCompletion(cmd *cobra.Command, flagName string) {
	_ = cmd.RegisterFlagCompletionFunc(flagName, func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"server\tTLS Server Authentication (default)",
			"client\tTLS Client Authentication (mTLS client)",
			"mtls\tMutual TLS (Server + Client Authentication)",
			"code-signing\tCode Signing certificate",
		}, cobra.ShellCompDirectiveNoFileComp
	})
}

func registerBundleFormatCompletion(cmd *cobra.Command, flagName string) {
	_ = cmd.RegisterFlagCompletionFunc(flagName, func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"fullchain\tWire-order PEM chain (leaf -> intermediate(s), excluding root)",
			"haproxy\tCombined wire-order PEM chain + private key (mode 0600)",
			"der\tRaw ASN.1 DER leaf certificate",
			"p12\tPKCS#12 (.p12/.pfx) archive with cert, chain, and key (mode 0600)",
		}, cobra.ShellCompDirectiveNoFileComp
	})
}

func registerTeamProfileCompletion(cmd *cobra.Command, flagName string) {
	_ = cmd.RegisterFlagCompletionFunc(flagName, func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		cfg, _, err := certgen.LoadGenConfig("")
		if err != nil || cfg == nil || len(cfg.Profiles) == 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		names := make([]string, 0, len(cfg.Profiles))
		for k := range cfg.Profiles {
			names = append(names, k)
		}
		sort.Strings(names)
		out := make([]string, 0, len(names))
		for _, k := range names {
			prof := cfg.Profiles[k]
			desc := prof.OU
			if desc == "" {
				desc = prof.Org
			}
			if desc != "" {
				out = append(out, k+"\t"+desc)
			} else {
				out = append(out, k)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	})
}

// ---------------------------------------------------------------------------
// Subcommand 0: peep gen init
// ---------------------------------------------------------------------------

type genInitJSON struct {
	Action   string   `json:"action"`
	Path     string   `json:"path"`
	Format   string   `json:"format"`
	Profiles []string `json:"profiles"`
	Bytes    int      `json:"bytes"`
}

func runGenInit(cmd *cobra.Command, args []string) error {
	if flagExamples {
		renderExamples(genExamples())
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}
	if len(args) > 0 {
		return emitCLIError(fmt.Sprintf("unexpected positional argument(s): %s", strings.Join(args, " ")))
	}

	format := strings.ToLower(strings.TrimSpace(optGenInit.format))
	if format == "" {
		format = "yaml"
	}
	if format == "yml" {
		format = "yaml"
	}
	if format != "yaml" && format != "json" {
		return emitCLIError(fmt.Sprintf("unsupported --format %q (supported: yaml, json)", optGenInit.format))
	}

	outPath := expandTildePath(strings.TrimSpace(optGenInit.out))
	if outPath == "" {
		outPath = certgen.DefaultGenConfigPath()
		if strings.TrimSpace(os.Getenv("PEEP_GEN_CONFIG")) == "" && cmd.Flags().Changed("format") {
			ext := strings.ToLower(filepath.Ext(outPath))
			if format == "json" && (ext == ".yaml" || ext == ".yml") {
				outPath = strings.TrimSuffix(outPath, filepath.Ext(outPath)) + ".json"
			} else if format == "yaml" && ext == ".json" {
				outPath = strings.TrimSuffix(outPath, filepath.Ext(outPath)) + ".yaml"
			}
		}
	}
	if !cmd.Flags().Changed("format") && strings.ToLower(filepath.Ext(outPath)) == ".json" {
		format = "json"
	}

	if err := checkNoClobberPaths(optGenInit.overwrite, outPath); err != nil {
		return emitCLIError(err.Error())
	}

	content, err := certgen.RenderSampleGenConfig(format)
	if err != nil {
		return emitCLIError(err.Error())
	}
	if err := certgen.WriteFileAtomic(outPath, content, 0o644, optGenInit.overwrite); err != nil {
		return emitCLIError(err.Error())
	}

	cfg, _, loadErr := certgen.LoadGenConfig(outPath)
	var profiles []string
	if loadErr == nil && cfg != nil {
		for k := range cfg.Profiles {
			profiles = append(profiles, k)
		}
		sort.Strings(profiles)
	}

	if flagJSON {
		payload := genInitJSON{
			Action:   "gen-init",
			Path:     outPath,
			Format:   format,
			Profiles: profiles,
			Bytes:    len(content),
		}
		data, mErr := marshalReportJSON(payload)
		if mErr != nil {
			return fmt.Errorf("failed to marshal JSON: %w", mErr)
		}
		fmt.Println(string(data))
		return nil
	}

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("GEN DEFAULTS CONFIG CREATED"))
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("  %s Config      -> %s (mode 0644, %d bytes)",
		ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(outPath), len(content)))
	lines = append(lines, "")
	lines = append(lines, genKV("Format", format))
	if cfg != nil {
		if cfg.Default.Org != "" {
			lines = append(lines, genKV("Default Org", ui.SanitizeUntrusted(cfg.Default.Org)))
		}
		locParts := make([]string, 0, 3)
		if cfg.Default.Locality != "" {
			locParts = append(locParts, cfg.Default.Locality)
		}
		if cfg.Default.State != "" {
			locParts = append(locParts, cfg.Default.State)
		}
		if cfg.Default.Country != "" {
			locParts = append(locParts, cfg.Default.Country)
		}
		if len(locParts) > 0 {
			lines = append(lines, genKV("Default Loc", ui.SanitizeUntrusted(strings.Join(locParts, ", "))))
		}
	}
	if len(profiles) > 0 {
		lines = append(lines, genKV("Team Profiles", ui.SanitizeUntrusted(strings.Join(profiles, ", "))))
	}
	lines = append(lines, "")
	lines = append(lines, genKV("Next Step", ui.Theme.MutedStyle.Render("Edit the file with your organization details, then run: peep gen csr '*.apps.corp.example.com' --team web --adcs")))
	printGenLines(lines)
	return nil
}

// ---------------------------------------------------------------------------
// Subcommand 1: peep gen key
// ---------------------------------------------------------------------------

type genKeyJSON struct {
	Action   string              `json:"action"`
	KeyPath  string              `json:"key_path"`
	PubPath  string              `json:"pub_path,omitempty"`
	Metadata certgen.KeyMetadata `json:"metadata"`
}

func runGenKey(cmd *cobra.Command, args []string) error {
	if flagExamples {
		renderExamples(genExamples())
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}
	if len(args) > 0 {
		return emitCLIError(fmt.Sprintf("unexpected positional argument(s): %s", strings.Join(args, " ")))
	}
	if optGenKey.toStdout && flagJSON {
		return emitCLIError("cannot combine --stdout with --json: private keys are never emitted in JSON output")
	}

	keyFormat, err := normalizeKeyFormat(optGenKey.keyFormat)
	if err != nil {
		return emitCLIError(err.Error())
	}

	wantEncrypt := optGenKey.encrypt || strings.TrimSpace(optGenKey.passEnv) != "" || strings.TrimSpace(optGenKey.passFile) != ""
	var passphrase []byte
	if wantEncrypt {
		passphrase, err = resolveNewPassphrase("private key encryption", optGenKey.passEnv, optGenKey.passFile, "passphrase-env", "passphrase-file", "")
		if err != nil {
			return emitCLIError(err.Error())
		}
		defer certgen.ZeroBytes(passphrase)
	}

	outPath := expandTildePath(strings.TrimSpace(optGenKey.out))
	pubPath := expandTildePath(strings.TrimSpace(optGenKey.pubOut))

	var plannedPaths []string
	if !optGenKey.toStdout {
		if outPath == "" {
			return emitCLIError("output path (--out) cannot be empty")
		}
		plannedPaths = append(plannedPaths, outPath)
	}
	if pubPath != "" {
		plannedPaths = append(plannedPaths, pubPath)
	}
	if err := checkNoClobberPaths(optGenKey.overwrite, plannedPaths...); err != nil {
		return emitCLIError(err.Error())
	}

	signer, meta, err := certgen.GeneratePrivateKey(certgen.KeyAlgorithm(optGenKey.alg))
	if err != nil {
		return emitCLIError(err.Error())
	}

	keyPEM, err := certgen.EncodePrivateKeyPEM(signer, keyFormat, passphrase)
	if err != nil {
		return emitCLIError(err.Error())
	}
	defer certgen.ZeroBytes(keyPEM)

	meta.Encrypted = wantEncrypt
	if wantEncrypt || meta.Algorithm == string(certgen.KeyAlgEd25519) {
		meta.Format = string(certgen.KeyFormatPKCS8)
	} else {
		meta.Format = string(keyFormat)
	}

	if pubPath != "" {
		pubPEM, pubErr := certgen.PublicKeyPEM(signer.Public())
		if pubErr != nil {
			return emitCLIError(pubErr.Error())
		}
		if wErr := certgen.WriteFileAtomic(pubPath, pubPEM, 0o644, optGenKey.overwrite); wErr != nil {
			return emitCLIError(wErr.Error())
		}
	}

	if optGenKey.toStdout {
		if _, wErr := os.Stdout.Write(keyPEM); wErr != nil {
			return emitCLIError(fmt.Sprintf("failed to write private key to stdout: %v", wErr))
		}
		return nil
	}

	if err := certgen.WriteFileAtomic(outPath, keyPEM, 0o600, optGenKey.overwrite); err != nil {
		return emitCLIError(err.Error())
	}

	if flagJSON {
		payload := genKeyJSON{
			Action:   "gen-key",
			KeyPath:  outPath,
			PubPath:  pubPath,
			Metadata: meta,
		}
		data, mErr := marshalReportJSON(payload)
		if mErr != nil {
			return fmt.Errorf("failed to marshal JSON: %w", mErr)
		}
		fmt.Println(string(data))
		return nil
	}

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("PRIVATE KEY GENERATED"))
	lines = append(lines, "")
	modeNote := "mode 0600"
	if meta.Encrypted {
		modeNote = "PKCS#8 PBES2 encrypted, mode 0600"
	}
	lines = append(lines, fmt.Sprintf("  %s Private Key -> %s (%s)",
		ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(outPath), modeNote))
	if pubPath != "" {
		lines = append(lines, fmt.Sprintf("  %s Public Key  -> %s (mode 0644)",
			ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(pubPath)))
	}
	lines = append(lines, "")
	lines = append(lines, genKV("Algorithm", ui.SanitizeUntrusted(meta.Algorithm)))
	lines = append(lines, genKV("Key Type", fmt.Sprintf("%s (%d bits)", ui.SanitizeUntrusted(meta.KeyType), meta.KeyBits)))
	lines = append(lines, genKV("Format", ui.SanitizeUntrusted(meta.Format)))
	lines = append(lines, genKV("Encrypted", fmt.Sprintf("%t", meta.Encrypted)))
	lines = append(lines, genKV("SPKI SHA-256", ui.Theme.MutedStyle.Render(formatGenFingerprint(meta.PublicKeySHA256))))
	if meta.PublicKeyPin != "" {
		lines = append(lines, genKV("SPKI Pin", ui.Theme.MutedStyle.Render("pin-sha256="+meta.PublicKeyPin)))
	}
	printGenLines(lines)
	return nil
}

// ---------------------------------------------------------------------------
// Subcommand 2: peep gen csr [san...]
// ---------------------------------------------------------------------------

type genCSRJSON struct {
	Action         string               `json:"action"`
	CSRPath        string               `json:"csr_path"`
	KeyPath        string               `json:"key_path"`
	KeyGenerated   bool                 `json:"key_generated"`
	ClonedFrom     string               `json:"cloned_from,omitempty"`
	ADCSAttributes string               `json:"adcs_attributes,omitempty"`
	CSRPEM         string               `json:"csr_pem,omitempty"`
	Notes          []string             `json:"notes,omitempty"`
	KeyMetadata    certgen.KeyMetadata  `json:"key_metadata"`
	CSR            *certgen.CSRAnalysis `json:"csr"`
	AuditStatus    string               `json:"audit_status"`
}

func runGenCSR(cmd *cobra.Command, args []string) error {
	if flagExamples {
		renderExamples(genExamples())
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	fromCert := expandTildePath(strings.TrimSpace(optGenCSR.fromCert))
	fromLive := strings.TrimSpace(optGenCSR.fromLive)
	if fromCert != "" && fromLive != "" {
		return emitCLIError("cannot combine --from-cert with --from-live")
	}

	defaults, err := loadGenDefaults(optGenCSR.defaults)
	if err != nil {
		return emitCLIError(err.Error())
	}

	rawSANs := append([]string(nil), args...)
	rawSANs = append(rawSANs, optGenCSR.sans...)
	cliSANs, err := certgen.ClassifySANs(rawSANs)
	if err != nil {
		return emitCLIError(err.Error())
	}

	// Merge precedence (lowest -> highest):
	//   4. default: block from gen.yaml
	//   3. cloned certificate Subject/SANs/Alg (--from-cert or --from-live)
	//   2. named --team / --subject-profile overlay from gen.yaml
	//   1. explicit CLI flags (cmd.Flags().Changed(...))
	subj := defaults.Default.ToSubjectSpec()
	sans := cliSANs

	effectiveAlg := optGenCSR.alg
	if defaults.Default.Alg != "" {
		effectiveAlg = defaults.Default.Alg
	}
	effectiveKeyFormat := optGenCSR.keyFormat
	if defaults.Default.KeyFormat != "" {
		effectiveKeyFormat = defaults.Default.KeyFormat
	}
	effectiveADCS := false
	if defaults.Default.ADCS != nil {
		effectiveADCS = *defaults.Default.ADCS
	}

	var (
		clonedFrom     string
		algUpgradeNote string
		clonedLeaf     *x509.Certificate
	)

	if fromCert != "" {
		certs, _, loadErr := analyzer.LoadLocalCertificates(fromCert)
		if loadErr != nil {
			return emitCLIError(fmt.Sprintf("failed to load --from-cert %q: %v", optGenCSR.fromCert, loadErr))
		}
		clonedLeaf = analyzer.FindLeafCert(certs)
		if clonedLeaf == nil {
			clonedLeaf = certs[0]
		}
		clonedFrom = fromCert
	} else if fromLive != "" {
		ep, targetErr := resolveTargetEndpoint(fromLive, flagSNI, flagConnectTo)
		if targetErr != nil {
			return emitCLIError(fmt.Sprintf("invalid --from-live target %q: %v", optGenCSR.fromLive, targetErr))
		}
		res, probeErr := probe.Probe(probe.ProbeOptions{
			Host:    ep.DialHost,
			Port:    ep.DialPort,
			SNI:     ep.SNIHost,
			Timeout: time.Duration(flagTimeout) * time.Second,
			Proto:   flagProto,
		})
		if probeErr != nil {
			return emitCLIError(fmt.Sprintf("failed to probe --from-live %q: %v", optGenCSR.fromLive, probeErr))
		}
		if res == nil || res.ConnState == nil || len(res.ConnState.PeerCertificates) == 0 {
			return emitCLIError(fmt.Sprintf("live endpoint %q presented no TLS certificates", optGenCSR.fromLive))
		}
		clonedLeaf = analyzer.FindLeafCert(res.ConnState.PeerCertificates)
		if clonedLeaf == nil {
			clonedLeaf = res.ConnState.PeerCertificates[0]
		}
		clonedFrom = net.JoinHostPort(ep.TargetHost, ep.TargetPort)
	}

	if clonedLeaf != nil {
		baseSubj, baseSANs := certgen.ExtractSpecFromCert(clonedLeaf)
		subj = mergeSubjectSpecs(subj, baseSubj)
		sans = combineSANSets(baseSANs, cliSANs)
		if detectedAlg, note, detErr := certgen.DetectKeyAlgorithm(clonedLeaf.PublicKey); detErr == nil && detectedAlg != "" {
			effectiveAlg = string(detectedAlg)
			algUpgradeNote = note
		}
	}

	if defaults.HasTeam {
		subj = mergeSubjectSpecs(subj, defaults.TeamOverlay.ToSubjectSpec())
		if defaults.TeamOverlay.Alg != "" {
			effectiveAlg = defaults.TeamOverlay.Alg
			algUpgradeNote = ""
		}
		if defaults.TeamOverlay.KeyFormat != "" {
			effectiveKeyFormat = defaults.TeamOverlay.KeyFormat
		}
		if defaults.TeamOverlay.ADCS != nil {
			effectiveADCS = *defaults.TeamOverlay.ADCS
		}
	}

	subj = applyExplicitSubjectFlags(
		cmd, subj,
		optGenCSR.cn, optGenCSR.org, optGenCSR.ou,
		optGenCSR.country, optGenCSR.state, optGenCSR.locality, optGenCSR.serialNumber,
	)
	if cmd.Flags().Changed("alg") {
		effectiveAlg = optGenCSR.alg
		algUpgradeNote = ""
	}
	if cmd.Flags().Changed("key-format") {
		effectiveKeyFormat = optGenCSR.keyFormat
	}
	if cmd.Flags().Changed("adcs") {
		effectiveADCS = optGenCSR.adcs
	}

	if sans.IsEmpty() && strings.TrimSpace(subj.CommonName) == "" {
		return emitCLIError("at least one SAN, --cn, --from-cert, or --from-live is required (example: peep gen csr example.com www.example.com)")
	}

	stem := deriveFileStem(sans, subj.CommonName, "request")
	outDir := expandTildePath(strings.TrimSpace(optGenCSR.outDir))
	csrOutPath := resolveOutputDirPath(optGenCSR.out, outDir, stem+".csr")

	existingKeyPath := expandTildePath(strings.TrimSpace(optGenCSR.key))
	if existingKeyPath != "" && strings.TrimSpace(optGenCSR.keyOut) != "" {
		return emitCLIError("cannot combine --key with --key-out")
	}
	if existingKeyPath != "" && optGenCSR.encrypt {
		return emitCLIError("cannot combine --encrypt with --key: --encrypt applies only when generating a new private key")
	}
	if existingKeyPath != "" {
		algUpgradeNote = ""
	}

	keyFormat, err := normalizeKeyFormat(effectiveKeyFormat)
	if err != nil {
		return emitCLIError(err.Error())
	}

	var (
		signer       crypto.Signer
		keyMeta      certgen.KeyMetadata
		keyPEM       []byte
		keyPass      []byte
		keyPath      string
		keyGenerated bool
	)

	if existingKeyPath != "" {
		pEnv, pFile, envName, fileName := choosePassphraseFlags(
			optGenCSR.keyPassEnv, optGenCSR.keyPassFile, "key-passphrase-env", "key-passphrase-file",
			optGenCSR.passEnv, optGenCSR.passFile, "passphrase-env", "passphrase-file",
		)
		signer, keyMeta, keyPass, err = loadPrivateKeyWithPassphrase(existingKeyPath, pEnv, pFile, envName, fileName)
		if err != nil {
			return emitCLIError(err.Error())
		}
		defer certgen.ZeroBytes(keyPass)
		keyPath = existingKeyPath
	} else {
		keyGenerated = true
		if strings.TrimSpace(optGenCSR.keyOut) != "" {
			keyPath = expandTildePath(strings.TrimSpace(optGenCSR.keyOut))
		} else if strings.TrimSpace(optGenCSR.out) != "" {
			keyPath = deriveSiblingPath(csrOutPath, outDir, stem, ".key")
		} else {
			keyPath = resolveOutputDirPath("", outDir, stem+".key")
		}

		pEnv, pFile, envName, fileName := choosePassphraseFlags(
			optGenCSR.passEnv, optGenCSR.passFile, "passphrase-env", "passphrase-file",
			optGenCSR.keyPassEnv, optGenCSR.keyPassFile, "key-passphrase-env", "key-passphrase-file",
		)
		wantEncrypt := optGenCSR.encrypt || pEnv != "" || pFile != ""
		if wantEncrypt {
			keyPass, err = resolveNewPassphrase("CSR private key encryption", pEnv, pFile, envName, fileName, "")
			if err != nil {
				return emitCLIError(err.Error())
			}
			defer certgen.ZeroBytes(keyPass)
		}

		signer, keyMeta, err = certgen.GeneratePrivateKey(certgen.KeyAlgorithm(effectiveAlg))
		if err != nil {
			return emitCLIError(err.Error())
		}
		keyPEM, err = certgen.EncodePrivateKeyPEM(signer, keyFormat, keyPass)
		if err != nil {
			return emitCLIError(err.Error())
		}
		defer certgen.ZeroBytes(keyPEM)

		keyMeta.Encrypted = wantEncrypt
		if wantEncrypt || keyMeta.Algorithm == string(certgen.KeyAlgEd25519) {
			keyMeta.Format = string(certgen.KeyFormatPKCS8)
		} else {
			keyMeta.Format = string(keyFormat)
		}
	}

	var plannedPaths []string
	plannedPaths = append(plannedPaths, csrOutPath)
	if keyGenerated {
		plannedPaths = append(plannedPaths, keyPath)
	}
	if err := checkNoClobberPaths(optGenCSR.overwrite, plannedPaths...); err != nil {
		return emitCLIError(err.Error())
	}

	csrPEM, _, err := certgen.GenerateCSR(certgen.CSRRequest{
		Subject: subj,
		SANs:    sans,
		Signer:  signer,
	})
	if err != nil {
		return emitCLIError(err.Error())
	}

	if keyGenerated {
		if err := certgen.WriteFileAtomic(keyPath, keyPEM, 0o600, optGenCSR.overwrite); err != nil {
			return emitCLIError(err.Error())
		}
	}
	if err := certgen.WriteFileAtomic(csrOutPath, csrPEM, 0o644, optGenCSR.overwrite); err != nil {
		return emitCLIError(err.Error())
	}

	// Automatic self-audit via certgen.InspectCSR to confirm PoP signature & key match.
	analysis, err := certgen.InspectCSR(csrOutPath, keyPath, keyPass)
	if err != nil {
		return emitCLIError(fmt.Sprintf("generated CSR self-audit failed: %v", err))
	}

	auditStatus := "pass"
	if !analysis.SignatureValid || (analysis.KeyMatch != nil && !analysis.KeyMatch.Matched) {
		auditStatus = "fail"
	} else if len(analysis.Warnings) > 0 {
		auditStatus = "warn"
	}

	var notes []string
	if algUpgradeNote != "" {
		notes = append(notes, algUpgradeNote)
	}

	includeCSRPEM := effectiveADCS || optGenCSR.printCSR

	if flagJSON {
		payload := genCSRJSON{
			Action:         "gen-csr",
			CSRPath:        csrOutPath,
			KeyPath:        keyPath,
			KeyGenerated:   keyGenerated,
			ClonedFrom:     clonedFrom,
			ADCSAttributes: analysis.ADCSAttributes,
			Notes:          notes,
			KeyMetadata:    keyMeta,
			CSR:            analysis,
			AuditStatus:    auditStatus,
		}
		if includeCSRPEM {
			payload.CSRPEM = string(csrPEM)
		}
		data, mErr := marshalReportJSON(payload)
		if mErr != nil {
			return fmt.Errorf("failed to marshal JSON: %w", mErr)
		}
		fmt.Println(string(data))
	} else {
		var lines []string
		lines = append(lines, ui.Theme.BoldStyle.Render("CSR GENERATED"))
		lines = append(lines, "")
		lines = append(lines, fmt.Sprintf("  %s CSR         -> %s (mode 0644)",
			ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(csrOutPath)))
		if keyGenerated {
			modeNote := "mode 0600"
			if keyMeta.Encrypted {
				modeNote = "encrypted, mode 0600"
			}
			lines = append(lines, fmt.Sprintf("  %s Private Key -> %s (%s)",
				ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(keyPath), modeNote))
		} else {
			lines = append(lines, fmt.Sprintf("  %s Private Key -> %s (existing)",
				ui.Theme.InfoStyle.Render("[INFO]"), ui.SanitizeUntrusted(keyPath)))
		}
		lines = append(lines, "")
		if clonedFrom != "" {
			lines = append(lines, genKV("Cloned From", ui.SanitizeUntrusted(clonedFrom)))
		}
		if defaults.HasTeam {
			lines = append(lines, genKV("Team Profile", ui.SanitizeUntrusted(defaults.TeamName)))
		}
		lines = append(lines, genKV("Subject", ui.SanitizeUntrusted(analysis.Subject)))
		appendSANLines(&lines, analysis.DNSNames, analysis.IPAddresses, analysis.URIs, analysis.EmailAddresses)
		if effectiveADCS {
			if analysis.ADCSAttributes != "" {
				lines = append(lines, genKV("AD CS Attributes", ui.SanitizeUntrusted(analysis.ADCSAttributes)))
			} else {
				lines = append(lines, genKV("AD CS Attributes", ui.Theme.MutedStyle.Render("(none -- CSR has no SANs)")))
			}
		}
		lines = append(lines, genKV("Key", fmt.Sprintf("%s (%d bits)", ui.SanitizeUntrusted(analysis.KeyType), analysis.KeyBits)))
		lines = append(lines, genKV("SPKI SHA-256", ui.Theme.MutedStyle.Render(formatGenFingerprint(analysis.PublicKeySHA256))))
		lines = append(lines, genKV("PoP Signature", statusBadgeText(analysis.SignatureValid, "Valid", "Invalid")))
		if analysis.KeyMatch != nil && analysis.KeyMatch.Checked {
			lines = append(lines, genKV("Key Match", statusBadgeText(analysis.KeyMatch.Matched, analysis.KeyMatch.Detail, analysis.KeyMatch.Detail)))
		}
		if len(notes) > 0 {
			lines = append(lines, "")
			for _, n := range notes {
				lines = append(lines, fmt.Sprintf("  %s %s", ui.Theme.InfoStyle.Render("[INFO]"), ui.SanitizeUntrusted(n)))
			}
		}
		if len(analysis.Warnings) > 0 {
			lines = append(lines, "")
			for _, w := range analysis.Warnings {
				lines = append(lines, fmt.Sprintf("  %s %s", ui.Theme.WarningStyle.Render("[WARN]"), ui.SanitizeUntrusted(w)))
			}
		}
		printGenLines(lines)
		if includeCSRPEM {
			fmt.Println()
			fmt.Println(strings.TrimRight(string(csrPEM), "\n"))
		}
	}

	if flagFail && auditStatus == "fail" {
		return newThresholdExitError("generated CSR failed self-audit")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Subcommand 3: peep gen self-signed [san...]
// ---------------------------------------------------------------------------

type genSelfSignedJSON struct {
	Action            string                   `json:"action"`
	CertPath          string                   `json:"cert_path"`
	KeyPath           string                   `json:"key_path"`
	KeyGenerated      bool                     `json:"key_generated"`
	Profile           string                   `json:"profile"`
	Subject           string                   `json:"subject"`
	Serial            string                   `json:"serial"`
	NotBefore         time.Time                `json:"not_before"`
	NotAfter          time.Time                `json:"not_after"`
	DaysRemaining     int                      `json:"days_remaining"`
	SHA256Fingerprint string                   `json:"sha256_fingerprint"`
	SANs              certgen.SANSet           `json:"sans"`
	KeyMetadata       certgen.KeyMetadata      `json:"key_metadata"`
	AuditStatus       string                   `json:"audit_status"`
	KeyMatch          *analyzer.KeyMatchResult `json:"key_match,omitempty"`
}

func runGenSelfSigned(cmd *cobra.Command, args []string) error {
	if flagExamples {
		renderExamples(genExamples())
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	if optGenSelfSigned.days <= 0 {
		return emitCLIError(fmt.Sprintf("invalid --days %d: must be greater than 0", optGenSelfSigned.days))
	}

	defaults, err := loadGenDefaults(optGenSelfSigned.defaults)
	if err != nil {
		return emitCLIError(err.Error())
	}

	rawSANs := append([]string(nil), args...)
	rawSANs = append(rawSANs, optGenSelfSigned.sans...)
	sans, err := certgen.ClassifySANs(rawSANs)
	if err != nil {
		return emitCLIError(err.Error())
	}

	subj := applyExplicitSubjectFlags(
		cmd, defaults.Combined.ToSubjectSpec(),
		optGenSelfSigned.cn, optGenSelfSigned.org, optGenSelfSigned.ou,
		optGenSelfSigned.country, optGenSelfSigned.state, optGenSelfSigned.locality, "",
	)
	effectiveAlg := optGenSelfSigned.alg
	if !cmd.Flags().Changed("alg") && defaults.Combined.Alg != "" {
		effectiveAlg = defaults.Combined.Alg
	}
	effectiveKeyFormat := optGenSelfSigned.keyFormat
	if !cmd.Flags().Changed("key-format") && defaults.Combined.KeyFormat != "" {
		effectiveKeyFormat = defaults.Combined.KeyFormat
	}

	existingKeyPath := expandTildePath(strings.TrimSpace(optGenSelfSigned.key))
	if existingKeyPath != "" && strings.TrimSpace(optGenSelfSigned.keyOut) != "" {
		return emitCLIError("cannot combine --key with --key-out")
	}
	if existingKeyPath != "" && optGenSelfSigned.encrypt {
		return emitCLIError("cannot combine --encrypt with --key: --encrypt applies only when generating a new private key")
	}

	keyFormat, err := normalizeKeyFormat(effectiveKeyFormat)
	if err != nil {
		return emitCLIError(err.Error())
	}

	stem := deriveFileStem(sans, subj.CommonName, "self-signed")
	outDir := expandTildePath(strings.TrimSpace(optGenSelfSigned.outDir))
	certOutPath := resolveOutputDirPath(optGenSelfSigned.out, outDir, stem+".pem")

	var (
		signer       crypto.Signer
		keyMeta      certgen.KeyMetadata
		keyPEM       []byte
		keyPass      []byte
		keyPath      string
		keyGenerated bool
	)

	if existingKeyPath != "" {
		signer, keyMeta, keyPass, err = loadPrivateKeyWithPassphrase(
			existingKeyPath, optGenSelfSigned.passEnv, optGenSelfSigned.passFile,
			"passphrase-env", "passphrase-file",
		)
		if err != nil {
			return emitCLIError(err.Error())
		}
		defer certgen.ZeroBytes(keyPass)
		keyPath = existingKeyPath
	} else {
		keyGenerated = true
		if strings.TrimSpace(optGenSelfSigned.keyOut) != "" {
			keyPath = expandTildePath(strings.TrimSpace(optGenSelfSigned.keyOut))
		} else if strings.TrimSpace(optGenSelfSigned.out) != "" {
			keyPath = deriveSiblingPath(certOutPath, outDir, stem, ".key")
		} else {
			keyPath = resolveOutputDirPath("", outDir, stem+".key")
		}

		wantEncrypt := optGenSelfSigned.encrypt || strings.TrimSpace(optGenSelfSigned.passEnv) != "" || strings.TrimSpace(optGenSelfSigned.passFile) != ""
		if wantEncrypt {
			keyPass, err = resolveNewPassphrase("private key encryption", optGenSelfSigned.passEnv, optGenSelfSigned.passFile, "passphrase-env", "passphrase-file", "")
			if err != nil {
				return emitCLIError(err.Error())
			}
			defer certgen.ZeroBytes(keyPass)
		}

		signer, keyMeta, err = certgen.GeneratePrivateKey(certgen.KeyAlgorithm(effectiveAlg))
		if err != nil {
			return emitCLIError(err.Error())
		}
		keyPEM, err = certgen.EncodePrivateKeyPEM(signer, keyFormat, keyPass)
		if err != nil {
			return emitCLIError(err.Error())
		}
		defer certgen.ZeroBytes(keyPEM)

		keyMeta.Encrypted = wantEncrypt
		if wantEncrypt || keyMeta.Algorithm == string(certgen.KeyAlgEd25519) {
			keyMeta.Format = string(certgen.KeyFormatPKCS8)
		} else {
			keyMeta.Format = string(keyFormat)
		}
	}

	var plannedPaths []string
	plannedPaths = append(plannedPaths, certOutPath)
	if keyGenerated {
		plannedPaths = append(plannedPaths, keyPath)
	}
	if err := checkNoClobberPaths(optGenSelfSigned.overwrite, plannedPaths...); err != nil {
		return emitCLIError(err.Error())
	}

	cert, certPEM, err := certgen.GenerateSelfSigned(certgen.CertConfig{
		Subject:               subj,
		SANs:                  sans,
		Profile:               certgen.Profile(optGenSelfSigned.profile),
		Signer:                signer,
		Days:                  optGenSelfSigned.days,
		CRLDistributionPoints: optGenSelfSigned.crlDPs,
		OCSPServers:           optGenSelfSigned.ocspURLs,
		IssuingCertURLs:       optGenSelfSigned.aiaURLs,
	})
	if err != nil {
		return emitCLIError(err.Error())
	}

	if keyGenerated {
		if err := certgen.WriteFileAtomic(keyPath, keyPEM, 0o600, optGenSelfSigned.overwrite); err != nil {
			return emitCLIError(err.Error())
		}
	}
	if err := certgen.WriteFileAtomic(certOutPath, certPEM, 0o644, optGenSelfSigned.overwrite); err != nil {
		return emitCLIError(err.Error())
	}

	// Automatic offline self-audit via internal/analyzer.
	loadedCerts, _, err := analyzer.LoadLocalCertificates(certOutPath)
	if err != nil {
		return emitCLIError(fmt.Sprintf("self-audit failed loading generated cert: %v", err))
	}
	verifyHost := sans.PrimaryHost()
	chain := analyzer.AnalyzeChain(&tls.ConnectionState{PeerCertificates: loadedCerts}, verifyHost, true, "")
	leafAnalysis := analyzer.FindLeafAnalysis(chain)

	var keyMatch *analyzer.KeyMatchResult
	if !keyMeta.Encrypted {
		km, kmErr := analyzer.CheckPrivateKeyMatch(loadedCerts[0], keyPath)
		if kmErr != nil {
			return emitCLIError(fmt.Sprintf("self-audit key match failed: %v", kmErr))
		}
		keyMatch = km
	}

	auditOK := leafAnalysis != nil && !leafAnalysis.IsExpired && !leafAnalysis.IsNotYetValid &&
		(verifyHost == "" || leafAnalysis.HostnameMatch) &&
		(keyMatch == nil || keyMatch.Matched)
	auditStatus := "pass"
	if !auditOK {
		auditStatus = "fail"
	}

	serial := formatCertSerial(cert)
	fp := certSHA256Hex(cert)
	daysRem := int(time.Until(cert.NotAfter).Hours() / 24)
	if leafAnalysis != nil {
		daysRem = leafAnalysis.DaysRemaining
	}
	_, certSANs := certgen.ExtractSpecFromCert(cert)

	if flagJSON {
		payload := genSelfSignedJSON{
			Action:            "gen-self-signed",
			CertPath:          certOutPath,
			KeyPath:           keyPath,
			KeyGenerated:      keyGenerated,
			Profile:           strings.ToLower(strings.TrimSpace(optGenSelfSigned.profile)),
			Subject:           cert.Subject.String(),
			Serial:            serial,
			NotBefore:         cert.NotBefore.UTC(),
			NotAfter:          cert.NotAfter.UTC(),
			DaysRemaining:     daysRem,
			SHA256Fingerprint: fp,
			SANs:              certSANs,
			KeyMetadata:       keyMeta,
			AuditStatus:       auditStatus,
			KeyMatch:          keyMatch,
		}
		data, mErr := marshalReportJSON(payload)
		if mErr != nil {
			return fmt.Errorf("failed to marshal JSON: %w", mErr)
		}
		fmt.Println(string(data))
	} else {
		var lines []string
		lines = append(lines, ui.Theme.BoldStyle.Render("SELF-SIGNED CERTIFICATE GENERATED"))
		lines = append(lines, "")
		lines = append(lines, fmt.Sprintf("  %s Certificate -> %s (mode 0644)",
			ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(certOutPath)))
		if keyGenerated {
			modeNote := "mode 0600"
			if keyMeta.Encrypted {
				modeNote = "encrypted, mode 0600"
			}
			lines = append(lines, fmt.Sprintf("  %s Private Key -> %s (%s)",
				ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(keyPath), modeNote))
		} else {
			lines = append(lines, fmt.Sprintf("  %s Private Key -> %s (existing)",
				ui.Theme.InfoStyle.Render("[INFO]"), ui.SanitizeUntrusted(keyPath)))
		}
		lines = append(lines, "")
		lines = append(lines, genKV("Subject", ui.SanitizeUntrusted(cert.Subject.String())))
		lines = append(lines, genKV("Profile", ui.SanitizeUntrusted(strings.ToLower(strings.TrimSpace(optGenSelfSigned.profile)))))
		appendSANLines(&lines, certSANs.DNSNames, certSANs.IPAddressStrings, certSANs.URIStrings, certSANs.EmailAddresses)
		lines = append(lines, genKV("Serial", ui.Theme.MutedStyle.Render(serial)))
		lines = append(lines, genKV("Valid Until", fmt.Sprintf("%s (%d days)", cert.NotAfter.UTC().Format("2006-01-02 15:04 UTC"), daysRem)))
		lines = append(lines, genKV("Key", fmt.Sprintf("%s (%d bits)", ui.SanitizeUntrusted(keyMeta.KeyType), keyMeta.KeyBits)))
		lines = append(lines, genKV("SHA-256", ui.Theme.MutedStyle.Render(formatGenFingerprint(fp))))
		lines = append(lines, genKV("Self-Audit", statusBadgeText(auditOK, "Certificate parsed, SANs & validity verified", "Self-audit detected an issue")))
		if keyMatch != nil && keyMatch.Checked {
			lines = append(lines, genKV("Key Match", statusBadgeText(keyMatch.Matched, keyMatch.Detail, keyMatch.Detail)))
		} else if keyMeta.Encrypted {
			lines = append(lines, genKV("Key Match", ui.Theme.MutedStyle.Render("Skipped (private key is encrypted)")))
		}
		printGenLines(lines)
	}

	if flagFail && !auditOK {
		return newThresholdExitError("generated certificate failed self-audit")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Subcommand 4: peep gen ca <common-name>
// ---------------------------------------------------------------------------

type genCAJSON struct {
	Action            string                   `json:"action"`
	Role              string                   `json:"role"`
	CertPath          string                   `json:"cert_path"`
	KeyPath           string                   `json:"key_path"`
	ChainPath         string                   `json:"chain_path,omitempty"`
	KeyGenerated      bool                     `json:"key_generated"`
	Subject           string                   `json:"subject"`
	Issuer            string                   `json:"issuer"`
	Serial            string                   `json:"serial"`
	NotBefore         time.Time                `json:"not_before"`
	NotAfter          time.Time                `json:"not_after"`
	DaysRemaining     int                      `json:"days_remaining"`
	PathLen           int                      `json:"path_len"`
	PathLenZero       bool                     `json:"path_len_zero"`
	PermittedDomains  []string                 `json:"permitted_domains,omitempty"`
	ExcludedDomains   []string                 `json:"excluded_domains,omitempty"`
	SHA256Fingerprint string                   `json:"sha256_fingerprint"`
	KeyMetadata       certgen.KeyMetadata      `json:"key_metadata"`
	AuditStatus       string                   `json:"audit_status"`
	KeyMatch          *analyzer.KeyMatchResult `json:"key_match,omitempty"`
}

func runGenCA(cmd *cobra.Command, args []string) error {
	if flagExamples {
		renderExamples(genExamples())
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	if len(args) == 0 {
		return emitCLIError("CA common name is required (example: peep gen ca \"Acme Local Root CA\")")
	}
	if len(args) > 1 {
		return emitCLIError(fmt.Sprintf("expected a single <common-name> argument, got %d (quote names containing spaces)", len(args)))
	}
	cn := strings.TrimSpace(args[0])
	if cn == "" {
		return emitCLIError("CA common name cannot be empty")
	}

	if cmd.Flags().Changed("days") && optGenCA.days <= 0 {
		return emitCLIError(fmt.Sprintf("invalid --days %d: must be greater than 0", optGenCA.days))
	}
	if optGenCA.days < 0 {
		return emitCLIError(fmt.Sprintf("invalid --days %d: must be greater than 0", optGenCA.days))
	}
	if cmd.Flags().Changed("pathlen") && optGenCA.pathLen < -1 {
		return emitCLIError(fmt.Sprintf("invalid --pathlen %d: must be -1 (unconstrained) or >= 0", optGenCA.pathLen))
	}

	defaults, err := loadGenDefaults(optGenCA.defaults)
	if err != nil {
		return emitCLIError(err.Error())
	}
	effectiveAlg := optGenCA.alg
	if !cmd.Flags().Changed("alg") && defaults.Combined.Alg != "" {
		effectiveAlg = defaults.Combined.Alg
	}
	effectiveKeyFormat := optGenCA.keyFormat
	if !cmd.Flags().Changed("key-format") && defaults.Combined.KeyFormat != "" {
		effectiveKeyFormat = defaults.Combined.KeyFormat
	}

	parentCAPath := expandTildePath(strings.TrimSpace(optGenCA.ca))
	parentCAKeyPath := expandTildePath(strings.TrimSpace(optGenCA.caKey))
	if (parentCAPath != "") != (parentCAKeyPath != "") {
		return emitCLIError("intermediate CA generation requires both --ca and --ca-key")
	}
	isIntermediate := parentCAPath != ""

	var (
		parentCert   *x509.Certificate
		parentSigner crypto.Signer
	)
	if isIntermediate {
		parentCerts, _, loadErr := analyzer.LoadLocalCertificates(parentCAPath)
		if loadErr != nil {
			return emitCLIError(fmt.Sprintf("failed to load parent CA certificate %q: %v", optGenCA.ca, loadErr))
		}
		parentCert = parentCerts[0]

		var parentPass []byte
		var keyErr error
		parentSigner, _, parentPass, keyErr = loadPrivateKeyWithPassphrase(
			parentCAKeyPath, optGenCA.caKeyPassEnv, optGenCA.caKeyPassFile,
			"ca-key-passphrase-env", "ca-key-passphrase-file",
		)
		if keyErr != nil {
			return emitCLIError(fmt.Sprintf("failed to load parent CA private key %q: %v", optGenCA.caKey, keyErr))
		}
		defer certgen.ZeroBytes(parentPass)
	}

	existingKeyPath := expandTildePath(strings.TrimSpace(optGenCA.key))
	if existingKeyPath != "" && strings.TrimSpace(optGenCA.keyOut) != "" {
		return emitCLIError("cannot combine --key with --key-out")
	}
	if existingKeyPath != "" && optGenCA.encrypt {
		return emitCLIError("cannot combine --encrypt with --key: --encrypt applies only when generating a new private key")
	}

	keyFormat, err := normalizeKeyFormat(effectiveKeyFormat)
	if err != nil {
		return emitCLIError(err.Error())
	}

	defaultStem := "root-ca"
	if isIntermediate {
		defaultStem = "intermediate-ca"
	}
	outDir := expandTildePath(strings.TrimSpace(optGenCA.outDir))
	certOutPath := resolveOutputDirPath(optGenCA.out, outDir, defaultStem+".pem")

	var chainOutPath string
	if strings.TrimSpace(optGenCA.chainOut) != "" {
		chainOutPath = expandTildePath(strings.TrimSpace(optGenCA.chainOut))
	} else if isIntermediate {
		if strings.TrimSpace(optGenCA.out) != "" {
			chainOutPath = filepath.Join(filepath.Dir(certOutPath), "ca-chain.pem")
		} else {
			chainOutPath = resolveOutputDirPath("", outDir, "ca-chain.pem")
		}
	}

	var (
		signer       crypto.Signer
		keyMeta      certgen.KeyMetadata
		keyPEM       []byte
		keyPass      []byte
		keyPath      string
		keyGenerated bool
	)

	if existingKeyPath != "" {
		signer, keyMeta, keyPass, err = loadPrivateKeyWithPassphrase(
			existingKeyPath, optGenCA.passEnv, optGenCA.passFile,
			"passphrase-env", "passphrase-file",
		)
		if err != nil {
			return emitCLIError(err.Error())
		}
		defer certgen.ZeroBytes(keyPass)
		keyPath = existingKeyPath
	} else {
		keyGenerated = true
		if strings.TrimSpace(optGenCA.keyOut) != "" {
			keyPath = expandTildePath(strings.TrimSpace(optGenCA.keyOut))
		} else if strings.TrimSpace(optGenCA.out) != "" {
			keyPath = deriveSiblingPath(certOutPath, outDir, defaultStem, ".key")
		} else {
			keyPath = resolveOutputDirPath("", outDir, defaultStem+".key")
		}

		wantEncrypt := optGenCA.encrypt || strings.TrimSpace(optGenCA.passEnv) != "" || strings.TrimSpace(optGenCA.passFile) != ""
		if wantEncrypt {
			keyPass, err = resolveNewPassphrase("CA private key encryption", optGenCA.passEnv, optGenCA.passFile, "passphrase-env", "passphrase-file", "")
			if err != nil {
				return emitCLIError(err.Error())
			}
			defer certgen.ZeroBytes(keyPass)
		}

		signer, keyMeta, err = certgen.GeneratePrivateKey(certgen.KeyAlgorithm(effectiveAlg))
		if err != nil {
			return emitCLIError(err.Error())
		}
		keyPEM, err = certgen.EncodePrivateKeyPEM(signer, keyFormat, keyPass)
		if err != nil {
			return emitCLIError(err.Error())
		}
		defer certgen.ZeroBytes(keyPEM)

		keyMeta.Encrypted = wantEncrypt
		if wantEncrypt || keyMeta.Algorithm == string(certgen.KeyAlgEd25519) {
			keyMeta.Format = string(certgen.KeyFormatPKCS8)
		} else {
			keyMeta.Format = string(keyFormat)
		}
	}

	var plannedPaths []string
	plannedPaths = append(plannedPaths, certOutPath)
	if keyGenerated {
		plannedPaths = append(plannedPaths, keyPath)
	}
	if chainOutPath != "" {
		plannedPaths = append(plannedPaths, chainOutPath)
	}
	if err := checkNoClobberPaths(optGenCA.overwrite, plannedPaths...); err != nil {
		return emitCLIError(err.Error())
	}

	caSubj := applyExplicitSubjectFlags(
		cmd, defaults.Combined.ToSubjectSpec(),
		"", optGenCA.org, optGenCA.ou,
		optGenCA.country, optGenCA.state, optGenCA.locality, "",
	)
	caSubj.CommonName = cn

	caCfg := certgen.CAConfig{
		Subject:               caSubj,
		Signer:                signer,
		ParentCert:            parentCert,
		ParentSigner:          parentSigner,
		Days:                  optGenCA.days,
		PermittedDNSDomains:   optGenCA.permittedDomains,
		ExcludedDNSDomains:    optGenCA.excludedDomains,
		CRLDistributionPoints: optGenCA.crlDPs,
		OCSPServers:           optGenCA.ocspURLs,
		IssuingCertURLs:       optGenCA.aiaURLs,
	}
	if cmd.Flags().Changed("pathlen") {
		caCfg.PathLen = optGenCA.pathLen
		if optGenCA.pathLen == 0 {
			caCfg.PathLenZero = true
		}
	}

	cert, certPEM, fullchainPEM, err := certgen.GenerateCA(caCfg)
	if err != nil {
		return emitCLIError(err.Error())
	}

	if keyGenerated {
		if err := certgen.WriteFileAtomic(keyPath, keyPEM, 0o600, optGenCA.overwrite); err != nil {
			return emitCLIError(err.Error())
		}
	}
	if err := certgen.WriteFileAtomic(certOutPath, certPEM, 0o644, optGenCA.overwrite); err != nil {
		return emitCLIError(err.Error())
	}
	if chainOutPath != "" {
		if err := certgen.WriteFileAtomic(chainOutPath, fullchainPEM, 0o644, optGenCA.overwrite); err != nil {
			return emitCLIError(err.Error())
		}
	}

	// Offline peep self-audit on generated CA certificate.
	loadedCerts, _, err := analyzer.LoadLocalCertificates(certOutPath)
	if err != nil {
		return emitCLIError(fmt.Sprintf("CA self-audit failed loading cert: %v", err))
	}
	chain := analyzer.AnalyzeChain(&tls.ConnectionState{PeerCertificates: loadedCerts}, "", true, "")
	caAnalysis := analyzer.FindLeafAnalysis(chain)

	sigVerified := false
	if isIntermediate {
		roots := x509.NewCertPool()
		roots.AddCert(parentCert)
		_, verifyErr := loadedCerts[0].Verify(x509.VerifyOptions{
			Roots:     roots,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
		sigVerified = verifyErr == nil && loadedCerts[0].IsCA
	} else {
		sigVerified = loadedCerts[0].CheckSignatureFrom(loadedCerts[0]) == nil && loadedCerts[0].IsCA
	}

	var keyMatch *analyzer.KeyMatchResult
	if !keyMeta.Encrypted {
		km, kmErr := analyzer.CheckPrivateKeyMatch(loadedCerts[0], keyPath)
		if kmErr != nil {
			return emitCLIError(fmt.Sprintf("CA self-audit key match failed: %v", kmErr))
		}
		keyMatch = km
	}

	auditOK := caAnalysis != nil && !caAnalysis.IsExpired && sigVerified && (keyMatch == nil || keyMatch.Matched)
	auditStatus := "pass"
	if !auditOK {
		auditStatus = "fail"
	}

	role := "root-ca"
	title := "ROOT CA GENERATED"
	if isIntermediate {
		role = "intermediate-ca"
		title = "INTERMEDIATE CA GENERATED"
	}

	serial := formatCertSerial(cert)
	fp := certSHA256Hex(cert)
	daysRem := int(time.Until(cert.NotAfter).Hours() / 24)
	if caAnalysis != nil {
		daysRem = caAnalysis.DaysRemaining
	}

	if flagJSON {
		payload := genCAJSON{
			Action:            "gen-ca",
			Role:              role,
			CertPath:          certOutPath,
			KeyPath:           keyPath,
			ChainPath:         chainOutPath,
			KeyGenerated:      keyGenerated,
			Subject:           cert.Subject.String(),
			Issuer:            cert.Issuer.String(),
			Serial:            serial,
			NotBefore:         cert.NotBefore.UTC(),
			NotAfter:          cert.NotAfter.UTC(),
			DaysRemaining:     daysRem,
			PathLen:           cert.MaxPathLen,
			PathLenZero:       cert.MaxPathLenZero,
			PermittedDomains:  cert.PermittedDNSDomains,
			ExcludedDomains:   cert.ExcludedDNSDomains,
			SHA256Fingerprint: fp,
			KeyMetadata:       keyMeta,
			AuditStatus:       auditStatus,
			KeyMatch:          keyMatch,
		}
		data, mErr := marshalReportJSON(payload)
		if mErr != nil {
			return fmt.Errorf("failed to marshal JSON: %w", mErr)
		}
		fmt.Println(string(data))
	} else {
		var lines []string
		lines = append(lines, ui.Theme.BoldStyle.Render(title))
		lines = append(lines, "")
		lines = append(lines, fmt.Sprintf("  %s CA Cert     -> %s (mode 0644)",
			ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(certOutPath)))
		if keyGenerated {
			modeNote := "mode 0600"
			if keyMeta.Encrypted {
				modeNote = "encrypted, mode 0600"
			}
			lines = append(lines, fmt.Sprintf("  %s Private Key -> %s (%s)",
				ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(keyPath), modeNote))
		} else {
			lines = append(lines, fmt.Sprintf("  %s Private Key -> %s (existing)",
				ui.Theme.InfoStyle.Render("[INFO]"), ui.SanitizeUntrusted(keyPath)))
		}
		if chainOutPath != "" {
			lines = append(lines, fmt.Sprintf("  %s CA Chain    -> %s (mode 0644)",
				ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(chainOutPath)))
		}
		lines = append(lines, "")
		lines = append(lines, genKV("Subject", ui.SanitizeUntrusted(cert.Subject.String())))
		lines = append(lines, genKV("Issuer", ui.SanitizeUntrusted(cert.Issuer.String())))
		lines = append(lines, genKV("Serial", ui.Theme.MutedStyle.Render(serial)))
		lines = append(lines, genKV("Valid Until", fmt.Sprintf("%s (%d days)", cert.NotAfter.UTC().Format("2006-01-02 15:04 UTC"), daysRem)))
		lines = append(lines, genKV("Constraints", formatCAPathLenLabel(cert)))
		if len(cert.PermittedDNSDomains) > 0 {
			lines = append(lines, genKV("Permitted DNS", ui.SanitizeUntrusted(strings.Join(cert.PermittedDNSDomains, ", "))))
		}
		if len(cert.ExcludedDNSDomains) > 0 {
			lines = append(lines, genKV("Excluded DNS", ui.SanitizeUntrusted(strings.Join(cert.ExcludedDNSDomains, ", "))))
		}
		lines = append(lines, genKV("Key", fmt.Sprintf("%s (%d bits)", ui.SanitizeUntrusted(keyMeta.KeyType), keyMeta.KeyBits)))
		lines = append(lines, genKV("SHA-256", ui.Theme.MutedStyle.Render(formatGenFingerprint(fp))))
		lines = append(lines, genKV("Self-Audit", statusBadgeText(auditOK, "CA constraints & signature verified", "CA self-audit failed")))
		if keyMatch != nil && keyMatch.Checked {
			lines = append(lines, genKV("Key Match", statusBadgeText(keyMatch.Matched, keyMatch.Detail, keyMatch.Detail)))
		}
		printGenLines(lines)
	}

	if flagFail && !auditOK {
		return newThresholdExitError("generated CA failed self-audit")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Subcommand 5: peep gen sign [<csr-file> | <san...>]
// ---------------------------------------------------------------------------

type genSignJSON struct {
	Action            string                   `json:"action"`
	Mode              string                   `json:"mode"`
	CertPath          string                   `json:"cert_path"`
	FullchainPath     string                   `json:"fullchain_path"`
	KeyPath           string                   `json:"key_path,omitempty"`
	KeyGenerated      bool                     `json:"key_generated"`
	Profile           string                   `json:"profile"`
	Subject           string                   `json:"subject"`
	Issuer            string                   `json:"issuer"`
	Serial            string                   `json:"serial"`
	NotBefore         time.Time                `json:"not_before"`
	NotAfter          time.Time                `json:"not_after"`
	DaysRemaining     int                      `json:"days_remaining"`
	SHA256Fingerprint string                   `json:"sha256_fingerprint"`
	SANs              certgen.SANSet           `json:"sans"`
	ChainLength       int                      `json:"chain_length"`
	ChainOrderCorrect bool                     `json:"chain_order_correct"`
	TrustVerified     bool                     `json:"trust_verified"`
	KeyMetadata       *certgen.KeyMetadata     `json:"key_metadata,omitempty"`
	AuditStatus       string                   `json:"audit_status"`
	KeyMatch          *analyzer.KeyMatchResult `json:"key_match,omitempty"`
}

func runGenSign(cmd *cobra.Command, args []string) error {
	if flagExamples {
		renderExamples(genExamples())
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	if optGenSign.days <= 0 {
		return emitCLIError(fmt.Sprintf("invalid --days %d: must be greater than 0", optGenSign.days))
	}

	defaults, err := loadGenDefaults(optGenSign.defaults)
	if err != nil {
		return emitCLIError(err.Error())
	}

	caPath := expandTildePath(strings.TrimSpace(optGenSign.ca))
	caKeyPath := expandTildePath(strings.TrimSpace(optGenSign.caKey))
	if caPath == "" || caKeyPath == "" {
		return emitCLIError("signing requires both --ca <ca-cert> and --ca-key <ca-key>")
	}

	caCerts, _, err := analyzer.LoadLocalCertificates(caPath)
	if err != nil {
		return emitCLIError(fmt.Sprintf("failed to load signing CA certificate %q: %v", optGenSign.ca, err))
	}
	caCert := caCerts[0]
	var extraChain []*x509.Certificate
	if len(caCerts) > 1 {
		extraChain = append(extraChain, caCerts[1:]...)
	}

	if caChainPath := expandTildePath(strings.TrimSpace(optGenSign.caChain)); caChainPath != "" {
		moreCerts, _, cErr := analyzer.LoadLocalCertificates(caChainPath)
		if cErr != nil {
			return emitCLIError(fmt.Sprintf("failed to load --ca-chain %q: %v", optGenSign.caChain, cErr))
		}
		extraChain = append(extraChain, moreCerts...)
	}

	caSigner, _, caPass, err := loadPrivateKeyWithPassphrase(
		caKeyPath, optGenSign.caKeyPassEnv, optGenSign.caKeyPassFile,
		"ca-key-passphrase-env", "ca-key-passphrase-file",
	)
	if err != nil {
		return emitCLIError(fmt.Sprintf("failed to load signing CA key %q: %v", optGenSign.caKey, err))
	}
	defer certgen.ZeroBytes(caPass)

	// Determine mode: CSR signing vs one-step leaf signing.
	csrPath := expandTildePath(strings.TrimSpace(optGenSign.csr))
	if csrPath != "" && len(args) > 0 {
		return emitCLIError("cannot combine --csr with positional arguments (use --san to add extra SANs when signing a CSR)")
	}
	if csrPath == "" && len(args) == 1 && isSignCSRArg(args[0]) {
		csrPath = expandTildePath(strings.TrimSpace(args[0]))
		args = nil
	}

	outDir := expandTildePath(strings.TrimSpace(optGenSign.outDir))

	var (
		mode         string
		cert         *x509.Certificate
		certPEM      []byte
		fullchainPEM []byte
		keyPEM       []byte
		keyPath      string
		keyGenerated bool
		keyMeta      *certgen.KeyMetadata
		certOutPath  string
		fullchainOut string
		stem         string
	)

	if csrPath != "" {
		mode = "csr"
		if strings.TrimSpace(optGenSign.key) != "" || strings.TrimSpace(optGenSign.keyOut) != "" {
			return emitCLIError("cannot combine --key or --key-out with CSR signing mode (the CSR already contains the public key)")
		}

		csr, _, csrErr := certgen.LoadCSR(csrPath)
		if csrErr != nil {
			return emitCLIError(csrErr.Error())
		}

		var extraSANs *certgen.SANSet
		if len(optGenSign.sans) > 0 {
			classified, sErr := certgen.ClassifySANs(optGenSign.sans)
			if sErr != nil {
				return emitCLIError(sErr.Error())
			}
			extraSANs = &classified
		}

		// Preserve CSR Subject fields over gen.yaml default:, while letting explicit
		// --team / --subject-profile or explicit CLI flags override CSR Subject fields.
		mergedSubj := mergeSubjectSpecs(defaults.Default.ToSubjectSpec(), extractSpecFromPKIX(csr.Subject))
		if defaults.HasTeam {
			mergedSubj = mergeSubjectSpecs(mergedSubj, defaults.TeamOverlay.ToSubjectSpec())
		}
		mergedSubj = applyExplicitSubjectFlags(
			cmd, mergedSubj,
			optGenSign.cn, optGenSign.org, optGenSign.ou,
			optGenSign.country, optGenSign.state, optGenSign.locality, "",
		)

		var subjPtr *certgen.SubjectSpec
		if hasSubjectOverride(mergedSubj) {
			subjPtr = &mergedSubj
		}

		cert, certPEM, fullchainPEM, err = certgen.SignCSR(certgen.SignConfig{
			CSR:                   csr,
			Subject:               subjPtr,
			SANs:                  extraSANs,
			Profile:               certgen.Profile(optGenSign.profile),
			Days:                  optGenSign.days,
			CACert:                caCert,
			CASigner:              caSigner,
			ExtraChain:            extraChain,
			CRLDistributionPoints: optGenSign.crlDPs,
			OCSPServers:           optGenSign.ocspURLs,
			IssuingCertURLs:       optGenSign.aiaURLs,
		})
		if err != nil {
			return emitCLIError(err.Error())
		}

		_, certSANs := certgen.ExtractSpecFromCert(cert)
		stem = deriveFileStem(certSANs, cert.Subject.CommonName, "signed")
		certOutPath = resolveOutputDirPath(optGenSign.out, outDir, stem+".pem")
		if strings.TrimSpace(optGenSign.fullchainOut) != "" {
			fullchainOut = expandTildePath(strings.TrimSpace(optGenSign.fullchainOut))
		} else if strings.TrimSpace(optGenSign.out) != "" {
			fullchainOut = deriveSiblingPath(certOutPath, outDir, stem, "-fullchain.pem")
		} else {
			fullchainOut = resolveOutputDirPath("", outDir, stem+"-fullchain.pem")
		}

		if err := checkNoClobberPaths(optGenSign.overwrite, certOutPath, fullchainOut); err != nil {
			return emitCLIError(err.Error())
		}
	} else {
		mode = "direct"
		subjOverride := applyExplicitSubjectFlags(
			cmd, defaults.Combined.ToSubjectSpec(),
			optGenSign.cn, optGenSign.org, optGenSign.ou,
			optGenSign.country, optGenSign.state, optGenSign.locality, "",
		)
		effectiveAlg := optGenSign.alg
		if !cmd.Flags().Changed("alg") && defaults.Combined.Alg != "" {
			effectiveAlg = defaults.Combined.Alg
		}
		effectiveKeyFormat := optGenSign.keyFormat
		if !cmd.Flags().Changed("key-format") && defaults.Combined.KeyFormat != "" {
			effectiveKeyFormat = defaults.Combined.KeyFormat
		}

		rawSANs := append([]string(nil), args...)
		rawSANs = append(rawSANs, optGenSign.sans...)
		sans, sErr := certgen.ClassifySANs(rawSANs)
		if sErr != nil {
			return emitCLIError(sErr.Error())
		}
		if sans.IsEmpty() && strings.TrimSpace(subjOverride.CommonName) == "" {
			return emitCLIError("provide a CSR file (--csr or positional .csr) or SANs to sign (example: peep gen sign api.example.com --ca ca.pem --ca-key ca.key)")
		}

		existingKeyPath := expandTildePath(strings.TrimSpace(optGenSign.key))
		if existingKeyPath != "" && strings.TrimSpace(optGenSign.keyOut) != "" {
			return emitCLIError("cannot combine --key with --key-out")
		}
		if existingKeyPath != "" && optGenSign.encrypt {
			return emitCLIError("cannot combine --encrypt with --key: --encrypt applies only when generating a new private key")
		}

		keyFormat, fErr := normalizeKeyFormat(effectiveKeyFormat)
		if fErr != nil {
			return emitCLIError(fErr.Error())
		}

		stem = deriveFileStem(sans, subjOverride.CommonName, "signed")
		certOutPath = resolveOutputDirPath(optGenSign.out, outDir, stem+".pem")
		if strings.TrimSpace(optGenSign.fullchainOut) != "" {
			fullchainOut = expandTildePath(strings.TrimSpace(optGenSign.fullchainOut))
		} else if strings.TrimSpace(optGenSign.out) != "" {
			fullchainOut = deriveSiblingPath(certOutPath, outDir, stem, "-fullchain.pem")
		} else {
			fullchainOut = resolveOutputDirPath("", outDir, stem+"-fullchain.pem")
		}

		var (
			leafSigner crypto.Signer
			leafMeta   certgen.KeyMetadata
			leafPass   []byte
		)
		if existingKeyPath != "" {
			leafSigner, leafMeta, leafPass, err = loadPrivateKeyWithPassphrase(
				existingKeyPath, optGenSign.passEnv, optGenSign.passFile,
				"passphrase-env", "passphrase-file",
			)
			if err != nil {
				return emitCLIError(err.Error())
			}
			defer certgen.ZeroBytes(leafPass)
			keyPath = existingKeyPath
		} else {
			keyGenerated = true
			if strings.TrimSpace(optGenSign.keyOut) != "" {
				keyPath = expandTildePath(strings.TrimSpace(optGenSign.keyOut))
			} else if strings.TrimSpace(optGenSign.out) != "" {
				keyPath = deriveSiblingPath(certOutPath, outDir, stem, ".key")
			} else {
				keyPath = resolveOutputDirPath("", outDir, stem+".key")
			}

			wantEncrypt := optGenSign.encrypt || strings.TrimSpace(optGenSign.passEnv) != "" || strings.TrimSpace(optGenSign.passFile) != ""
			if wantEncrypt {
				leafPass, err = resolveNewPassphrase("leaf private key encryption", optGenSign.passEnv, optGenSign.passFile, "passphrase-env", "passphrase-file", "")
				if err != nil {
					return emitCLIError(err.Error())
				}
				defer certgen.ZeroBytes(leafPass)
			}

			leafSigner, leafMeta, err = certgen.GeneratePrivateKey(certgen.KeyAlgorithm(effectiveAlg))
			if err != nil {
				return emitCLIError(err.Error())
			}
			keyPEM, err = certgen.EncodePrivateKeyPEM(leafSigner, keyFormat, leafPass)
			if err != nil {
				return emitCLIError(err.Error())
			}
			defer certgen.ZeroBytes(keyPEM)

			leafMeta.Encrypted = wantEncrypt
			if wantEncrypt || leafMeta.Algorithm == string(certgen.KeyAlgEd25519) {
				leafMeta.Format = string(certgen.KeyFormatPKCS8)
			} else {
				leafMeta.Format = string(keyFormat)
			}
		}
		keyMeta = &leafMeta

		planned := []string{certOutPath, fullchainOut}
		if keyGenerated {
			planned = append(planned, keyPath)
		}
		if err := checkNoClobberPaths(optGenSign.overwrite, planned...); err != nil {
			return emitCLIError(err.Error())
		}

		cert, certPEM, fullchainPEM, err = certgen.GenerateCASignedLeaf(certgen.CertConfig{
			Subject:               subjOverride,
			SANs:                  sans,
			Profile:               certgen.Profile(optGenSign.profile),
			Signer:                leafSigner,
			Days:                  optGenSign.days,
			CRLDistributionPoints: optGenSign.crlDPs,
			OCSPServers:           optGenSign.ocspURLs,
			IssuingCertURLs:       optGenSign.aiaURLs,
		}, caCert, caSigner, extraChain)
		if err != nil {
			return emitCLIError(err.Error())
		}
	}

	if keyGenerated {
		if err := certgen.WriteFileAtomic(keyPath, keyPEM, 0o600, optGenSign.overwrite); err != nil {
			return emitCLIError(err.Error())
		}
	}
	if err := certgen.WriteFileAtomic(certOutPath, certPEM, 0o644, optGenSign.overwrite); err != nil {
		return emitCLIError(err.Error())
	}
	if err := certgen.WriteFileAtomic(fullchainOut, fullchainPEM, 0o644, optGenSign.overwrite); err != nil {
		return emitCLIError(err.Error())
	}

	// Self-audit fullchain using analyzer.AnalyzeChain against the signing CA.
	loadedChain, _, err := analyzer.LoadLocalCertificates(fullchainOut)
	if err != nil {
		return emitCLIError(fmt.Sprintf("self-audit failed loading fullchain: %v", err))
	}
	_, certSANs := certgen.ExtractSpecFromCert(cert)
	verifyHost := certSANs.PrimaryHost()
	chainAnalysis := analyzer.AnalyzeChain(&tls.ConnectionState{PeerCertificates: loadedChain}, verifyHost, false, caPath)
	leafAnalysis := analyzer.FindLeafAnalysis(chainAnalysis)

	trustVerified := chainAnalysis.TrustStoreVerified
	normProfile := strings.ToLower(strings.TrimSpace(optGenSign.profile))
	if !trustVerified {
		// Handle non-ServerAuth profiles (client, code-signing) or direct 2-tier Root->Leaf
		// chains (1-cert fullchain excluding root) via explicit x509 verification against caCert.
		trustVerified = verifySignedLeafDirect(loadedChain, caCert, verifyHost, normProfile)
	}

	var keyMatch *analyzer.KeyMatchResult
	if keyPath != "" && keyMeta != nil && !keyMeta.Encrypted {
		km, kmErr := analyzer.CheckPrivateKeyMatch(loadedChain[0], keyPath)
		if kmErr != nil {
			return emitCLIError(fmt.Sprintf("self-audit key match failed: %v", kmErr))
		}
		keyMatch = km
	}

	strongKey := leafAnalysis != nil && leafAnalysis.KeyGrade != analyzer.WrittenInCrayon &&
		certgen.ValidatePublicKeyStrength(cert.PublicKey, "signed certificate") == nil
	auditOK := chainAnalysis.ChainOrderCorrect && !chainAnalysis.HasUnnecessaryRoot &&
		trustVerified && !cert.IsCA && strongKey &&
		(keyMatch == nil || keyMatch.Matched)
	auditStatus := "pass"
	if !auditOK {
		auditStatus = "fail"
	}

	serial := formatCertSerial(cert)
	fp := certSHA256Hex(cert)
	daysRem := int(time.Until(cert.NotAfter).Hours() / 24)
	if leafAnalysis != nil {
		daysRem = leafAnalysis.DaysRemaining
	}

	if flagJSON {
		payload := genSignJSON{
			Action:            "gen-sign",
			Mode:              mode,
			CertPath:          certOutPath,
			FullchainPath:     fullchainOut,
			KeyPath:           keyPath,
			KeyGenerated:      keyGenerated,
			Profile:           normProfile,
			Subject:           cert.Subject.String(),
			Issuer:            cert.Issuer.String(),
			Serial:            serial,
			NotBefore:         cert.NotBefore.UTC(),
			NotAfter:          cert.NotAfter.UTC(),
			DaysRemaining:     daysRem,
			SHA256Fingerprint: fp,
			SANs:              certSANs,
			ChainLength:       len(loadedChain),
			ChainOrderCorrect: chainAnalysis.ChainOrderCorrect,
			TrustVerified:     trustVerified,
			KeyMetadata:       keyMeta,
			AuditStatus:       auditStatus,
			KeyMatch:          keyMatch,
		}
		data, mErr := marshalReportJSON(payload)
		if mErr != nil {
			return fmt.Errorf("failed to marshal JSON: %w", mErr)
		}
		fmt.Println(string(data))
	} else {
		var lines []string
		lines = append(lines, ui.Theme.BoldStyle.Render("CERTIFICATE SIGNED"))
		lines = append(lines, "")
		lines = append(lines, fmt.Sprintf("  %s Leaf Cert   -> %s (mode 0644)",
			ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(certOutPath)))
		lines = append(lines, fmt.Sprintf("  %s Fullchain   -> %s (%d cert(s), wire order, root excluded)",
			ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(fullchainOut), len(loadedChain)))
		if keyGenerated {
			modeNote := "mode 0600"
			if keyMeta != nil && keyMeta.Encrypted {
				modeNote = "encrypted, mode 0600"
			}
			lines = append(lines, fmt.Sprintf("  %s Private Key -> %s (%s)",
				ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(keyPath), modeNote))
		} else if keyPath != "" {
			lines = append(lines, fmt.Sprintf("  %s Private Key -> %s (existing)",
				ui.Theme.InfoStyle.Render("[INFO]"), ui.SanitizeUntrusted(keyPath)))
		}
		lines = append(lines, "")
		lines = append(lines, genKV("Subject", ui.SanitizeUntrusted(cert.Subject.String())))
		lines = append(lines, genKV("Issuer", ui.SanitizeUntrusted(cert.Issuer.String())))
		lines = append(lines, genKV("Profile", ui.SanitizeUntrusted(normProfile)))
		appendSANLines(&lines, certSANs.DNSNames, certSANs.IPAddressStrings, certSANs.URIStrings, certSANs.EmailAddresses)
		lines = append(lines, genKV("Serial", ui.Theme.MutedStyle.Render(serial)))
		lines = append(lines, genKV("Valid Until", fmt.Sprintf("%s (%d days)", cert.NotAfter.UTC().Format("2006-01-02 15:04 UTC"), daysRem)))
		lines = append(lines, genKV("SHA-256", ui.Theme.MutedStyle.Render(formatGenFingerprint(fp))))
		lines = append(lines, genKV("Chain Order", statusBadgeText(chainAnalysis.ChainOrderCorrect && !chainAnalysis.HasUnnecessaryRoot, "Wire order verified (root excluded)", "Chain ordering issue detected")))
		lines = append(lines, genKV("CA Trust", statusBadgeText(trustVerified, "Verified against signing CA", "Trust verification failed: "+chainAnalysis.VerificationError)))
		if keyMatch != nil && keyMatch.Checked {
			lines = append(lines, genKV("Key Match", statusBadgeText(keyMatch.Matched, keyMatch.Detail, keyMatch.Detail)))
		}
		printGenLines(lines)
	}

	if flagFail && !auditOK {
		return newThresholdExitError("signed certificate failed self-audit")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Subcommand 6: peep gen bundle
// ---------------------------------------------------------------------------

type genBundleJSON struct {
	Action       string `json:"action"`
	Format       string `json:"format"`
	OutPath      string `json:"out_path"`
	Mode         string `json:"mode"`
	CertCount    int    `json:"cert_count"`
	Bytes        int    `json:"bytes"`
	IncludeRoot  bool   `json:"include_root,omitempty"`
	KeyVerified  bool   `json:"key_verified,omitempty"`
	P12Profile   string `json:"p12_profile,omitempty"`
	Passwordless bool   `json:"passwordless,omitempty"`
}

func runGenBundle(cmd *cobra.Command, args []string) error {
	if flagExamples {
		renderExamples(genExamples())
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}
	if len(args) > 0 {
		return emitCLIError(fmt.Sprintf("unexpected positional argument(s): %s", strings.Join(args, " ")))
	}

	certPath := expandTildePath(strings.TrimSpace(optGenBundle.cert))
	outPath := expandTildePath(strings.TrimSpace(optGenBundle.out))
	if certPath == "" {
		return emitCLIError("--cert <path> is required")
	}
	if outPath == "" {
		return emitCLIError("-o / --out <path> is required")
	}

	format := strings.ToLower(strings.TrimSpace(optGenBundle.format))
	switch format {
	case "fullchain", "haproxy", "der", "p12":
	case "pkcs12", "pfx":
		format = "p12"
	default:
		return emitCLIError(fmt.Sprintf("unsupported bundle format %q (supported: fullchain, haproxy, der, p12)", optGenBundle.format))
	}

	if err := checkNoClobberPaths(optGenBundle.overwrite, outPath); err != nil {
		return emitCLIError(err.Error())
	}

	certs, _, err := analyzer.LoadLocalCertificates(certPath)
	if err != nil {
		return emitCLIError(fmt.Sprintf("failed to load --cert %q: %v", optGenBundle.cert, err))
	}
	if chainPath := expandTildePath(strings.TrimSpace(optGenBundle.chain)); chainPath != "" {
		moreCerts, _, cErr := analyzer.LoadLocalCertificates(chainPath)
		if cErr != nil {
			return emitCLIError(fmt.Sprintf("failed to load --chain %q: %v", optGenBundle.chain, cErr))
		}
		certs = append(certs, moreCerts...)
	}

	var (
		outData     []byte
		fileMode    os.FileMode = 0o644
		certCount   int
		p12Profile  string
		keyVerified bool
	)

	switch format {
	case "fullchain":
		ordered, oErr := certgen.OrderChainWire(certs, optGenBundle.includeRoot)
		if oErr != nil {
			return emitCLIError(oErr.Error())
		}
		if keyPath := expandTildePath(strings.TrimSpace(optGenBundle.key)); keyPath != "" {
			signer, _, keyPass, kErr := loadPrivateKeyWithPassphrase(
				keyPath, optGenBundle.keyPassEnv, optGenBundle.keyPassFile,
				"key-passphrase-env", "key-passphrase-file",
			)
			if kErr != nil {
				return emitCLIError(kErr.Error())
			}
			defer certgen.ZeroBytes(keyPass)
			if matchErr := certgen.VerifyPrivateKeyMatchesCert(signer, ordered[0]); matchErr != nil {
				return emitCLIError(matchErr.Error())
			}
			keyVerified = true
		}
		outData, err = certgen.BuildFullchainPEM(certs, optGenBundle.includeRoot)
		if err != nil {
			return emitCLIError(err.Error())
		}
		certCount = len(ordered)
		fileMode = 0o644

	case "der":
		ordered, oErr := certgen.OrderChainWire(certs, true)
		if oErr != nil {
			return emitCLIError(oErr.Error())
		}
		if keyPath := expandTildePath(strings.TrimSpace(optGenBundle.key)); keyPath != "" {
			signer, _, keyPass, kErr := loadPrivateKeyWithPassphrase(
				keyPath, optGenBundle.keyPassEnv, optGenBundle.keyPassFile,
				"key-passphrase-env", "key-passphrase-file",
			)
			if kErr != nil {
				return emitCLIError(kErr.Error())
			}
			defer certgen.ZeroBytes(keyPass)
			if matchErr := certgen.VerifyPrivateKeyMatchesCert(signer, ordered[0]); matchErr != nil {
				return emitCLIError(matchErr.Error())
			}
			keyVerified = true
		}
		outData = certgen.BuildDER(ordered[0])
		certCount = 1
		fileMode = 0o644

	case "haproxy":
		keyPath := expandTildePath(strings.TrimSpace(optGenBundle.key))
		if keyPath == "" {
			return emitCLIError("--key <path> is required for --format haproxy")
		}
		signer, _, keyPass, kErr := loadPrivateKeyWithPassphrase(
			keyPath, optGenBundle.keyPassEnv, optGenBundle.keyPassFile,
			"key-passphrase-env", "key-passphrase-file",
		)
		if kErr != nil {
			return emitCLIError(kErr.Error())
		}
		defer certgen.ZeroBytes(keyPass)

		ordered, oErr := certgen.OrderChainWire(certs, false)
		if oErr != nil {
			return emitCLIError(oErr.Error())
		}
		outData, err = certgen.BuildHAProxyPEM(certs, signer)
		if err != nil {
			return emitCLIError(err.Error())
		}
		defer certgen.ZeroBytes(outData)
		keyVerified = true
		certCount = len(ordered)
		fileMode = 0o600

	case "p12":
		keyPath := expandTildePath(strings.TrimSpace(optGenBundle.key))
		if keyPath == "" {
			return emitCLIError("--key <path> is required for --format p12")
		}
		signer, _, keyPass, kErr := loadPrivateKeyWithPassphrase(
			keyPath, optGenBundle.keyPassEnv, optGenBundle.keyPassFile,
			"key-passphrase-env", "key-passphrase-file",
		)
		if kErr != nil {
			return emitCLIError(kErr.Error())
		}
		defer certgen.ZeroBytes(keyPass)

		var p12Pass []byte
		if optGenBundle.p12Passwordless {
			if strings.TrimSpace(optGenBundle.p12PassEnv) != "" || strings.TrimSpace(optGenBundle.p12PassFile) != "" {
				return emitCLIError("cannot combine --p12-passwordless with --p12-password-env or --p12-password-file")
			}
			p12Profile = "passwordless"
		} else {
			p12Pass, err = resolveNewPassphrase(
				"PKCS#12 export password",
				optGenBundle.p12PassEnv, optGenBundle.p12PassFile,
				"p12-password-env", "p12-password-file",
				" (or --p12-passwordless for an unencrypted archive)",
			)
			if err != nil {
				return emitCLIError(err.Error())
			}
			defer certgen.ZeroBytes(p12Pass)
			if optGenBundle.legacy {
				p12Profile = "legacy-3des"
			} else {
				p12Profile = "modern-aes256"
			}
		}

		ordered, oErr := certgen.OrderChainWire(certs, true)
		if oErr != nil {
			return emitCLIError(oErr.Error())
		}
		outData, err = certgen.BuildPKCS12(certs, signer, string(p12Pass), optGenBundle.legacy)
		if err != nil {
			return emitCLIError(err.Error())
		}
		defer certgen.ZeroBytes(outData)
		keyVerified = true
		certCount = len(ordered)
		fileMode = 0o600
	}

	if err := certgen.WriteFileAtomic(outPath, outData, fileMode, optGenBundle.overwrite); err != nil {
		return emitCLIError(err.Error())
	}

	modeStr := fmt.Sprintf("%04o", fileMode.Perm())
	if flagJSON {
		payload := genBundleJSON{
			Action:       "gen-bundle",
			Format:       format,
			OutPath:      outPath,
			Mode:         modeStr,
			CertCount:    certCount,
			Bytes:        len(outData),
			IncludeRoot:  optGenBundle.includeRoot,
			KeyVerified:  keyVerified,
			P12Profile:   p12Profile,
			Passwordless: optGenBundle.p12Passwordless,
		}
		data, mErr := marshalReportJSON(payload)
		if mErr != nil {
			return fmt.Errorf("failed to marshal JSON: %w", mErr)
		}
		fmt.Println(string(data))
		return nil
	}

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("BUNDLE CREATED"))
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("  %s Output      -> %s (mode %s, %d bytes)",
		ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(outPath), modeStr, len(outData)))
	lines = append(lines, "")
	lines = append(lines, genKV("Format", format))
	lines = append(lines, genKV("Certificates", fmt.Sprintf("%d", certCount)))
	if format == "fullchain" {
		lines = append(lines, genKV("Include Root", fmt.Sprintf("%t", optGenBundle.includeRoot)))
	}
	if keyVerified {
		lines = append(lines, genKV("Key Match", statusBadgeText(true, "Private key matches leaf certificate", "")))
	}
	if format == "p12" {
		lines = append(lines, genKV("PKCS#12 Profile", p12Profile))
	}
	printGenLines(lines)
	return nil
}

// ---------------------------------------------------------------------------
// Subcommand 7: peep gen trust <install|uninstall> <ca-cert-path>
// ---------------------------------------------------------------------------

type genTrustJSON struct {
	Action  string `json:"action"`
	DryRun  bool   `json:"dry_run"`
	Applied bool   `json:"applied"`
	User    bool   `json:"user_store,omitempty"`
	*certgen.TrustAction
}

func runGenTrustInstall(cmd *cobra.Command, args []string) error {
	return runGenTrustAction("install", args)
}

func runGenTrustUninstall(cmd *cobra.Command, args []string) error {
	return runGenTrustAction("uninstall", args)
}

func runGenTrustAction(verb string, args []string) error {
	if flagExamples {
		renderExamples(genExamples())
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}
	if len(args) != 1 {
		return emitCLIError(fmt.Sprintf("usage: peep gen trust %s <ca-cert-path>", verb))
	}

	caPath := expandTildePath(strings.TrimSpace(args[0]))
	opts := certgen.TrustOptions{UserStore: optGenTrust.userStore}

	var (
		action *certgen.TrustAction
		err    error
	)
	switch verb {
	case "install":
		if optGenTrust.dryRun {
			action, err = certgen.PlanTrustInstallWithOptions(caPath, opts)
		} else {
			action, err = certgen.InstallTrustCAWithOptions(caPath, opts)
		}
	case "uninstall":
		if optGenTrust.dryRun {
			action, err = certgen.PlanTrustUninstallWithOptions(caPath, opts)
		} else {
			action, err = certgen.UninstallTrustCAWithOptions(caPath, opts)
		}
	default:
		return emitCLIError(fmt.Sprintf("unknown trust action %q", verb))
	}
	if err != nil {
		return emitCLIError(err.Error())
	}

	if flagJSON {
		payload := genTrustJSON{
			Action:      "gen-trust-" + verb,
			DryRun:      optGenTrust.dryRun,
			Applied:     !optGenTrust.dryRun,
			User:        optGenTrust.userStore,
			TrustAction: action,
		}
		data, mErr := marshalReportJSON(payload)
		if mErr != nil {
			return fmt.Errorf("failed to marshal JSON: %w", mErr)
		}
		fmt.Println(string(data))
		return nil
	}

	heading := fmt.Sprintf("TRUST STORE %s", strings.ToUpper(verb))
	badge := ui.Theme.SuccessStyle.Render("[PASS]")
	summary := fmt.Sprintf("CA certificate %sed in OS trust store", verb)
	if optGenTrust.dryRun {
		heading += " (DRY RUN)"
		badge = ui.Theme.InfoStyle.Render("[INFO]")
		summary = "Dry run only -- system trust store was not modified"
	}

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render(heading))
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("  %s %s", badge, summary))
	lines = append(lines, "")
	lines = append(lines, genKV("OS", ui.SanitizeUntrusted(action.OS)))
	lines = append(lines, genKV("Store", ui.SanitizeUntrusted(action.Store)))
	if action.Subject != "" {
		lines = append(lines, genKV("Subject", ui.SanitizeUntrusted(action.Subject)))
	}
	if action.FingerprintSHA256 != "" {
		lines = append(lines, genKV("SHA-256", ui.Theme.MutedStyle.Render(formatGenFingerprint(action.FingerprintSHA256))))
	}
	if action.TargetPath != "" {
		lines = append(lines, genKV("Target Path", ui.SanitizeUntrusted(action.TargetPath)))
	}
	if len(action.Command) > 0 {
		lines = append(lines, genKV("Command", ui.SanitizeUntrusted(formatCommandLine(action.Command))))
	}
	lines = append(lines, genKV("Admin Required", fmt.Sprintf("%t", action.NeedsAdmin)))
	if action.Notes != "" {
		lines = append(lines, genKV("Notes", ui.Theme.MutedStyle.Render(ui.SanitizeUntrusted(action.Notes))))
	}
	printGenLines(lines)
	return nil
}

// ---------------------------------------------------------------------------
// Contextual Examples (peep gen --examples)
// ---------------------------------------------------------------------------

func genExamples() exampleSet {
	return exampleSet{
		heading: "peep gen (Beta) -- Keys, CSRs, Local CAs & Bundles",
		jqTip:   true,
		examples: []example{
			{
				description: "Scaffold reusable org defaults and team OU profiles (~/.config/peep/gen.yaml):",
				command:     "peep gen init",
			},
			{
				description: "Generate a CSR using saved org defaults, a team OU profile, and Microsoft AD CS copy-paste output:",
				command:     "peep gen csr '*.apps.corp.example.com' apps.corp.example.com --team web --adcs",
			},
			{
				description: "Clone Subject, SANs, and key algorithm directly from a live TLS endpoint for renewal:",
				command:     "peep gen csr --from-live app.corp.example.com:443 --adcs",
			},
			{
				description: "Unpack a Microsoft AD CS .p7b chain download into a wire-order PEM fullchain:",
				command:     "peep gen bundle --cert ./certnew.p7b --format fullchain -o ./fullchain.pem",
			},
			{
				description: "Generate an ECDSA P-256 private key (mode 0600):",
				command:     "peep gen key -o server.key",
			},
			{
				description: "Generate a passphrase-encrypted RSA-3072 key from an environment variable:",
				command:     "peep gen key --alg rsa-3072 --encrypt --passphrase-env KEY_PASS -o ca.key",
			},
			{
				description: "Generate a CSR + fresh key with DNS, wildcard, and IP SANs:",
				command:     "peep gen csr api.example.com '*.api.example.com' 192.0.2.10 --org \"Example Inc\"",
			},
			{
				description: "Clone Subject and SANs from an existing certificate into a renewal CSR:",
				command:     "peep gen csr --from-cert ./current.pem -o renewal.csr",
			},
			{
				description: "Inspect a local CSR offline and verify it matches your private key:",
				command:     "peep ./api.example.com.csr -k ./api.example.com.key --fail",
			},
			{
				description: "Mint a self-signed certificate for local development (with automatic self-audit):",
				command:     "peep gen self-signed localhost 127.0.0.1 ::1 --days 365",
			},
			{
				description: "Create a 2-tier local PKI (Root CA + name-constrained Intermediate CA):",
				command:     "peep gen ca \"Dev Root CA\" && peep gen ca \"Dev Issuing CA\" --ca root-ca.pem --ca-key root-ca.key --permitted-domain example.local",
			},
			{
				description: "Sign a leaf certificate + wire-order fullchain in one step:",
				command:     "peep gen sign api.example.local --ca intermediate-ca.pem --ca-key intermediate-ca.key --days 90",
			},
			{
				description: "Sign an external CSR and verify the resulting fullchain against the Root CA:",
				command:     "peep gen sign ./api.example.local.csr --ca intermediate-ca.pem --ca-key intermediate-ca.key && peep ./api.example.local-fullchain.pem --ca-bundle ./root-ca.pem",
			},
			{
				description: "Build a combined HAProxy PEM bundle (mode 0600) or PKCS#12 (.p12) archive:",
				command:     "peep gen bundle --cert api-fullchain.pem --key api.key --format haproxy -o haproxy.pem",
			},
			{
				description: "Preview installing a local Root CA into the OS trust store without modifying the system:",
				command:     "peep gen trust install ./root-ca.pem --dry-run",
			},
			{
				description: "JSON output for automation (never emits private key material):",
				command:     "peep gen self-signed localhost --json | jq '{cert_path, serial, not_after, audit_status}'",
			},
		},
	}
}

// ---------------------------------------------------------------------------
// Shared Helpers (Defaults, Passphrases, Paths, Auditing, Formatting)
// ---------------------------------------------------------------------------

type resolvedGenDefaults struct {
	ConfigPath  string
	Default     certgen.GenSubjectProfile
	TeamName    string
	TeamOverlay certgen.GenSubjectProfile
	HasTeam     bool
	Combined    certgen.GenSubjectProfile
}

func loadGenDefaults(df genDefaultsFlags) (resolvedGenDefaults, error) {
	cfgPath := strings.TrimSpace(df.config)
	team := strings.TrimSpace(df.team)
	subjProf := strings.TrimSpace(df.subjectProfile)

	if team != "" && subjProf != "" && !strings.EqualFold(team, subjProf) {
		return resolvedGenDefaults{}, fmt.Errorf("conflicting values for --team (%q) and --subject-profile (%q)", team, subjProf)
	}
	requestedTeam := team
	if requestedTeam == "" {
		requestedTeam = subjProf
	}

	if df.noConfig {
		if cfgPath != "" {
			return resolvedGenDefaults{}, fmt.Errorf("cannot combine --no-config with --config")
		}
		if requestedTeam != "" {
			return resolvedGenDefaults{}, fmt.Errorf("cannot combine --no-config with --team / --subject-profile")
		}
		return resolvedGenDefaults{}, nil
	}

	cfg, loadedPath, err := certgen.LoadGenConfig(expandTildePath(cfgPath))
	if err != nil {
		return resolvedGenDefaults{}, err
	}

	res := resolvedGenDefaults{
		ConfigPath: loadedPath,
	}
	if cfg != nil {
		res.Default = cfg.Default
		res.Combined = cfg.Default
	}

	if requestedTeam != "" {
		overlay, canonicalName, err := certgen.LookupGenProfileOverlay(cfg, requestedTeam)
		if err != nil {
			return resolvedGenDefaults{}, err
		}
		res.TeamName = canonicalName
		res.TeamOverlay = overlay
		res.HasTeam = true
		res.Combined = certgen.MergeGenSubjectProfiles(res.Default, overlay)
	}
	return res, nil
}

func applyExplicitSubjectFlags(cmd *cobra.Command, base certgen.SubjectSpec, cn, org, ou, country, state, locality, serial string) certgen.SubjectSpec {
	out := base
	f := cmd.Flags()
	if f.Changed("cn") {
		out.CommonName = strings.TrimSpace(cn)
	}
	if f.Changed("org") {
		out.Organization = strings.TrimSpace(org)
	}
	if f.Changed("ou") {
		out.OrganizationalUnit = strings.TrimSpace(ou)
	}
	if f.Changed("country") {
		out.Country = strings.TrimSpace(country)
	}
	if f.Changed("state") || f.Changed("st") {
		out.Province = strings.TrimSpace(state)
	}
	if f.Changed("locality") {
		out.Locality = strings.TrimSpace(locality)
	}
	if f.Changed("serial-number") {
		out.SerialNumber = strings.TrimSpace(serial)
	}
	return out
}

func extractSpecFromPKIX(name pkix.Name) certgen.SubjectSpec {
	subj := certgen.SubjectSpec{
		CommonName:   name.CommonName,
		SerialNumber: name.SerialNumber,
	}
	if len(name.Organization) > 0 {
		subj.Organization = name.Organization[0]
	}
	if len(name.OrganizationalUnit) > 0 {
		subj.OrganizationalUnit = name.OrganizationalUnit[0]
	}
	if len(name.Country) > 0 {
		subj.Country = name.Country[0]
	}
	if len(name.Province) > 0 {
		subj.Province = name.Province[0]
	}
	if len(name.Locality) > 0 {
		subj.Locality = name.Locality[0]
	}
	return subj
}

func choosePassphraseFlags(primaryEnv, primaryFile, primaryEnvName, primaryFileName, fallbackEnv, fallbackFile, fallbackEnvName, fallbackFileName string) (string, string, string, string) {
	if strings.TrimSpace(primaryEnv) != "" || strings.TrimSpace(primaryFile) != "" {
		return strings.TrimSpace(primaryEnv), strings.TrimSpace(primaryFile), primaryEnvName, primaryFileName
	}
	if strings.TrimSpace(fallbackEnv) != "" || strings.TrimSpace(fallbackFile) != "" {
		return strings.TrimSpace(fallbackEnv), strings.TrimSpace(fallbackFile), fallbackEnvName, fallbackFileName
	}
	return "", "", primaryEnvName, primaryFileName
}

func resolveNewPassphrase(purpose, envVar, filePath, envFlagName, fileFlagName, extraHint string) ([]byte, error) {
	envVar = strings.TrimSpace(envVar)
	filePath = strings.TrimSpace(filePath)
	if envVar != "" && filePath != "" {
		return nil, fmt.Errorf("cannot specify both --%s and --%s", envFlagName, fileFlagName)
	}
	if envVar != "" {
		return readPassphraseFromEnv(envVar)
	}
	if filePath != "" {
		return readPassphraseFromFile(expandTildePath(filePath))
	}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return promptPassphraseTTY(fmt.Sprintf("Enter passphrase for %s: ", purpose), true)
	}
	return nil, fmt.Errorf("passphrase required for %s in non-interactive mode: provide --%s or --%s%s",
		purpose, envFlagName, fileFlagName, extraHint)
}

func loadPrivateKeyWithPassphrase(keyPath, envVar, filePath, envFlagName, fileFlagName string) (crypto.Signer, certgen.KeyMetadata, []byte, error) {
	envVar = strings.TrimSpace(envVar)
	filePath = strings.TrimSpace(filePath)
	if envVar != "" && filePath != "" {
		return nil, certgen.KeyMetadata{}, nil, fmt.Errorf("cannot specify both --%s and --%s", envFlagName, fileFlagName)
	}

	if envVar != "" || filePath != "" {
		var (
			pass []byte
			err  error
		)
		if envVar != "" {
			pass, err = readPassphraseFromEnv(envVar)
		} else {
			pass, err = readPassphraseFromFile(expandTildePath(filePath))
		}
		if err != nil {
			return nil, certgen.KeyMetadata{}, nil, err
		}
		signer, meta, loadErr := certgen.LoadPrivateKey(keyPath, pass)
		if loadErr != nil {
			certgen.ZeroBytes(pass)
			return nil, certgen.KeyMetadata{}, nil, loadErr
		}
		return signer, meta, pass, nil
	}

	signer, meta, err := certgen.LoadPrivateKey(keyPath, nil)
	if err == nil {
		return signer, meta, nil, nil
	}

	if strings.Contains(strings.ToLower(err.Error()), "passphrase-encrypted") {
		if term.IsTerminal(int(os.Stdin.Fd())) {
			pass, pErr := promptPassphraseTTY(fmt.Sprintf("Enter passphrase for %s: ", filepath.Base(keyPath)), false)
			if pErr != nil {
				return nil, certgen.KeyMetadata{}, nil, pErr
			}
			signer, meta, loadErr := certgen.LoadPrivateKey(keyPath, pass)
			if loadErr != nil {
				certgen.ZeroBytes(pass)
				return nil, certgen.KeyMetadata{}, nil, loadErr
			}
			return signer, meta, pass, nil
		}
		return nil, certgen.KeyMetadata{}, nil, fmt.Errorf(
			"private key %q is encrypted: provide --%s or --%s",
			keyPath, envFlagName, fileFlagName,
		)
	}

	return nil, certgen.KeyMetadata{}, nil, err
}

func readPassphraseFromEnv(envVar string) ([]byte, error) {
	val, ok := os.LookupEnv(envVar)
	if !ok {
		return nil, fmt.Errorf("passphrase environment variable %q is not set", envVar)
	}
	if len(val) == 0 {
		return nil, fmt.Errorf("passphrase environment variable %q is empty", envVar)
	}
	return []byte(val), nil
}

func readPassphraseFromFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("cannot access passphrase file %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("passphrase path %q is a directory", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open passphrase file %q: %w", path, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxPassphraseFileBytes+1))
	defer certgen.ZeroBytes(raw)
	if err != nil {
		return nil, fmt.Errorf("cannot read passphrase file %q: %w", path, err)
	}
	if len(raw) > maxPassphraseFileBytes {
		return nil, fmt.Errorf("passphrase file %q exceeded 64 KB safety limit", path)
	}

	trimmed := bytes.TrimRight(raw, "\r\n")
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("passphrase file %q is empty", path)
	}
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	return out, nil
}

func promptPassphraseTTY(prompt string, confirm bool) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	fmt.Fprint(os.Stderr, prompt)
	pass, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		certgen.ZeroBytes(pass)
		return nil, fmt.Errorf("failed to read passphrase: %w", err)
	}
	if len(pass) == 0 {
		certgen.ZeroBytes(pass)
		return nil, fmt.Errorf("passphrase cannot be empty")
	}
	if confirm {
		fmt.Fprint(os.Stderr, "Confirm passphrase: ")
		pass2, err2 := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		defer certgen.ZeroBytes(pass2)
		if err2 != nil {
			certgen.ZeroBytes(pass)
			return nil, fmt.Errorf("failed to read passphrase confirmation: %w", err2)
		}
		if !bytes.Equal(pass, pass2) {
			certgen.ZeroBytes(pass)
			return nil, fmt.Errorf("passphrases do not match")
		}
	}
	return pass, nil
}

func normalizeKeyFormat(raw string) (certgen.KeyFormat, error) {
	f := certgen.KeyFormat(strings.ToLower(strings.TrimSpace(raw)))
	if f == "" {
		return certgen.KeyFormatPKCS8, nil
	}
	if f != certgen.KeyFormatPKCS8 && f != certgen.KeyFormatLegacy {
		return "", fmt.Errorf("unsupported --key-format %q (supported: pkcs8, legacy)", raw)
	}
	return f, nil
}

func checkNoClobberPaths(overwrite bool, paths ...string) error {
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		clean := filepath.Clean(p)
		if seen[clean] {
			return fmt.Errorf("conflicting output path %q used for multiple artifacts", clean)
		}
		seen[clean] = true

		info, err := os.Lstat(clean)
		if err == nil {
			if info.IsDir() {
				return fmt.Errorf("output path %q is a directory", clean)
			}
			if !overwrite {
				return fmt.Errorf("refusing to overwrite existing file %q (pass --overwrite to replace)", clean)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to inspect output path %q: %w", clean, err)
		}
	}
	return nil
}

func deriveFileStem(sans certgen.SANSet, cn string, fallback string) string {
	raw := sans.PrimaryHost()
	if raw == "" {
		raw = strings.TrimSpace(cn)
	}
	if raw == "" {
		return fallback
	}
	if strings.HasPrefix(raw, "*.") {
		raw = "wildcard." + strings.TrimPrefix(raw, "*.")
	}
	var b strings.Builder
	for _, r := range strings.ToLower(raw) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	stem := strings.Trim(b.String(), ".-_")
	for strings.Contains(stem, "--") {
		stem = strings.ReplaceAll(stem, "--", "-")
	}
	if stem == "" {
		return fallback
	}
	return stem
}

func resolveOutputDirPath(explicitPath, outDir, defaultFilename string) string {
	if s := strings.TrimSpace(explicitPath); s != "" {
		return expandTildePath(s)
	}
	if d := strings.TrimSpace(outDir); d != "" {
		return filepath.Join(expandTildePath(d), defaultFilename)
	}
	return defaultFilename
}

func deriveSiblingPath(basePath, _ string, defaultStem, newSuffix string) string {
	clean := filepath.Clean(basePath)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if stem == "" {
		stem = defaultStem
	}
	return filepath.Join(dir, stem+newSuffix)
}

func mergeSubjectSpecs(base, override certgen.SubjectSpec) certgen.SubjectSpec {
	out := base
	if override.CommonName != "" {
		out.CommonName = override.CommonName
	}
	if override.Organization != "" {
		out.Organization = override.Organization
	}
	if override.OrganizationalUnit != "" {
		out.OrganizationalUnit = override.OrganizationalUnit
	}
	if override.Country != "" {
		out.Country = override.Country
	}
	if override.Province != "" {
		out.Province = override.Province
	}
	if override.Locality != "" {
		out.Locality = override.Locality
	}
	if override.SerialNumber != "" {
		out.SerialNumber = override.SerialNumber
	}
	return out
}

func hasSubjectOverride(s certgen.SubjectSpec) bool {
	return s.CommonName != "" || s.Organization != "" || s.OrganizationalUnit != "" ||
		s.Country != "" || s.Province != "" || s.Locality != "" || s.SerialNumber != ""
}

func combineSANSets(base, extra certgen.SANSet) certgen.SANSet {
	var out certgen.SANSet

	seenDNS := make(map[string]bool)
	for _, list := range [][]string{base.DNSNames, extra.DNSNames} {
		for _, d := range list {
			if d != "" && !seenDNS[d] {
				seenDNS[d] = true
				out.DNSNames = append(out.DNSNames, d)
			}
		}
	}

	seenIP := make(map[string]bool)
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		s := ip.String()
		if !seenIP[s] {
			seenIP[s] = true
			cp := make(net.IP, len(ip))
			copy(cp, ip)
			out.IPAddresses = append(out.IPAddresses, cp)
			out.IPAddressStrings = append(out.IPAddressStrings, s)
		}
	}
	for _, ip := range base.IPAddresses {
		addIP(ip)
	}
	for _, ip := range extra.IPAddresses {
		addIP(ip)
	}

	seenURI := make(map[string]bool)
	for _, list := range [][]*url.URL{base.URIs, extra.URIs} {
		for _, u := range list {
			if u == nil {
				continue
			}
			s := u.String()
			if s != "" && !seenURI[s] {
				seenURI[s] = true
				cp := *u
				out.URIs = append(out.URIs, &cp)
				out.URIStrings = append(out.URIStrings, s)
			}
		}
	}

	seenEmail := make(map[string]bool)
	for _, list := range [][]string{base.EmailAddresses, extra.EmailAddresses} {
		for _, e := range list {
			if e != "" && !seenEmail[e] {
				seenEmail[e] = true
				out.EmailAddresses = append(out.EmailAddresses, e)
			}
		}
	}

	return out
}

func isSignCSRArg(arg string) bool {
	trimmed := strings.TrimSpace(arg)
	if trimmed == "" {
		return false
	}
	expanded := expandTildePath(trimmed)
	if certgen.IsCSRFile(expanded) {
		return true
	}
	// If the caller passed an explicit path or .csr/.req file that exists on disk,
	// treat it as a CSR path so LoadCSR reports a clear parse error instead of
	// misinterpreting the filename as a DNS SAN.
	ext := strings.ToLower(filepath.Ext(expanded))
	if ext == ".csr" || ext == ".req" || hasExplicitFilePathPrefix(trimmed) {
		if info, err := os.Stat(expanded); err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

func verifySignedLeafDirect(chain []*x509.Certificate, caCert *x509.Certificate, verifyHost string, profile string) bool {
	if len(chain) == 0 || caCert == nil {
		return false
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	inters := x509.NewCertPool()
	for _, c := range chain[1:] {
		inters.AddCert(c)
	}

	var keyUsages []x509.ExtKeyUsage
	switch certgen.Profile(profile) {
	case certgen.ProfileClient:
		keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case certgen.ProfileCodeSigning:
		keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	case certgen.ProfileMTLS:
		keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	default:
		keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}

	dnsName := ""
	if certgen.Profile(profile) == certgen.ProfileServer || certgen.Profile(profile) == certgen.ProfileMTLS || profile == "" {
		dnsName = analyzer.CleanHostForVerify(verifyHost)
	}

	_, err := chain[0].Verify(x509.VerifyOptions{
		DNSName:       dnsName,
		Roots:         roots,
		Intermediates: inters,
		KeyUsages:     keyUsages,
	})
	return err == nil
}

func formatCertSerial(cert *x509.Certificate) string {
	if cert == nil || cert.SerialNumber == nil {
		return ""
	}
	return fmt.Sprintf("%X", cert.SerialNumber)
}

func certSHA256Hex(cert *x509.Certificate) string {
	if cert == nil || len(cert.Raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return fmt.Sprintf("%X", sum)
}

func formatGenFingerprint(fp string) string {
	if len(fp) <= 4 {
		return fp
	}
	var parts []string
	for i := 0; i < len(fp); i += 4 {
		end := i + 4
		if end > len(fp) {
			end = len(fp)
		}
		parts = append(parts, fp[i:end])
	}
	return strings.Join(parts, ":")
}

func formatCAPathLenLabel(cert *x509.Certificate) string {
	if cert == nil {
		return "CA:FALSE"
	}
	if cert.MaxPathLenZero {
		return "CA:TRUE, pathlen:0"
	}
	if cert.MaxPathLen > 0 {
		return fmt.Sprintf("CA:TRUE, pathlen:%d", cert.MaxPathLen)
	}
	return "CA:TRUE (unconstrained)"
}

func formatCommandLine(cmd []string) string {
	quoted := make([]string, len(cmd))
	for i, part := range cmd {
		if strings.ContainsAny(part, " \t\"'") {
			quoted[i] = fmt.Sprintf("%q", part)
		} else {
			quoted[i] = part
		}
	}
	return strings.Join(quoted, " ")
}

func appendSANLines(lines *[]string, dns, ips, uris, emails []string) {
	if len(dns) > 0 {
		safe := make([]string, len(dns))
		for i, d := range dns {
			safe[i] = ui.SanitizeUntrusted(d)
		}
		*lines = append(*lines, genKV("DNS SANs", strings.Join(safe, ", ")))
	}
	if len(ips) > 0 {
		safe := make([]string, len(ips))
		for i, ip := range ips {
			safe[i] = ui.SanitizeUntrusted(ip)
		}
		*lines = append(*lines, genKV("IP SANs", strings.Join(safe, ", ")))
	}
	if len(uris) > 0 {
		safe := make([]string, len(uris))
		for i, u := range uris {
			safe[i] = ui.SanitizeUntrusted(u)
		}
		*lines = append(*lines, genKV("URI SANs", strings.Join(safe, ", ")))
	}
	if len(emails) > 0 {
		safe := make([]string, len(emails))
		for i, e := range emails {
			safe[i] = ui.SanitizeUntrusted(e)
		}
		*lines = append(*lines, genKV("Email SANs", strings.Join(safe, ", ")))
	}
	if len(dns) == 0 && len(ips) == 0 && len(uris) == 0 && len(emails) == 0 {
		*lines = append(*lines, genKV("SANs", ui.Theme.WarningStyle.Render("NONE")))
	}
}

func statusBadgeText(ok bool, okText, failText string) string {
	if ok {
		return fmt.Sprintf("%s %s", ui.Theme.SuccessStyle.Render("[PASS]"), ui.SanitizeUntrusted(okText))
	}
	return fmt.Sprintf("%s %s", ui.Theme.ErrorStyle.Render("[FAIL]"), ui.SanitizeUntrusted(failText))
}

func genKV(key, value string) string {
	return fmt.Sprintf("%s %s", ui.Theme.KeyStyle.Render(key+":"), value)
}

func printGenLines(lines []string) {
	fmt.Println(ui.ApplyBorder(lines, ui.CardBorder))
}

// resetFlagSetToDefaults restores all flags in fs to their DefValue and clears Changed.
func resetFlagSetToDefaults(fs *pflag.FlagSet) {
	if fs == nil {
		return
	}
	fs.VisitAll(func(f *pflag.Flag) {
		if sv, ok := f.Value.(pflag.SliceValue); ok {
			_ = sv.Replace(nil)
		} else {
			_ = f.Value.Set(f.DefValue)
		}
		f.Changed = false
	})
}

// resetGenStateForTest restores all gen subcommand flags and option structs cleanly between test runs.
func resetGenStateForTest() {
	for _, cmd := range []*cobra.Command{
		genCmd, genInitCmd, genKeyCmd, genCSRCmd, genSelfSignedCmd,
		genCACmd, genSignCmd, genBundleCmd,
		genTrustCmd, genTrustInstallCmd, genTrustUninstallCmd,
	} {
		resetFlagSetToDefaults(cmd.Flags())
		resetFlagSetToDefaults(cmd.PersistentFlags())
	}
}
