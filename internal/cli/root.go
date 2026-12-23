package cli

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/thexsa/peep/internal/analyzer"
	"github.com/thexsa/peep/internal/education"
	"github.com/thexsa/peep/internal/probe"
	"github.com/thexsa/peep/internal/ui"
	"github.com/thexsa/peep/internal/updater"
)

// silentExitError marks an operational/CLI error whose formatted message
// (human or JSON) has already been written, so Execute() returns non-nil
// (exit code 1) without printing duplicate error or usage text.
type silentExitError struct {
	msg string
}

func (e silentExitError) Error() string {
	return e.msg
}

func newSilentExitError(msg string) error {
	return silentExitError{msg: msg}
}

func formatJSONError(msg string) string {
	payload := struct {
		Error string `json:"error"`
	}{
		Error: sanitizeReportString(msg, flagPlainText),
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return `{"error":"internal error"}`
	}
	return string(data)
}

func printJSONError(msg string) {
	fmt.Println(formatJSONError(msg))
}

var (
	// Flags
	flagProto          string
	flagTimeout        int
	flagJSON           bool
	flagPlainText      bool
	flagInsecure       bool
	flagVerbose        bool   // -v/--verbose/--stare: PEM certs + raw x509
	flagDetails        bool   // -d/--details: cert detail cards
	flagExplain        bool   // -e/--explain/--whytho
	flagSave           string // -s/--save/--polaroid: "all" or index number
	flagSaveSet        bool   // tracks whether --save was explicitly set
	flagRaw            bool   // -r/--raw: raw x509 text output
	flagInternalCA     bool   // --internal-ca: adjust grading for internal/private CA certs
	flagCABundle       string // --ca-bundle: path to custom CA bundle (replaces system trust store)
	flagConnCheck      bool   // -c/--connect: TCP connectivity check only
	executedCmdName    string // tracks active Cobra subcommand for post-run hooks
	backgroundUpdateCh <-chan *updater.UpdateInfo
)

var rootCmd = &cobra.Command{
	Use:   "peep <host>[:<port>]",
	Short: "peep -- your digital eyes for TLS diagnostics",
	Long: `peep is a TLS diagnostic tool for support engineers, SREs, platform
folks, and anyone who is tired of pretending hex dumps are a personality.
It peeps into TLS handshakes & certificate chains, & tells you what's
broken in plain English, instead of cryptographic cave paintings -- because
"PKIX path building failed" was not helpful.

Smart protocol detection: peep handles HTTPS, SMTP, RDP, LDAP,
FTP, POP3, IMAP, MSSQL, MySQL, PostgreSQL, XMPP, and more.
Just give it a host and port.

Examples:
  peep example.com              Quick check on port 443
  peep example.com:8443         Check a specific port
  peep -c server:3389           TCP connectivity check (like telnet/nc)
  peep -d example.com           Cert detail cards
  peep -v example.com           Full details + base64 PEM certs
  peep --whytho example.com     Explain issues with fixes & doc refs
  peep scan example.com         Deep scan with cipher enumeration
  peep portscan example.com     TCP port scan (top 50 ports)
  peep find-certs example.com   Discover TLS certificates across ports
  peep -P smtp server:2525      Force SMTP protocol on non-standard port
  peep --save example.com       Save all cert PEMs to files
  peep --save 0 example.com     Save just the leaf cert PEM
  peep --raw example.com        Raw x509 text output for each cert
  peep docs                     Browse the built-in TLS reference guide
  peep docs --search java       Search docs for a keyword
  peep docs --all               Show all docs at once (man-page style)
  peep docs crl --json          Output a doc topic as JSON

Use --examples on any command for detailed usage examples with jq queries:
  peep --examples               Show examples for the root command
  peep scan --examples          Show examples for deep scans
  peep portscan --examples      Show port scan examples
  peep find-certs --examples    Show cert discovery examples
  peep docs --examples          Show examples for the docs browser`,
	Args:          cobra.MaximumNArgs(1),
	SilenceUsage:  true,
	SilenceErrors: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		executedCmdName = cmd.Name()
		if flagPlainText {
			ui.EnablePlainText()
		}
		if flagTimeout <= 0 {
			return fmt.Errorf("invalid --timeout %d: must be greater than 0 seconds", flagTimeout)
		}
		backgroundUpdateCh = startBackgroundUpdateCheck(executedCmdName)
		return nil
	},
	RunE: runPeep,
}

func init() {
	// -P / --proto
	rootCmd.PersistentFlags().StringVarP(&flagProto, "proto", "P", "", "Force protocol: tls, smtp, rdp, ldap, ftp, pop3, imap, mssql, mysql, postgres, xmpp")

	// -t / --timeout / --blink
	rootCmd.PersistentFlags().IntVarP(&flagTimeout, "timeout", "t", 5, "Connection timeout in seconds (alias: --blink)")
	rootCmd.PersistentFlags().IntVar(&flagTimeout, "blink", 5, "Connection timeout in seconds (alias for --timeout)")

	// -j / --json
	rootCmd.PersistentFlags().BoolVarP(&flagJSON, "json", "j", false, "Output as JSON (for scripting)")

	// -p / --plain-text / --shades
	rootCmd.PersistentFlags().BoolVarP(&flagPlainText, "plain-text", "p", false, "Plain text output — no color, no emoji (alias: --shades)")
	rootCmd.PersistentFlags().BoolVar(&flagPlainText, "shades", false, "Plain text output (alias for --plain-text)")

	// -i / --insecure / --blindfold
	rootCmd.PersistentFlags().BoolVarP(&flagInsecure, "insecure", "i", false, "Skip system trust store verification (alias: --blindfold)")
	rootCmd.PersistentFlags().BoolVar(&flagInsecure, "blindfold", false, "Skip trust store verification (alias for --insecure)")

	// -v / --verbose / --stare (PEM certs + raw x509)
	rootCmd.PersistentFlags().BoolVarP(&flagVerbose, "verbose", "v", false, "Show PEM encoded certs and raw x509 output (alias: --stare)")
	rootCmd.PersistentFlags().BoolVar(&flagVerbose, "stare", false, "Show PEM + raw x509 output (alias for --verbose)")

	// -d / --details (cert detail cards)
	rootCmd.PersistentFlags().BoolVarP(&flagDetails, "details", "d", false, "Show detailed cert info cards")

	// -e / --explain / --whytho
	rootCmd.PersistentFlags().BoolVarP(&flagExplain, "explain", "e", false, "Explain each issue with fix recommendations (alias: --whytho)")
	rootCmd.PersistentFlags().BoolVar(&flagExplain, "whytho", false, "Explain issues with fixes (alias for --explain)")

	// -s / --save / --polaroid (string: empty = all, or index number)
	rootCmd.PersistentFlags().StringVarP(&flagSave, "save", "s", "", "Save cert PEM(s) to files. No value = all, or specify index (alias: --polaroid)")
	rootCmd.PersistentFlags().Lookup("save").NoOptDefVal = "all"
	rootCmd.PersistentFlags().StringVar(&flagSave, "polaroid", "", "Save cert PEM(s) (alias for --save)")
	rootCmd.PersistentFlags().Lookup("polaroid").NoOptDefVal = "all"

	// -r / --raw
	rootCmd.PersistentFlags().BoolVarP(&flagRaw, "raw", "r", false, "Show raw x509 text output for each cert in the chain")

	// --internal-ca
	rootCmd.PersistentFlags().BoolVar(&flagInternalCA, "internal-ca", false,
		"Adjust grading for internal/private CA certificates (skips SCT and 398-day validity checks)")

	// --ca-bundle
	rootCmd.PersistentFlags().StringVar(&flagCABundle, "ca-bundle", "",
		"Path to a CA certificate bundle (.pem, .crt, .cer, .der) — replaces system trust store")

	// -c / --connect
	rootCmd.PersistentFlags().BoolVarP(&flagConnCheck, "connect", "c", false, "TCP connectivity check only — no TLS")

	// --examples / --show-me
	rootCmd.PersistentFlags().BoolVar(&flagExamples, "examples", false, "Show contextual usage examples with jq queries")
	rootCmd.PersistentFlags().BoolVar(&flagExamples, "show-me", false, "Show usage examples (alias for --examples)")

	// Hide themed aliases from help — they'll be mentioned in primary flag descriptions
	for _, alias := range []string{"blink", "shades", "blindfold", "stare", "whytho", "polaroid", "show-me"} {
		rootCmd.PersistentFlags().MarkHidden(alias)
	}

	// Ensure --help output honors -p / --plain-text / --shades with strict 7-bit ASCII
	origHelp := rootCmd.HelpFunc()
	rootCmd.SetHelpFunc(func(cmd *cobra.Command, args []string) {
		if flagPlainText {
			ui.EnablePlainText()
			var buf strings.Builder
			origOut := cmd.OutOrStdout()
			cmd.SetOut(&buf)
			origHelp(cmd, args)
			cmd.SetOut(origOut)
			fmt.Fprint(origOut, ui.StripEmoji(buf.String()))
			return
		}
		origHelp(cmd, args)
	})
}

// Execute runs the root command.
func Execute() error {
	updater.CleanupOldBinary()
	preprocessSaveArgs()
	backgroundUpdateCh = nil

	err := rootCmd.Execute()
	if err != nil {
		var silent silentExitError
		if !errors.As(err, &silent) {
			if flagJSON {
				printJSONError(err.Error())
			} else {
				fmt.Fprintln(os.Stderr, ui.StripEmoji(ui.Theme.ErrorStyle.Render("Error: "+ui.SanitizeUntrusted(err.Error()))))
			}
		}
	}

	// Print update notification after all output (skip in JSON mode)
	if !flagJSON {
		printUpdateNotification(backgroundUpdateCh)
		switch executedCmdName {
		case "whatsnew", "completion", "update":
			// Skip: whatsnew is internal, completion prints shell scripts, and
			// update handles the Windows setup prompt directly inside runUpdate.
		default:
			maybeOfferFirstRunWindowsInstall()
		}
	}

	return err
}

// startBackgroundUpdateCheck kicks off a goroutine that checks GitHub for a
// newer version after flags and subcommands have been parsed.
func startBackgroundUpdateCheck(cmdName string) <-chan *updater.UpdateInfo {
	ch := make(chan *updater.UpdateInfo, 1)

	if Version == "dev" || Version == "" || flagJSON || flagExamples {
		close(ch)
		return ch
	}
	switch cmdName {
	case "update", "upgrade", "completion", "whatsnew", "docs", "version":
		close(ch)
		return ch
	}
	if os.Getenv("PEEP_NO_UPDATE_CHECK") != "" {
		close(ch)
		return ch
	}

	go func() {
		defer close(ch)

		if !updater.ShouldCheck() {
			if latest, ok := updater.GetCachedResult(); ok {
				current := updater.NormalizeVersion(Version)
				if updater.IsNewer(current, latest) {
					ch <- &updater.UpdateInfo{
						CurrentVersion:  current,
						LatestVersion:   latest,
						UpdateAvailable: true,
					}
				}
			}
			return
		}

		info, err := updater.CheckForUpdate(Version)
		if err != nil {
			return
		}

		_ = updater.SaveCheckResult(info.LatestVersion)

		if info.UpdateAvailable {
			ch <- info
		}
	}()

	return ch
}

// printUpdateNotification reads from the channel and prints
// a one-liner if an update is available.
func printUpdateNotification(ch <-chan *updater.UpdateInfo) {
	if ch == nil || updateJustFinished {
		return
	}

	select {
	case info, ok := <-ch:
		if ok && info != nil && info.UpdateAvailable {
			fmt.Print(ui.RenderUpdateNotification(info.CurrentVersion, info.LatestVersion))
		}
	case <-time.After(3 * time.Second):
	}
}

// preprocessSaveArgs rewrites os.Args so that `-s 0` and `--save 2` work as
// expected without corrupting arguments after `--` or values of other string flags.
func preprocessSaveArgs() {
	os.Args = rewriteSaveArgs(os.Args)
}

func rewriteSaveArgs(rawArgs []string) []string {
	if len(rawArgs) <= 1 {
		return rawArgs
	}
	args := rawArgs[1:]
	newArgs := make([]string, 0, len(args))
	valueFlags := map[string]bool{
		"-P": true, "--proto": true,
		"-t": true, "--timeout": true, "--blink": true,
		"--ca-bundle": true,
		"--search":    true,
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			newArgs = append(newArgs, args[i:]...)
			break
		}
		if valueFlags[arg] && i+1 < len(args) {
			newArgs = append(newArgs, arg, args[i+1])
			i++
			continue
		}
		if (arg == "-s" || arg == "--save" || arg == "--polaroid") && i+1 < len(args) {
			next := args[i+1]
			if _, err := strconv.Atoi(next); err == nil || strings.EqualFold(next, "all") {
				newArgs = append(newArgs, arg+"="+next)
				i++
				continue
			}
		}
		newArgs = append(newArgs, arg)
	}
	return append([]string{rawArgs[0]}, newArgs...)
}

func isSaveRequested(cmd *cobra.Command) bool {
	return cmd.Flags().Changed("save") || cmd.Flags().Changed("polaroid")
}

func runPeep(cmd *cobra.Command, args []string) error {
	if showExamples(cmd.Name()) {
		return nil
	}

	if len(args) == 0 {
		return cmd.Help()
	}

	if flagPlainText {
		ui.EnablePlainText()
	}

	ui.ResetSass()

	host, port, targetErr := parseAndValidateTarget(args[0])
	if targetErr != nil {
		if flagJSON {
			printJSONError(targetErr.Error())
		} else {
			fmt.Println(ui.StripEmoji(ui.Theme.ErrorStyle.Render(fmt.Sprintf("\n[FAIL] %s", ui.SanitizeUntrusted(targetErr.Error())))))
		}
		return newSilentExitError(targetErr.Error())
	}

	// -c / --connect: TCP connectivity check only — no TLS
	if flagConnCheck {
		return runConnectivityCheck(host, port, time.Duration(flagTimeout)*time.Second)
	}

	startTime := time.Now()

	result, err := probe.Probe(probe.ProbeOptions{
		Host:    host,
		Port:    port,
		Timeout: time.Duration(flagTimeout) * time.Second,
		Proto:   flagProto,
	})
	if err != nil {
		if flagJSON {
			printJSONError(err.Error())
		} else {
			fmt.Println(ui.StripEmoji(ui.Theme.ErrorStyle.Render(fmt.Sprintf("\n[FAIL] Failed to connect: %s", ui.SanitizeUntrusted(err.Error())))))
			fmt.Println(ui.StripEmoji(ui.Theme.MutedStyle.Render("       Maybe try checking if the server is actually running? Just a thought.")))
		}
		return newSilentExitError(err.Error())
	}

	handshake := analyzer.AnalyzeHandshake(result.ConnState)
	chain := analyzer.AnalyzeChain(result.ConnState, host, flagInsecure, flagCABundle)

	report := &analyzer.DiagnosticReport{
		Target: analyzer.TargetInfo{
			Host:      result.Host,
			Port:      result.Port,
			IP:        result.IP,
			Protocol:  result.Protocol,
			ProbeType: result.ProbeType,
		},
		Handshake:      handshake,
		Chain:          chain,
		OverallStatus:  analyzer.MainCharacterEnergy,
		ScanDuration:   time.Since(startTime),
		Timestamp:      time.Now(),
		InternalCAMode: flagInternalCA,
	}

	report.Warnings = education.BuildWarnings(report, flagInternalCA)

	baseGrade := analyzer.HealthStatus(max(int(report.Handshake.OverallGrade), int(report.Chain.OverallGrade)))
	report.Verdicts = education.EvaluateDualVerdict(baseGrade, report.Warnings)
	report.OverallStatus = report.Verdicts.ServiceVerdict

	if flagJSON {
		if isSaveRequested(cmd) {
			if err := saveCerts(chain, host, flagSave); err != nil {
				printJSONError("save error: " + err.Error())
				return newSilentExitError(err.Error())
			}
		}
		return renderJSON(report)
	}

	renderReport(report)

	if isSaveRequested(cmd) {
		if err := saveCerts(chain, host, flagSave); err != nil {
			fmt.Println(ui.StripEmoji(ui.Theme.ErrorStyle.Render(fmt.Sprintf("\n[FAIL] Save error: %s", ui.SanitizeUntrusted(err.Error())))))
			return newSilentExitError(err.Error())
		}
	}

	return nil
}

func worstOverall(report *analyzer.DiagnosticReport) analyzer.HealthStatus {
	status := analyzer.MainCharacterEnergy
	status = analyzer.HealthStatus(max(int(status), int(report.Handshake.OverallGrade)))
	status = analyzer.HealthStatus(max(int(status), int(report.Chain.OverallGrade)))
	for _, w := range report.Warnings {
		status = analyzer.HealthStatus(max(int(status), int(w.Severity)))
	}
	return status
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func verbosityLevel() int {
	if flagVerbose {
		return 2
	}
	if flagDetails {
		return 1
	}
	return 0
}

func renderReport(report *analyzer.DiagnosticReport) {
	fmt.Println(ui.RenderSummaryHeader(
		report.Target.Host,
		report.Target.Port,
		report.Target.IP,
		report.Target.Protocol,
		report,
	))

	if flagDetails {
		for _, cert := range report.Chain.Certificates {
			fmt.Println(ui.RenderCertCard(cert))
		}
	}

	fmt.Println(ui.RenderChainDiagram(report.Chain, verbosityLevel()))

	if flagVerbose {
		for _, cert := range report.Chain.Certificates {
			name := ui.SanitizeUntrusted(cert.CommonName)
			if name == "" {
				name = ui.SanitizeUntrusted(cert.Subject)
			}
			pemBlock := &pem.Block{
				Type:  "CERTIFICATE",
				Bytes: cert.RawCert.Raw,
			}
			pemData := pem.EncodeToMemory(pemBlock)

			var lines []string
			lines = append(lines, ui.Theme.BoldStyle.Render(fmt.Sprintf("PEM  %s  (%s)", name, cert.Role)))
			lines = append(lines, ui.Theme.MutedStyle.Render(string(pemData)))
			fmt.Println(ui.ApplyBorder(lines, ui.CardBorder))
		}
		renderRawX509(report.Chain)
	}

	if flagRaw && !flagVerbose {
		renderRawX509(report.Chain)
	}

	if len(report.Warnings) > 0 && (flagDetails || flagExplain) {
		fmt.Println(ui.RenderWarnings(report.Warnings, flagExplain))
	}

	duration := fmt.Sprintf("  Scan completed in %s", report.ScanDuration.Round(time.Millisecond))
	if flagExplain {
		duration += ui.Theme.MutedStyle.Render(fmt.Sprintf(" — %s", ui.RandomScanComment()))
	}
	fmt.Println(ui.StripEmoji(ui.Theme.MutedStyle.Render(duration)))
}

// jsonCert is the enriched JSON representation of a certificate (including optional
// -d role_explanation and -v pem fields) shared by root and scan JSON outputs.
type jsonCert struct {
	analyzer.CertAnalysis
	RoleExplanation string `json:"role_explanation,omitempty"`
	PEM             string `json:"pem,omitempty"`
}

// jsonChain is the enriched JSON representation of ChainAnalysis.
type jsonChain struct {
	Certificates                []jsonCert            `json:"certificates"`
	ChainLength                 int                   `json:"chain_length"`
	HasMissingIntermediate      bool                  `json:"has_missing_intermediate"`
	HasWrongIntermediate        bool                  `json:"has_wrong_intermediate"`
	HasUnnecessaryRoot          bool                  `json:"has_unnecessary_root"`
	LeafOnlyMissingIntermediate bool                  `json:"leaf_only_missing_intermediate"`
	NoIssuingCAInResponse       bool                  `json:"no_issuing_ca_in_response"`
	ChainOrderCorrect           bool                  `json:"chain_order_correct"`
	TrustStoreVerified          bool                  `json:"trust_store_verified"`
	VerificationError           string                `json:"verification_error,omitempty"`
	TrustedRootName             string                `json:"trusted_root_name,omitempty"`
	TrustedRootSerial           string                `json:"trusted_root_serial,omitempty"`
	TrustedRootFingerprint      string                `json:"trusted_root_fingerprint,omitempty"`
	CustomTrustStore            bool                  `json:"custom_trust_store,omitempty"`
	CustomTrustStorePath        string                `json:"custom_trust_store_path,omitempty"`
	SystemCAStorePath           string                `json:"system_ca_store_path,omitempty"`
	OverallGrade                analyzer.HealthStatus `json:"overall_grade"`
}

func buildEnrichedJSONChain(src analyzer.ChainAnalysis) jsonChain {
	var certs []jsonCert
	for _, c := range src.Certificates {
		jc := jsonCert{CertAnalysis: c}
		if flagDetails {
			jc.RoleExplanation = c.Role.RoleExplanation()
		}
		if flagVerbose && c.RawCert != nil {
			pemData := pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE",
				Bytes: c.RawCert.Raw,
			})
			jc.PEM = string(pemData)
		}
		certs = append(certs, jc)
	}

	return jsonChain{
		Certificates:                certs,
		ChainLength:                 src.ChainLength,
		HasMissingIntermediate:      src.HasMissingIntermediate,
		HasWrongIntermediate:        src.HasWrongIntermediate,
		HasUnnecessaryRoot:          src.HasUnnecessaryRoot,
		LeafOnlyMissingIntermediate: src.LeafOnlyMissingIntermediate,
		NoIssuingCAInResponse:       src.NoIssuingCAInResponse,
		ChainOrderCorrect:           src.ChainOrderCorrect,
		TrustStoreVerified:          src.TrustStoreVerified,
		VerificationError:           src.VerificationError,
		TrustedRootName:             src.TrustedRootName,
		TrustedRootSerial:           src.TrustedRootSerial,
		TrustedRootFingerprint:      src.TrustedRootFingerprint,
		CustomTrustStore:            src.CustomTrustStore,
		CustomTrustStorePath:        src.CustomTrustStorePath,
		SystemCAStorePath:           src.SystemCAStorePath,
		OverallGrade:                src.OverallGrade,
	}
}

func renderJSON(report *analyzer.DiagnosticReport) error {
	type jsonReport struct {
		Target         analyzer.TargetInfo        `json:"target"`
		Handshake      analyzer.HandshakeAnalysis `json:"handshake"`
		Chain          jsonChain                  `json:"chain"`
		Warnings       []analyzer.Warning         `json:"warnings"`
		OverallStatus  analyzer.HealthStatus      `json:"overall_status"`
		Verdicts       analyzer.DualVerdict       `json:"verdicts"`
		Details        bool                       `json:"details"`
		Verbose        bool                       `json:"verbose"`
		ScanDurationMs int64                      `json:"scan_duration_ms"`
		Timestamp      time.Time                  `json:"timestamp"`
	}

	chain := buildEnrichedJSONChain(report.Chain)

	warnings := report.Warnings
	if !flagExplain {
		stripped := make([]analyzer.Warning, len(warnings))
		for i, w := range warnings {
			stripped[i] = analyzer.Warning{
				Code:     w.Code,
				Severity: w.Severity,
				Title:    w.Title,
				Detail:   w.Detail,
			}
		}
		warnings = stripped
	}
	warnings = sanitizeWarnings(warnings)

	out := jsonReport{
		Target:         report.Target,
		Handshake:      report.Handshake,
		Chain:          chain,
		Warnings:       warnings,
		OverallStatus:  report.OverallStatus,
		Verdicts:       report.Verdicts,
		Details:        flagDetails,
		Verbose:        flagVerbose,
		ScanDurationMs: report.ScanDuration.Milliseconds(),
		Timestamp:      report.Timestamp,
	}

	data, err := marshalReportJSON(out)
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}
	fmt.Println(string(data))
	return nil
}
