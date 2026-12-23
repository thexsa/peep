package cli

import (
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

// exitCodeError carries an explicit process exit code (1 for operational/CLI/connection
// errors, 2 for opt-in --fail or --min-days threshold failures) and an optional silent
// flag when the formatted diagnostic or error has already been rendered.
type exitCodeError struct {
	code   int
	msg    string
	silent bool
}

func (e exitCodeError) Error() string {
	return e.msg
}

func newSilentExitError(msg string) error {
	return exitCodeError{code: 1, msg: msg, silent: true}
}

func newThresholdExitError(msg string) error {
	return exitCodeError{code: 2, msg: msg, silent: true}
}

// ExitCode extracts the intended process exit code from an Execute() error:
//   - 0 when err == nil
//   - 2 when --fail or --min-days tripped
//   - 1 for all operational, CLI flag, file, or network connection errors
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var ec exitCodeError
	if errors.As(err, &ec) && ec.code > 0 {
		return ec.code
	}
	return 1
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
	flagSNI            string // --sni: override TLS SNI ServerName & SAN hostname verification
	flagConnectTo      string // --connect-to: dial specific backend IP/host[:port]
	flagFile           string // -f/--file: inspect local PEM/DER certificate file offline
	flagKey            string // -k/--key: verify local private key matches leaf certificate
	flagFail           bool   // --fail: exit code 2 when overall status is fail
	flagMinDays        int    // --min-days: exit code 2 when remaining days < N
	flagTargets        string // --targets: file or '-' with newline-delimited targets
	executedCmdName    string // tracks active Cobra subcommand for post-run hooks
	backgroundUpdateCh <-chan *updater.UpdateInfo
)

var rootCmd = &cobra.Command{
	Use:   "peep <host>[:<port>] [host2...]",
	Short: "peep -- your digital eyes for TLS diagnostics",
	Long: `peep is a TLS diagnostic tool for support engineers, SREs, platform
folks, and anyone who is tired of pretending hex dumps are a personality.
It peeps into TLS handshakes & certificate chains, & tells you what's
broken in plain English, instead of cryptographic cave paintings -- because
"PKIX path building failed" was not helpful.

Smart protocol detection: peep handles HTTPS, SMTP, RDP, LDAP,
FTP, POP3, IMAP, MSSQL, MySQL, PostgreSQL, XMPP, and local PEM/DER files.
Just give it a host, port, or local certificate path.

Examples:
  peep example.com                          Quick check on port 443
  peep example.com:8443                     Check a specific port
  peep 192.0.2.10:443 --sni api.example.com Override SNI & SAN verification host
  peep api.example.com --connect-to 192.0.2.10  Test a specific backend IP directly
  peep ./fullchain.pem --key ./privkey.pem  Offline PEM/DER + private-key match check
  peep --fail --min-days 30 example.com     CI gate (exits 2 on fail or <30d remaining)
  peep web1.example.com web2.example.com    Multi-host check & certificate drift audit
  peep --targets hosts.txt                  Batch check from file (or '-' for stdin)
  peep -c server:3389                       TCP connectivity check (like telnet/nc)
  peep -d example.com                       Cert detail cards
  peep -v example.com                       Full details + base64 PEM certs
  peep --whytho example.com                 Explain issues with fixes & doc refs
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
	Args:          cobra.ArbitraryArgs,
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
		if flagMinDays < 0 {
			return fmt.Errorf("invalid --min-days %d: must be 0 or a positive integer", flagMinDays)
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
	rootCmd.PersistentFlags().BoolVarP(&flagConnCheck, "connect", "c", false, "TCP connectivity check only -- no TLS")

	// --sni / --connect-to
	rootCmd.PersistentFlags().StringVar(&flagSNI, "sni", "", "Override TLS SNI ServerName and X.509 SAN verification hostname")
	rootCmd.PersistentFlags().StringVar(&flagConnectTo, "connect-to", "", "Dial this backend IP or host[:port] while keeping target host for SNI and SAN verification")

	// -f / --file & -k / --key (offline bundle & private-key match pre-flight)
	rootCmd.PersistentFlags().StringVarP(&flagFile, "file", "f", "", "Inspect a local PEM bundle or DER certificate file offline")
	rootCmd.PersistentFlags().StringVarP(&flagKey, "key", "k", "", "Verify that a local RSA, ECDSA, or Ed25519 private key matches the leaf certificate")

	// --fail & --min-days (CI / monitoring exit code 2 gates)
	rootCmd.PersistentFlags().BoolVar(&flagFail, "fail", false, "Exit with code 2 when overall diagnostic status is fail")
	rootCmd.PersistentFlags().IntVar(&flagMinDays, "min-days", 0, "Require at least N days remaining on chain certificates (exits with code 2 if below)")

	// --targets (multi-host batch input)
	rootCmd.PersistentFlags().StringVar(&flagTargets, "targets", "", "Read newline-delimited targets from file (or '-' for stdin)")

	// Shell completion hints for file and protocol flags
	_ = rootCmd.MarkPersistentFlagFilename("file", "pem", "crt", "cer", "der")
	_ = rootCmd.MarkPersistentFlagFilename("key", "key", "pem", "der")
	_ = rootCmd.MarkPersistentFlagFilename("ca-bundle", "pem", "crt", "cer", "der")
	_ = rootCmd.MarkPersistentFlagFilename("targets", "txt", "list")
	_ = rootCmd.RegisterFlagCompletionFunc("proto", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"tls\tDirect TLS (HTTPS, LDAPS, IMAPS, FTPS)",
			"smtp\tSMTP STARTTLS upgrade (ports 25, 587)",
			"rdp\tRDP X.224 TLS negotiation (port 3389)",
			"ldap\tLDAP STARTTLS extended operation (port 389)",
			"ftp\tFTP AUTH TLS/SSL upgrade (port 21)",
			"pop3\tPOP3 STLS upgrade (port 110)",
			"imap\tIMAP STARTTLS upgrade (port 143)",
			"mssql\tMSSQL TDS 0x12 TLS handshake (port 1433)",
			"mysql\tMySQL SSL negotiation (port 3306)",
			"postgres\tPostgreSQL SSLRequest (port 5432)",
			"xmpp\tXMPP STARTTLS stream upgrade (port 5222)",
		}, cobra.ShellCompDirectiveNoFileComp
	})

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
		var ec exitCodeError
		if !errors.As(err, &ec) || !ec.silent {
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
		"--ca-bundle":  true,
		"--search":     true,
		"--sni":        true,
		"--connect-to": true,
		"-f":           true, "--file": true,
		"-k": true, "--key": true,
		"--min-days": true,
		"--targets":  true,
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

func emitCLIError(msg string) error {
	if flagJSON {
		printJSONError(msg)
	} else {
		fmt.Println(ui.StripEmoji(ui.Theme.ErrorStyle.Render(fmt.Sprintf("\n[FAIL] %s", ui.SanitizeUntrusted(msg)))))
	}
	return newSilentExitError(msg)
}

func buildLiveDiagnosticReport(ep resolvedEndpoint) (*analyzer.DiagnosticReport, bool, error) {
	startTime := time.Now()

	result, err := probe.Probe(probe.ProbeOptions{
		Host:    ep.DialHost,
		Port:    ep.DialPort,
		SNI:     ep.SNIHost,
		Timeout: time.Duration(flagTimeout) * time.Second,
		Proto:   flagProto,
	})
	if err != nil {
		return nil, false, err
	}

	handshake := analyzer.AnalyzeHandshakeWithClientAuth(
		result.ConnState,
		result.ClientCertRequested,
		result.ClientCertRequired,
		result.AcceptableCAs,
	)
	chain := analyzer.AnalyzeChain(result.ConnState, ep.VerifyHost, flagInsecure, flagCABundle)

	var keyMatch *analyzer.KeyMatchResult
	if strings.TrimSpace(flagKey) != "" {
		leaf := analyzer.FindLeafCert(result.ConnState.PeerCertificates)
		km, kmErr := analyzer.CheckPrivateKeyMatch(leaf, expandTildePath(strings.TrimSpace(flagKey)))
		if kmErr != nil {
			return nil, false, kmErr
		}
		keyMatch = km
	}

	report := &analyzer.DiagnosticReport{
		Target: analyzer.TargetInfo{
			Host:      ep.TargetHost,
			Port:      ep.TargetPort,
			IP:        result.IP,
			Protocol:  result.Protocol,
			ProbeType: result.ProbeType,
			SNI:       ep.SNIOverride,
			ConnectTo: ep.ConnectToLabel,
		},
		Handshake:      handshake,
		Chain:          chain,
		KeyMatch:       keyMatch,
		OverallStatus:  analyzer.MainCharacterEnergy,
		ScanDuration:   time.Since(startTime),
		Timestamp:      time.Now(),
		InternalCAMode: flagInternalCA,
	}

	allWarnings := education.BuildWarnings(report, flagInternalCA)
	var minDaysTripped bool
	allWarnings, minDaysTripped = education.ApplyMinDaysThreshold(allWarnings, report.Chain, flagMinDays)
	report.Warnings = allWarnings

	baseGrade := analyzer.HealthStatus(max(int(report.Handshake.OverallGrade), int(report.Chain.OverallGrade)))
	report.Verdicts = education.EvaluateDualVerdict(baseGrade, report.Warnings)
	report.OverallStatus = report.Verdicts.ServiceVerdict
	report.ScanDuration = time.Since(startTime)

	return report, minDaysTripped, nil
}

func runPeep(cmd *cobra.Command, args []string) error {
	if showExamples(cmd.Name()) {
		return nil
	}

	if flagPlainText {
		ui.EnablePlainText()
	}

	ui.ResetSass()

	// Explicit --file / -f mode
	if strings.TrimSpace(flagFile) != "" {
		if len(args) > 0 || strings.TrimSpace(flagTargets) != "" {
			return emitCLIError("cannot combine --file with positional targets or --targets (use --sni <hostname> to check SANs against a local file)")
		}
		if flagConnCheck {
			return emitCLIError("cannot combine --connect (-c) with --file (local certificate inspection is offline)")
		}
		filePath, _, err := resolveLocalFileTarget("", flagFile)
		if err != nil {
			return emitCLIError(err.Error())
		}
		return finishSingleInspection(cmd, filePath, true, resolvedEndpoint{})
	}

	targets, collectErr := collectTargets(args, flagTargets)
	if collectErr != nil {
		return emitCLIError(collectErr.Error())
	}

	if len(targets) == 0 {
		return cmd.Help()
	}

	// Multi-target batch & drift mode (>= 2 targets)
	if len(targets) >= 2 {
		if flagConnCheck {
			return emitCLIError("cannot combine --connect (-c) with multi-target inspection")
		}
		return runMultiTargetBatch(targets)
	}

	// Single target: check if it resolves to a local PEM/DER file first
	if filePath, isFile, fileErr := resolveLocalFileTarget(targets[0], ""); isFile {
		if fileErr != nil {
			return emitCLIError(fileErr.Error())
		}
		if flagConnCheck {
			return emitCLIError("cannot combine --connect (-c) with a local certificate file")
		}
		return finishSingleInspection(cmd, filePath, true, resolvedEndpoint{})
	}

	ep, targetErr := resolveTargetEndpoint(targets[0], flagSNI, flagConnectTo)
	if targetErr != nil {
		return emitCLIError(targetErr.Error())
	}

	// -c / --connect: TCP connectivity check only -- no TLS
	if flagConnCheck {
		return runConnectivityCheck(ep, time.Duration(flagTimeout)*time.Second)
	}

	return finishSingleInspection(cmd, "", false, ep)
}

func finishSingleInspection(cmd *cobra.Command, filePath string, isFile bool, ep resolvedEndpoint) error {
	var (
		report         *analyzer.DiagnosticReport
		minDaysTripped bool
		err            error
	)

	if isFile {
		report, minDaysTripped, err = buildLocalFileReport(filePath)
		if err != nil {
			return emitCLIError(err.Error())
		}
	} else {
		report, minDaysTripped, err = buildLiveDiagnosticReport(ep)
		if err != nil {
			if flagJSON {
				printJSONError(err.Error())
			} else {
				fmt.Println(ui.StripEmoji(ui.Theme.ErrorStyle.Render(fmt.Sprintf("\n[FAIL] Failed to connect: %s", ui.SanitizeUntrusted(err.Error())))))
				fmt.Println(ui.StripEmoji(ui.Theme.MutedStyle.Render("       Maybe try checking if the server is actually running? Just a thought.")))
			}
			return newSilentExitError(err.Error())
		}
	}

	saveHost := report.Target.Host
	if isFile {
		saveHost = strings.TrimSuffix(filepath.Base(filePath), filepath.Ext(filePath))
		if saveHost == "" {
			saveHost = "local-cert"
		}
	}

	if flagJSON {
		if isSaveRequested(cmd) {
			if err := saveCerts(report.Chain, saveHost, flagSave); err != nil {
				printJSONError("save error: " + err.Error())
				return newSilentExitError(err.Error())
			}
		}
		if err := renderJSON(report); err != nil {
			return err
		}
	} else {
		renderReport(report)
		if isSaveRequested(cmd) {
			if err := saveCerts(report.Chain, saveHost, flagSave); err != nil {
				fmt.Println(ui.StripEmoji(ui.Theme.ErrorStyle.Render(fmt.Sprintf("\n[FAIL] Save error: %s", ui.SanitizeUntrusted(err.Error())))))
				return newSilentExitError(err.Error())
			}
		}
	}

	if minDaysTripped || (flagFail && report.OverallStatus == analyzer.WrittenInCrayon) {
		return newThresholdExitError("diagnostic threshold check failed")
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
		KeyMatch       *analyzer.KeyMatchResult   `json:"key_match,omitempty"`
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
		KeyMatch:       report.KeyMatch,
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
