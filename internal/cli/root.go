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
	"github.com/thexsa/peep/internal/certgen"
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
	executedCmdPath    string // tracks full Cobra command path (e.g. "peep acme renew")
	backgroundUpdateCh <-chan *updater.UpdateInfo
)

var rootCmd = &cobra.Command{
	Use:   "peep <host>[:<port>] [host2...]",
	Short: "peep -- your digital eyes for TLS diagnostics",
	Long: `peep -- TLS diagnostics and certificate chain inspector for humans.
Auto-detects HTTPS, STARTTLS, RDP, databases, and local PEM/DER/PKCS#7 certs & CSRs.

Examples:
  peep example.com                              Quick TLS & chain check
  peep api.example.com --connect-to 192.0.2.10  Test a specific backend IP
  peep ./fullchain.pem -k ./privkey.pem         Offline bundle & key match
  peep -e -s l example.com                      Explain issues & save leaf PEM
  peep scan example.com                         Deep scan (ciphers, OCSP, CRL, CT)
  peep gen self-signed localhost 127.0.0.1      Generate self-signed cert & key (beta)
  peep acme init --preset vault-infoblox-tsig   Set up verified ACME auto-rotation (beta)

Run 'man peep' (or 'peep man') for the complete manual, or 'peep --examples' for jq recipes.`,
	Args:          cobra.ArbitraryArgs,
	SilenceUsage:  true,
	SilenceErrors: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		executedCmdName = cmd.Name()
		executedCmdPath = cmd.CommandPath()
		if flagPlainText {
			ui.EnablePlainText()
		}
		if flagTimeout <= 0 {
			return fmt.Errorf("invalid --timeout %d: must be greater than 0 seconds", flagTimeout)
		}
		if flagMinDays < 0 {
			return fmt.Errorf("invalid --min-days %d: must be 0 or a positive integer", flagMinDays)
		}
		backgroundUpdateCh = startBackgroundUpdateCheck(executedCmdName, executedCmdPath, args)
		return nil
	},
	RunE: runPeep,
}

func init() {
	// -P / --proto
	rootCmd.PersistentFlags().StringVarP(&flagProto, "proto", "P", "", "Force protocol `name`: tls, smtp, rdp, ldap, ftp, pop3, imap, mssql, mysql, postgres, xmpp")

	// -t / --timeout (hidden alias: --blink)
	rootCmd.PersistentFlags().IntVarP(&flagTimeout, "timeout", "t", 5, "Connection timeout (`sec`)")
	rootCmd.PersistentFlags().IntVar(&flagTimeout, "blink", 5, "Connection timeout in seconds")

	// -j / --json
	rootCmd.PersistentFlags().BoolVarP(&flagJSON, "json", "j", false, "Output as JSON (for scripting)")

	// -p / --plain-text (hidden alias: --shades)
	rootCmd.PersistentFlags().BoolVarP(&flagPlainText, "plain-text", "p", false, "Plain 7-bit ASCII output (no ANSI color or box-drawing)")
	rootCmd.PersistentFlags().BoolVar(&flagPlainText, "shades", false, "Plain 7-bit ASCII output")

	// -i / --insecure (hidden alias: --blindfold)
	rootCmd.PersistentFlags().BoolVarP(&flagInsecure, "insecure", "i", false, "Skip system trust store verification")
	rootCmd.PersistentFlags().BoolVar(&flagInsecure, "blindfold", false, "Skip system trust store verification")

	// -v / --verbose (hidden alias: --stare)
	rootCmd.PersistentFlags().BoolVarP(&flagVerbose, "verbose", "v", false, "Show raw X.509 fields and PEM blocks (and include PEM in JSON)")
	rootCmd.PersistentFlags().BoolVar(&flagVerbose, "stare", false, "Show raw X.509 fields and PEM blocks")

	// -d / --details (cert detail cards)
	rootCmd.PersistentFlags().BoolVarP(&flagDetails, "details", "d", false, "Show detailed certificate info cards")

	// -e / --explain (hidden alias: --whytho)
	rootCmd.PersistentFlags().BoolVarP(&flagExplain, "explain", "e", false, "Explain each issue with fix recommendations")
	rootCmd.PersistentFlags().BoolVar(&flagExplain, "whytho", false, "Explain each issue with fix recommendations")

	// -s / --save (hidden alias: --polaroid)
	rootCmd.PersistentFlags().StringVarP(&flagSave, "save", "s", "", "Save cert PEM(s): `l|i|r|c` (leaf, intermediate, root, chain; default: c)")
	rootCmd.PersistentFlags().Lookup("save").NoOptDefVal = "c"
	rootCmd.PersistentFlags().StringVar(&flagSave, "polaroid", "", "Save cert PEM(s)")
	rootCmd.PersistentFlags().Lookup("polaroid").NoOptDefVal = "c"

	// -r / --raw (hidden from short --help; -v includes raw X.509 + PEM)
	rootCmd.PersistentFlags().BoolVarP(&flagRaw, "raw", "r", false, "Show raw X.509 text output for each cert in the chain")

	// --internal-ca
	rootCmd.PersistentFlags().BoolVar(&flagInternalCA, "internal-ca", false,
		"Adjust grading for internal/private CA certs (skips SCT and 398-day checks)")

	// --ca-bundle
	rootCmd.PersistentFlags().StringVar(&flagCABundle, "ca-bundle", "",
		"Custom CA bundle `path` (.pem/.crt/.der) -- replaces system trust store")

	// -c / --connect
	rootCmd.PersistentFlags().BoolVarP(&flagConnCheck, "connect", "c", false, "TCP connectivity check only -- no TLS")

	// --sni / --connect-to
	rootCmd.PersistentFlags().StringVar(&flagSNI, "sni", "", "Override TLS SNI ServerName and SAN verification `host`")
	rootCmd.PersistentFlags().StringVar(&flagConnectTo, "connect-to", "", "Dial backend `addr` (IP or host[:port]) while keeping target host for SNI/SAN")

	// -f / --file (hidden from short --help; positional local paths auto-detect) & -k / --key
	rootCmd.PersistentFlags().StringVarP(&flagFile, "file", "f", "", "Inspect a local PEM/DER/PKCS#7 (.p7b/.p7c) cert or CSR (.csr/.req) `path` offline")
	rootCmd.PersistentFlags().StringVarP(&flagKey, "key", "k", "", "Verify local PEM/DER private key `path` (RSA/ECDSA/Ed25519) matches leaf cert")

	// --fail & --min-days (CI / monitoring exit code 2 gates)
	rootCmd.PersistentFlags().BoolVar(&flagFail, "fail", false, "Exit with code 2 when overall diagnostic status is fail")
	rootCmd.PersistentFlags().IntVar(&flagMinDays, "min-days", 0, "Exit with code 2 if any chain cert has fewer than `N` days remaining")

	// --targets (multi-host batch input)
	rootCmd.PersistentFlags().StringVar(&flagTargets, "targets", "", "Read newline-delimited targets from `path` (or '-' for stdin)")

	// Shell completion hints for file, protocol, and save flags
	_ = rootCmd.MarkPersistentFlagFilename("file", "pem", "crt", "cer", "der", "p7b", "p7c", "csr", "req")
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
	_ = rootCmd.RegisterFlagCompletionFunc("save", func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"l\tSave leaf certificate (<host>_leaf.pem)",
			"i\tSave intermediate CA certificate(s) (<host>_intermediate.pem)",
			"r\tSave root CA certificate if sent (<host>_root.pem)",
			"c\tSave full certificate chain (<host>_fullchain.pem)",
			"leaf\tSave leaf certificate (<host>_leaf.pem)",
			"intermediate\tSave intermediate CA certificate(s) (<host>_intermediate.pem)",
			"root\tSave root CA certificate if sent (<host>_root.pem)",
			"chain\tSave full certificate chain (<host>_fullchain.pem)",
		}, cobra.ShellCompDirectiveNoFileComp
	})

	// --examples (hidden alias: --show-me)
	rootCmd.PersistentFlags().BoolVar(&flagExamples, "examples", false, "Show contextual usage examples with jq recipes")
	rootCmd.PersistentFlags().BoolVar(&flagExamples, "show-me", false, "Show contextual usage examples")

	// Hide themed Easter-egg aliases and redundant compatibility flags (-r/--raw, -f/--file)
	// from default --help while keeping all of them 100% functional.
	for _, hidden := range []string{"blink", "shades", "blindfold", "stare", "whytho", "polaroid", "show-me", "raw", "file"} {
		_ = rootCmd.PersistentFlags().MarkHidden(hidden)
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
	executedCmdName = ""
	executedCmdPath = ""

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
		skipWindowsPrompt := executedCmdPath == "" ||
			strings.HasPrefix(executedCmdPath, "peep gen") ||
			strings.HasPrefix(executedCmdPath, "peep acme")
		switch executedCmdName {
		case "whatsnew", "completion", "update", "man", "help":
			skipWindowsPrompt = true
		}
		if !skipWindowsPrompt {
			maybeOfferFirstRunWindowsInstall()
		}
	}

	return err
}

// startBackgroundUpdateCheck kicks off a goroutine that checks GitHub for a
// newer version after flags and subcommands have been parsed.
func startBackgroundUpdateCheck(cmdName, cmdPath string, args []string) <-chan *updater.UpdateInfo {
	ch := make(chan *updater.UpdateInfo, 1)

	if Version == "dev" || Version == "" || flagJSON || flagExamples {
		close(ch)
		return ch
	}
	if strings.HasPrefix(cmdPath, "peep gen") || strings.HasPrefix(cmdPath, "peep acme") {
		// Never pollute stdout (e.g. gen key --stdout) or make unsolicited GitHub
		// calls during unattended/air-gapped PKI or ACME automation runs.
		close(ch)
		return ch
	}
	switch cmdName {
	case "update", "upgrade", "completion", "whatsnew", "docs", "version", "man", "find-certs", "find-cert":
		close(ch)
		return ch
	}
	if strings.TrimSpace(flagFile) != "" {
		close(ch)
		return ch
	}
	if (cmdName == "peep" || cmdName == "scan") && strings.TrimSpace(flagTargets) == "" {
		if len(args) == 0 {
			close(ch)
			return ch
		}
		if len(args) == 1 {
			if _, isFile, _ := resolveLocalFileTarget(args[0], ""); isFile {
				close(ch)
				return ch
			}
		}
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

		info, err := updater.CheckForUpdateWithCache(Version)
		if err != nil {
			return
		}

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

// isSaveSelectorArg reports whether arg is a recognized -s/--save selector
// (l/leaf, i/intermediate, r/root, c/chain, all, or an integer chain index).
func isSaveSelectorArg(arg string) bool {
	switch strings.ToLower(strings.TrimSpace(arg)) {
	case "l", "leaf", "i", "intermediate", "r", "root", "c", "chain", "all":
		return true
	}
	_, err := strconv.Atoi(arg)
	return err == nil
}

func isSaveFlagArg(arg string) bool {
	if arg == "-s" || arg == "--save" || arg == "--polaroid" {
		return true
	}
	if len(arg) < 3 || arg[0] != '-' || arg[1] == '-' || !strings.HasSuffix(arg, "s") || strings.Contains(arg, "=") {
		return false
	}
	for i := 1; i < len(arg)-1; i++ {
		switch arg[i] {
		case 'j', 'p', 'i', 'v', 'd', 'e', 'r':
			continue
		default:
			return false
		}
	}
	return true
}

func takesNextValueOnRoot(arg string, valueFlags map[string]bool) bool {
	if valueFlags[arg] {
		return true
	}
	if len(arg) < 3 || arg[0] != '-' || arg[1] == '-' || strings.Contains(arg, "=") {
		return false
	}
	for i := 1; i < len(arg)-1; i++ {
		switch arg[i] {
		case 'j', 'p', 'i', 'v', 'd', 'e', 'r', 'c':
			continue
		default:
			return false
		}
	}
	switch arg[len(arg)-1] {
	case 'P', 't', 'f', 'k':
		return true
	default:
		return false
	}
}

func isNonSaveSubcommand(tok string) bool {
	switch tok {
	case "help", "__complete", "__completeNoDesc":
		return true
	case "scan":
		return false
	}
	for _, c := range rootCmd.Commands() {
		if c.Name() != "scan" && (c.Name() == tok || c.HasAlias(tok)) {
			return true
		}
	}
	return false
}

func rewriteSaveArgs(rawArgs []string) []string {
	if len(rawArgs) <= 1 {
		return rawArgs
	}
	args := rawArgs[1:]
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
			break
		}
		if takesNextValueOnRoot(arg, valueFlags) {
			i++
			continue
		}
		if isSaveFlagArg(arg) && i+1 < len(args) && isSaveSelectorArg(args[i+1]) {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			continue
		}
		if isNonSaveSubcommand(arg) {
			return rawArgs
		}
		break
	}

	newArgs := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			newArgs = append(newArgs, args[i:]...)
			break
		}
		if takesNextValueOnRoot(arg, valueFlags) && i+1 < len(args) {
			newArgs = append(newArgs, arg, args[i+1])
			i++
			continue
		}
		if isSaveFlagArg(arg) && i+1 < len(args) {
			next := args[i+1]
			if isSaveSelectorArg(next) {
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

	handshake := analyzer.AnalyzeHandshakeWithLegacyCipher(
		result.ConnState,
		result.LegacyCipherName,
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
		if certgen.IsCSRFile(filePath) {
			return runCSRInspection(filePath)
		}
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
			if cert.RawCert == nil {
				continue
			}
			name := ui.SanitizeUntrusted(cert.CommonName)
			if name == "" {
				name = ui.SanitizeUntrusted(cert.Subject)
			}
			pemBlock := &pem.Block{
				Type:  "CERTIFICATE",
				Bytes: cert.RawCert.Raw,
			}
			pemData := pem.EncodeToMemory(pemBlock)

			fmt.Println(ui.StripEmoji(ui.Theme.BoldStyle.Render(fmt.Sprintf("  PEM  %s  (%s)", name, cert.Role))))
			fmt.Println(ui.StripEmoji(ui.Theme.MutedStyle.Render(strings.TrimRight(string(pemData), "\n"))))
			fmt.Println()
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
	certs := make([]jsonCert, 0, len(src.Certificates))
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
