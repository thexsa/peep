package cli

import (
	"encoding/pem"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/thexsa/peep/internal/analyzer"
	"github.com/thexsa/peep/internal/education"
	"github.com/thexsa/peep/internal/probe"
	"github.com/thexsa/peep/internal/ui"
)

var scanCmd = &cobra.Command{
	Use:   "scan <host>[:<port>]",
	Short: "Deep scan -- cipher enumeration, OCSP, CRL, and CT log checks",
	Long: `Perform a deep scan including:

  - All checks from the default 'peep' command
  - OCSP staple check (did the server staple an OCSP response?)
  - OCSP revocation check (live query to the CA's OCSP responder)
  - CRL revocation check (fetch and parse the Certificate Revocation List)
  - Certificate Transparency verification (parse embedded SCTs)
  - Cipher suite enumeration (which ciphers does the server support?)
  - SSL/TLS version probing (SSLv3, TLS 1.0-1.3)

CRL checks iterate all distribution points. LDAP endpoints (common with
Microsoft AD CS) are detected and skipped -- HTTP endpoints are tried instead.
If an HTTPS CRL endpoint has a TLS error, peep retries with TLS verification
disabled and warns you (the CRL data is signature-verified against the CA).

CT checks parse Signed Certificate Timestamps (SCTs) embedded directly in
the certificate -- no external API calls needed. SCTs are cryptographic proof
that the certificate was submitted to CT logs before issuance.
Certificates from private/internal CAs are automatically skipped.

Results include dual verdicts: Browser Compatibility (lenient -- browsers
self-heal many issues) and Service/API (strict -- Go, OpenSSL, Java enforce
strict chain order and reject aggressively). Run 'peep docs verdicts' to
learn more about the grading system.

Use --explain (--whytho) to add detailed explanations, recommended fixes,
and documentation references for every finding. Works on all peep commands.

Examples:
  peep scan example.com
  peep scan --explain example.com
  peep scan --whytho internal-server.local
  peep scan --examples          Show detailed scan examples with jq queries`,
	Args: cobra.MaximumNArgs(1),
	RunE: runScan,
}

func init() {
	rootCmd.AddCommand(scanCmd)
}

// isDetectedPrivateCAAssessment returns true only when CAOrigin confidence
// strongly indicates a private/internal CA (never on "unknown" or "public_ca").
func isDetectedPrivateCAAssessment(assessment string) bool {
	return assessment == "very_likely_private_ca" ||
		assessment == "likely_private_ca" ||
		assessment == "private_ca"
}

func runScan(cmd *cobra.Command, args []string) error {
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

	timeout := time.Duration(flagTimeout) * time.Second

	if !flagJSON {
		fmt.Println(ui.Theme.MutedStyle.Render("  Starting deep scan..."))
		fmt.Println()
	}

	startTime := time.Now()

	result, err := probe.Probe(probe.ProbeOptions{
		Host:    host,
		Port:    port,
		Timeout: timeout,
		Proto:   flagProto,
	})
	if err != nil {
		if flagJSON {
			printJSONError(err.Error())
		} else {
			fmt.Println(ui.StripEmoji(ui.Theme.ErrorStyle.Render(fmt.Sprintf("\n[FAIL] Failed to connect: %s", ui.SanitizeUntrusted(err.Error())))))
		}
		return newSilentExitError(err.Error())
	}

	if flagJSON {
		return runScanJSON(cmd, result, host, port, timeout, startTime)
	}

	fmt.Println(ui.RenderBanner(result.Host, result.Port, result.IP, result.Protocol))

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
		Handshake: handshake,
		Chain:     chain,
	}

	var allWarnings []analyzer.Warning
	allWarnings = append(allWarnings, education.BuildWarnings(report, flagInternalCA)...)

	originalBaseGrade := chain.OverallGrade
	if handshake.OverallGrade > originalBaseGrade {
		originalBaseGrade = handshake.OverallGrade
	}

	fmt.Println(ui.RenderHandshakeCard(handshake))
	fmt.Println(ui.RenderChainDiagram(chain, verbosityLevel()))

	if len(chain.Certificates) > 0 && len(result.ConnState.PeerCertificates) > 0 {
		leaf := chain.Certificates[0]
		leafCert := result.ConnState.PeerCertificates[0]
		issuerCert := analyzer.FindIssuerCert(leafCert, result.ConnState.PeerCertificates)

		// OCSP Staple check
		if issuerCert != nil {
			fmt.Println(ui.Theme.MutedStyle.Render("  Checking stapled OCSP response..."))
			stapleResult := analyzer.CheckOCSPStaple(result.ConnState, issuerCert, leafCert)
			fmt.Println(ui.RenderOCSPStapleResult(stapleResult))

			stapleWarnings := education.CheckOCSPStapleWarnings(stapleResult)
			allWarnings = append(allWarnings, stapleWarnings...)
			for _, w := range stapleWarnings {
				if w.Severity > chain.OverallGrade {
					chain.OverallGrade = w.Severity
				}
			}
		}

		// Active OCSP check
		fmt.Println(ui.Theme.MutedStyle.Render("  Checking OCSP revocation status..."))
		if issuerCert != nil {
			ocspResult := analyzer.CheckOCSP(leafCert, issuerCert, timeout)
			fmt.Println(ui.RenderOCSPResult(ocspResult))

			ocspWarnings := education.CheckOCSPLiveWarnings(ocspResult)
			allWarnings = append(allWarnings, ocspWarnings...)
			for _, w := range ocspWarnings {
				if w.Severity > chain.OverallGrade {
					chain.OverallGrade = w.Severity
				}
			}
		} else if leaf.IsSelfSigned {
			fmt.Println(ui.StripEmoji(ui.Theme.MutedStyle.Render("  Skipping OCSP — self-signed cert")))
			fmt.Println()
		} else {
			fmt.Println(ui.StripEmoji(ui.Theme.MutedStyle.Render("  Skipping OCSP — no issuer cert available")))
			fmt.Println()
		}

		// CRL check
		if issuerCert != nil {
			fmt.Println(ui.Theme.MutedStyle.Render("  Checking CRL revocation status..."))
			crlResult := analyzer.CheckCRL(leafCert, issuerCert, timeout)
			fmt.Println(ui.RenderCRLResult(crlResult))

			crlWarnings := education.CheckCRLWarnings(crlResult)
			allWarnings = append(allWarnings, crlWarnings...)
			for _, w := range crlWarnings {
				if w.Severity > chain.OverallGrade {
					chain.OverallGrade = w.Severity
				}
			}
		}

		// CT log check (always parses embedded SCTs when present)
		fmt.Println(ui.Theme.MutedStyle.Render("  Checking Certificate Transparency (embedded SCTs)..."))
		ctResult := analyzer.CheckCTLogs(leaf.RawCert, chain.TrustStoreVerified)

		detectedPrivateCA := false
		var caOrigin *analyzer.CAOriginResult
		if !flagInternalCA {
			co := analyzer.DetectCAOrigin(chain, leaf.RawCert, ctResult.Found)
			caOrigin = &co
			if isDetectedPrivateCAAssessment(co.Assessment) {
				detectedPrivateCA = true
			}
		}

		isInternalCA := flagInternalCA || detectedPrivateCA
		fmt.Println(ui.RenderCTLogResult(ctResult, isInternalCA))

		if caOrigin != nil && (detectedPrivateCA || caOrigin.Assessment == "possibly_private_ca") {
			fmt.Println(ui.RenderCAOriginEvidence(*caOrigin))
		}

		ctWarnings := education.CheckCTWarnings(ctResult, isInternalCA)
		allWarnings = append(allWarnings, ctWarnings...)
		for _, w := range ctWarnings {
			if w.Severity > chain.OverallGrade {
				chain.OverallGrade = w.Severity
			}
		}

		if detectedPrivateCA {
			allWarnings = education.SuppressPublicCAOnlyWarnings(allWarnings)
		}
	}

	fmt.Println(ui.Theme.MutedStyle.Render("  Enumerating supported cipher suites (this may take a moment)..."))
	cipherResult := analyzer.EnumerateCiphersWithProto(host, port, result.ProbeType, timeout)
	fmt.Println(ui.RenderCipherEnum(cipherResult))

	allWarnings = append(allWarnings, education.CheckCipherEnumWarnings(cipherResult)...)
	allWarnings = append(allWarnings, education.CheckTLSVersionProbeWarnings(cipherResult)...)

	for _, cert := range chain.Certificates {
		fmt.Println(ui.RenderCertCard(cert))
	}

	if flagVerbose {
		for _, cert := range chain.Certificates {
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
		renderRawX509(chain)
	}

	if flagRaw && !flagVerbose {
		renderRawX509(chain)
	}

	if len(allWarnings) > 0 && (flagDetails || flagExplain) {
		fmt.Println(ui.RenderWarnings(allWarnings, flagExplain))
	}

	verdicts := education.EvaluateDualVerdict(originalBaseGrade, allWarnings)

	duration := fmt.Sprintf("  Scan completed in %s", time.Since(startTime).Round(time.Millisecond))
	if flagExplain {
		duration += ui.Theme.MutedStyle.Render(fmt.Sprintf(" — %s", ui.RandomScanComment()))
	}
	fmt.Println(ui.StripEmoji(ui.Theme.MutedStyle.Render(duration)))
	fmt.Println()

	fmt.Println(ui.RenderDualVerdict(verdicts))

	if isSaveRequested(cmd) {
		if err := saveCerts(chain, host, flagSave); err != nil {
			fmt.Println(ui.StripEmoji(ui.Theme.ErrorStyle.Render(fmt.Sprintf("\n[FAIL] Save error: %s", ui.SanitizeUntrusted(err.Error())))))
			return newSilentExitError(err.Error())
		}
	}

	return nil
}

func runScanJSON(cmd *cobra.Command, result *probe.ProbeResult, host, port string, timeout time.Duration, startTime time.Time) error {
	handshake := analyzer.AnalyzeHandshake(result.ConnState)
	chain := analyzer.AnalyzeChain(result.ConnState, host, flagInsecure, flagCABundle)

	type jsonScanReport struct {
		Target         analyzer.TargetInfo        `json:"target"`
		Handshake      analyzer.HandshakeAnalysis `json:"handshake"`
		Chain          jsonChain                  `json:"chain"`
		OCSPStaple     *analyzer.OCSPStapleResult `json:"ocsp_staple,omitempty"`
		OCSP           *analyzer.OCSPResult       `json:"ocsp,omitempty"`
		CRL            *analyzer.CRLResult        `json:"crl,omitempty"`
		CT             *analyzer.CTLogResult      `json:"ct,omitempty"`
		Ciphers        *analyzer.CipherEnumResult `json:"ciphers,omitempty"`
		CAOrigin       *analyzer.CAOriginResult   `json:"ca_origin,omitempty"`
		Warnings       []analyzer.Warning         `json:"warnings,omitempty"`
		OverallStatus  analyzer.HealthStatus      `json:"overall_status"`
		Verdicts       analyzer.DualVerdict       `json:"verdicts"`
		Details        bool                       `json:"details,omitempty"`
		Verbose        bool                       `json:"verbose,omitempty"`
		ScanDurationMs int64                      `json:"scan_duration_ms"`
		Timestamp      time.Time                  `json:"timestamp"`
	}

	report := jsonScanReport{
		Target: analyzer.TargetInfo{
			Host:      result.Host,
			Port:      result.Port,
			IP:        result.IP,
			Protocol:  result.Protocol,
			ProbeType: result.ProbeType,
		},
		Handshake: handshake,
		Chain:     buildEnrichedJSONChain(chain),
		Details:   flagDetails,
		Verbose:   flagVerbose,
		Timestamp: time.Now(),
	}

	diagReport := &analyzer.DiagnosticReport{
		Handshake: handshake,
		Chain:     chain,
	}
	var allWarnings []analyzer.Warning
	allWarnings = append(allWarnings, education.BuildWarnings(diagReport, flagInternalCA)...)

	var leafCert = (*analyzer.CertAnalysis)(nil)
	if len(chain.Certificates) > 0 {
		leafCert = &chain.Certificates[0]
	}

	if len(result.ConnState.PeerCertificates) > 0 {
		rawLeaf := result.ConnState.PeerCertificates[0]
		issuerCert := analyzer.FindIssuerCert(rawLeaf, result.ConnState.PeerCertificates)
		if issuerCert != nil {
			stapleResult := analyzer.CheckOCSPStaple(result.ConnState, issuerCert, rawLeaf)
			report.OCSPStaple = &stapleResult
			allWarnings = append(allWarnings, education.CheckOCSPStapleWarnings(stapleResult)...)

			ocspResult := analyzer.CheckOCSP(rawLeaf, issuerCert, timeout)
			report.OCSP = &ocspResult
			allWarnings = append(allWarnings, education.CheckOCSPLiveWarnings(ocspResult)...)

			crlResult := analyzer.CheckCRL(rawLeaf, issuerCert, timeout)
			report.CRL = &crlResult
			allWarnings = append(allWarnings, education.CheckCRLWarnings(crlResult)...)
		}
	}

	if leafCert != nil {
		ctResult := analyzer.CheckCTLogs(leafCert.RawCert, chain.TrustStoreVerified)
		report.CT = &ctResult

		detectedPrivateCA := false
		if !flagInternalCA {
			caOrigin := analyzer.DetectCAOrigin(chain, leafCert.RawCert, ctResult.Found)
			report.CAOrigin = &caOrigin
			if isDetectedPrivateCAAssessment(caOrigin.Assessment) {
				detectedPrivateCA = true
			}
		}

		isInternalCA := flagInternalCA || detectedPrivateCA
		allWarnings = append(allWarnings, education.CheckCTWarnings(ctResult, isInternalCA)...)
		if detectedPrivateCA {
			allWarnings = education.SuppressPublicCAOnlyWarnings(allWarnings)
		}
	}

	cipherResult := analyzer.EnumerateCiphersWithProto(host, port, result.ProbeType, timeout)
	report.Ciphers = &cipherResult
	allWarnings = append(allWarnings, education.CheckCipherEnumWarnings(cipherResult)...)
	allWarnings = append(allWarnings, education.CheckTLSVersionProbeWarnings(cipherResult)...)

	baseGrade := chain.OverallGrade
	if handshake.OverallGrade > baseGrade {
		baseGrade = handshake.OverallGrade
	}
	verdicts := education.EvaluateDualVerdict(baseGrade, allWarnings)

	if !flagExplain {
		stripped := make([]analyzer.Warning, len(allWarnings))
		for i, w := range allWarnings {
			stripped[i] = analyzer.Warning{
				Code:     w.Code,
				Severity: w.Severity,
				Title:    w.Title,
				Detail:   w.Detail,
			}
		}
		allWarnings = stripped
	}
	allWarnings = sanitizeWarnings(allWarnings)

	report.Warnings = allWarnings
	report.OverallStatus = verdicts.ServiceVerdict
	report.Verdicts = verdicts
	report.ScanDurationMs = time.Since(startTime).Milliseconds()

	if isSaveRequested(cmd) {
		if err := saveCerts(chain, host, flagSave); err != nil {
			printJSONError("save error: " + err.Error())
			return newSilentExitError(err.Error())
		}
	}

	data, err := marshalReportJSON(report)
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}
	fmt.Println(string(data))
	return nil
}
