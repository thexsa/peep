package cli

import (
	"crypto/tls"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/thexsa/peep/internal/analyzer"
	"github.com/thexsa/peep/internal/education"
	"github.com/thexsa/peep/internal/ui"
)

// MultiTargetItem holds the diagnostic outcome for one entry in a multi-host batch run.
type MultiTargetItem struct {
	Input          string                   `json:"input"`
	Host           string                   `json:"host"`
	Port           string                   `json:"port"`
	IP             string                   `json:"ip,omitempty"`
	SNI            string                   `json:"sni,omitempty"`
	ConnectTo      string                   `json:"connect_to,omitempty"`
	File           string                   `json:"file,omitempty"`
	Protocol       string                   `json:"protocol,omitempty"`
	TLSVersion     string                   `json:"tls_version,omitempty"`
	CipherSuite    string                   `json:"cipher_suite,omitempty"`
	ALPN           string                   `json:"alpn,omitempty"`
	Reachable      bool                     `json:"reachable"`
	Error          string                   `json:"error,omitempty"`
	OverallStatus  *analyzer.HealthStatus   `json:"overall_status,omitempty"`
	Verdicts       *analyzer.DualVerdict    `json:"verdicts,omitempty"`
	KeyMatch       *analyzer.KeyMatchResult `json:"key_match,omitempty"`
	Subject        string                   `json:"subject,omitempty"`
	Issuer         string                   `json:"issuer,omitempty"`
	SerialNumber   string                   `json:"serial_number,omitempty"`
	Fingerprint    string                   `json:"fingerprint_sha256,omitempty"`
	NotAfter       string                   `json:"not_after,omitempty"`
	DaysRemaining  *int                     `json:"days_remaining,omitempty"`
	WarningCodes   []string                 `json:"warning_codes,omitempty"`
	Warnings       []analyzer.Warning       `json:"warnings,omitempty"`
	ScanDurationMs int64                    `json:"scan_duration_ms"`
}

// MultiTargetReport is the structured JSON output for multi-target batch inspection.
type MultiTargetReport struct {
	Targets        []MultiTargetItem `json:"targets"`
	Total          int               `json:"total"`
	Passed         int               `json:"passed"`
	Warned         int               `json:"warned"`
	Failed         int               `json:"failed"`
	Errors         int               `json:"errors,omitempty"`
	UniqueSerials  []string          `json:"unique_serials"`
	DriftDetected  bool              `json:"drift_detected"`
	ScanDurationMs int64             `json:"scan_duration_ms"`
	Timestamp      time.Time         `json:"timestamp"`
}

type batchOutcome struct {
	item            MultiTargetItem
	row             ui.MultiTargetRow
	leafNotAfter    time.Time
	hasLeaf         bool
	minDaysTripped  bool
	operationalFail bool
}

// buildLocalFileReport inspects a local PEM or DER certificate file completely offline.
func buildLocalFileReport(filePath string) (*analyzer.DiagnosticReport, bool, error) {
	startTime := time.Now()

	var verifyHost string
	if strings.TrimSpace(flagSNI) != "" {
		cleanSNI, err := validateSNIOverride(flagSNI)
		if err != nil {
			return nil, false, err
		}
		verifyHost = cleanSNI
	}

	certs, format, err := analyzer.LoadLocalCertificates(filePath)
	if err != nil {
		return nil, false, err
	}

	state := &tls.ConnectionState{PeerCertificates: certs}
	handshake := analyzer.OfflineFileHandshake(format)
	chain := analyzer.AnalyzeChain(state, verifyHost, flagInsecure, flagCABundle)

	leafCert := analyzer.FindLeafCert(certs)
	var keyMatch *analyzer.KeyMatchResult
	if strings.TrimSpace(flagKey) != "" {
		km, kmErr := analyzer.CheckPrivateKeyMatch(leafCert, expandTildePath(strings.TrimSpace(flagKey)))
		if kmErr != nil {
			return nil, false, kmErr
		}
		keyMatch = km
	}

	targetHost := filepath.Base(filePath)
	if verifyHost != "" {
		targetHost = verifyHost
	}

	report := &analyzer.DiagnosticReport{
		Target: analyzer.TargetInfo{
			Host:      targetHost,
			Port:      "local",
			IP:        "local file",
			Protocol:  "Local " + format + " File",
			ProbeType: "file",
			SNI:       verifyHost,
			File:      filePath,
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

	// Embedded CT SCT & Private CA origin checks are 100% offline (X.509 extension only).
	if leafCert != nil {
		ctRes := analyzer.CheckCTLogs(leafCert, chain.TrustStoreVerified)
		detectedPrivate := false
		if !flagInternalCA {
			caOrigin := analyzer.DetectCAOrigin(chain, leafCert, ctRes.Found)
			report.CAOrigin = &caOrigin
			if isDetectedPrivateCAAssessment(caOrigin.Assessment) {
				detectedPrivate = true
			}
		}
		isInternal := flagInternalCA || detectedPrivate
		allWarnings = append(allWarnings, education.CheckCTWarnings(ctRes, isInternal)...)
		if detectedPrivate {
			allWarnings = education.SuppressPublicCAOnlyWarnings(allWarnings)
		}
	}

	var minDaysTripped bool
	allWarnings, minDaysTripped = education.ApplyMinDaysThreshold(allWarnings, report.Chain, flagMinDays)
	report.Warnings = allWarnings

	baseGrade := report.Chain.OverallGrade
	report.Verdicts = education.EvaluateDualVerdict(baseGrade, report.Warnings)
	report.OverallStatus = report.Verdicts.ServiceVerdict
	report.ScanDuration = time.Since(startTime)

	return report, minDaysTripped, nil
}

// runMultiTargetBatch concurrently inspects 2..N targets while preserving input order
// and computing fleet certificate serial/SHA-256 and verdict drift.
func runMultiTargetBatch(targets []string) error {
	startTime := time.Now()

	maxWorkers := 16
	if len(targets) < maxWorkers {
		maxWorkers = len(targets)
	}
	maxWorkers = tuneWorkerConcurrency(maxWorkers)

	outcomes := make([]batchOutcome, len(targets))
	idxCh := make(chan int, len(targets))
	for i := range targets {
		idxCh <- i
	}
	close(idxCh)

	var wg sync.WaitGroup
	for w := 0; w < maxWorkers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range idxCh {
				outcomes[idx] = inspectOneBatchTarget(targets[idx])
			}
		}()
	}
	wg.Wait()

	totalDuration := time.Since(startTime)

	// Aggregate counts and fleet drift deterministically in input order
	var (
		items               = make([]MultiTargetItem, len(outcomes))
		rows                = make([]ui.MultiTargetRow, len(outcomes))
		passed              int
		warned              int
		failed              int
		connErrors          int
		anyOperationalError bool
		anyStatusFail       bool
		anyMinDaysTripped   bool
		uniqueSerials       = make([]string, 0)
		seenSerial          = make(map[string]bool)
		driftGroups         []ui.DriftGroup
		groupIdxByKey       = make(map[string]int)
		verdictSet          = make(map[analyzer.HealthStatus]bool)
		earliestExp         time.Time
		earliestGroupIdx    = -1
	)

	for i, out := range outcomes {
		items[i] = out.item
		rows[i] = out.row

		if out.operationalFail {
			anyOperationalError = true
			connErrors++
			failed++
			continue
		}
		if out.minDaysTripped {
			anyMinDaysTripped = true
		}

		if out.item.OverallStatus != nil {
			st := *out.item.OverallStatus
			verdictSet[st] = true
			switch st {
			case analyzer.MainCharacterEnergy:
				passed++
			case analyzer.MallCopCredentials:
				warned++
			default:
				failed++
				anyStatusFail = true
			}
		}

		if out.hasLeaf && out.item.SerialNumber != "" {
			if !seenSerial[out.item.SerialNumber] {
				seenSerial[out.item.SerialNumber] = true
				uniqueSerials = append(uniqueSerials, out.item.SerialNumber)
			}
			// Group by full SHA-256 fingerprint + serial so colliding serials from different CAs still show drift.
			groupKey := out.item.Fingerprint + "|" + out.item.SerialNumber
			shortFP := out.item.Fingerprint
			if len(shortFP) > 12 {
				shortFP = shortFP[:12]
			}
			label := out.row.Target
			if gIdx, exists := groupIdxByKey[groupKey]; exists {
				driftGroups[gIdx].Targets = append(driftGroups[gIdx].Targets, label)
			} else {
				newIdx := len(driftGroups)
				groupIdxByKey[groupKey] = newIdx
				driftGroups = append(driftGroups, ui.DriftGroup{
					Serial:      out.item.SerialNumber,
					ShortSHA256: shortFP,
					NotAfter:    out.item.NotAfter,
					Targets:     []string{label},
				})
				if earliestGroupIdx == -1 || out.leafNotAfter.Before(earliestExp) {
					earliestExp = out.leafNotAfter
					earliestGroupIdx = newIdx
				}
			}
		}
	}

	if len(driftGroups) > 1 && earliestGroupIdx >= 0 {
		driftGroups[earliestGroupIdx].IsEarliestExp = true
	}

	certDrift := len(driftGroups) > 1
	verdictDriftOnly := !certDrift && len(verdictSet) > 1
	driftDetected := certDrift || verdictDriftOnly

	if flagJSON {
		report := MultiTargetReport{
			Targets:        items,
			Total:          len(items),
			Passed:         passed,
			Warned:         warned,
			Failed:         failed,
			Errors:         connErrors,
			UniqueSerials:  uniqueSerials,
			DriftDetected:  driftDetected,
			ScanDurationMs: totalDuration.Milliseconds(),
			Timestamp:      time.Now(),
		}
		data, err := marshalReportJSON(report)
		if err != nil {
			return fmt.Errorf("failed to marshal JSON: %w", err)
		}
		fmt.Println(string(data))
	} else {
		fmt.Println(ui.RenderMultiTargetSummary(
			rows,
			passed, warned, failed, connErrors,
			driftGroups,
			driftDetected,
			verdictDriftOnly,
			totalDuration,
		))
	}

	if anyOperationalError {
		return newSilentExitError("one or more targets failed to connect")
	}
	if anyMinDaysTripped || (flagFail && anyStatusFail) {
		return newThresholdExitError("one or more targets failed threshold check")
	}
	return nil
}

func inspectOneBatchTarget(rawInput string) batchOutcome {
	start := time.Now()

	// Check whether this batch entry is a local PEM/DER file
	if filePath, isFile, fileErr := resolveLocalFileTarget(rawInput, ""); isFile {
		if fileErr != nil {
			return failedBatchOutcome(rawInput, rawInput, "local", fileErr, time.Since(start))
		}
		rep, minTripped, err := buildLocalFileReport(filePath)
		if err != nil {
			return failedBatchOutcome(rawInput, filepath.Base(filePath), "local", err, time.Since(start))
		}
		return reportToBatchOutcome(rawInput, filepath.Base(filePath), rep, minTripped)
	}

	ep, targetErr := resolveTargetEndpoint(rawInput, flagSNI, flagConnectTo)
	if targetErr != nil {
		return failedBatchOutcome(rawInput, rawInput, "", targetErr, time.Since(start))
	}

	displayTarget := net.JoinHostPort(ep.TargetHost, ep.TargetPort)
	rep, minTripped, err := buildLiveDiagnosticReport(ep)
	if err != nil {
		return failedBatchOutcome(rawInput, displayTarget, ep.TargetPort, err, time.Since(start))
	}
	return reportToBatchOutcome(rawInput, displayTarget, rep, minTripped)
}

func failedBatchOutcome(rawInput, displayTarget, port string, err error, dur time.Duration) batchOutcome {
	return batchOutcome{
		operationalFail: true,
		item: MultiTargetItem{
			Input:          rawInput,
			Host:           displayTarget,
			Port:           port,
			Reachable:      false,
			Error:          err.Error(),
			ScanDurationMs: dur.Milliseconds(),
		},
		row: ui.MultiTargetRow{
			Target:  displayTarget,
			IP:      "-",
			Proto:   "-",
			TLS:     "-",
			Status:  "[ERR]",
			Grade:   "error",
			Serial:  "-",
			Expires: "-",
			Notes:   err.Error(),
		},
	}
}

func reportToBatchOutcome(rawInput, displayTarget string, rep *analyzer.DiagnosticReport, minTripped bool) batchOutcome {
	st := rep.OverallStatus
	verdicts := rep.Verdicts

	var codes []string
	for _, w := range rep.Warnings {
		codes = append(codes, w.Code)
	}

	warningsOut := rep.Warnings
	if !flagExplain {
		stripped := make([]analyzer.Warning, len(warningsOut))
		for i, w := range warningsOut {
			stripped[i] = analyzer.Warning{
				Code:     w.Code,
				Severity: w.Severity,
				Title:    w.Title,
				Detail:   w.Detail,
			}
		}
		warningsOut = stripped
	}
	warningsOut = sanitizeWarnings(warningsOut)

	item := MultiTargetItem{
		Input:          rawInput,
		Host:           rep.Target.Host,
		Port:           rep.Target.Port,
		IP:             rep.Target.IP,
		SNI:            rep.Target.SNI,
		ConnectTo:      rep.Target.ConnectTo,
		File:           rep.Target.File,
		Protocol:       rep.Target.Protocol,
		TLSVersion:     rep.Handshake.TLSVersion,
		CipherSuite:    rep.Handshake.CipherSuite,
		ALPN:           rep.Handshake.ALPN,
		Reachable:      true,
		OverallStatus:  &st,
		Verdicts:       &verdicts,
		KeyMatch:       rep.KeyMatch,
		WarningCodes:   codes,
		Warnings:       warningsOut,
		ScanDurationMs: rep.ScanDuration.Milliseconds(),
	}

	statusLabel := "[PASS]"
	gradeLabel := "pass"
	switch st {
	case analyzer.MallCopCredentials:
		statusLabel = "[WARN]"
		gradeLabel = "warn"
	case analyzer.WrittenInCrayon:
		statusLabel = "[FAIL]"
		gradeLabel = "fail"
	}

	shortProto := shortProtocolName(rep.Target.ProbeType, rep.Target.Protocol)
	tlsLabel := rep.Handshake.TLSVersion
	if rep.Target.ProbeType == "file" {
		tlsLabel = "offline"
	}

	var (
		serialLabel = "-"
		expLabel    = "-"
		leafAfter   time.Time
		hasLeaf     bool
	)
	if leaf := analyzer.FindLeafAnalysis(rep.Chain); leaf != nil {
		hasLeaf = true
		leafAfter = leaf.NotAfter
		days := leaf.DaysRemaining
		item.Subject = leaf.Subject
		item.Issuer = leaf.Issuer
		item.SerialNumber = leaf.SerialNumber
		item.Fingerprint = leaf.Fingerprint
		item.NotAfter = leaf.NotAfter.UTC().Format("2006-01-02")
		item.DaysRemaining = &days

		serialLabel = leaf.SerialNumber
		switch {
		case leaf.IsExpired:
			expLabel = fmt.Sprintf("EXPIRED (%dd)", -leaf.DaysRemaining)
		case leaf.IsNotYetValid:
			expLabel = "NOT YET VALID"
		default:
			expLabel = fmt.Sprintf("%dd (%s)", leaf.DaysRemaining, item.NotAfter)
		}
	}

	note := buildBatchNote(rep, codes)

	return batchOutcome{
		item:           item,
		hasLeaf:        hasLeaf,
		leafNotAfter:   leafAfter,
		minDaysTripped: minTripped,
		row: ui.MultiTargetRow{
			Target:  displayTarget,
			IP:      rep.Target.IP,
			Proto:   shortProto,
			TLS:     tlsLabel,
			Status:  statusLabel,
			Grade:   gradeLabel,
			Serial:  serialLabel,
			Expires: expLabel,
			Notes:   note,
		},
	}
}

func shortProtocolName(probeType, full string) string {
	switch probeType {
	case "tls", "":
		return "TLS"
	case "smtp":
		return "SMTP"
	case "rdp":
		return "RDP"
	case "ldap":
		return "LDAP"
	case "ftp":
		return "FTP"
	case "pop3":
		return "POP3"
	case "imap":
		return "IMAP"
	case "mssql":
		return "MSSQL"
	case "mysql":
		return "MySQL"
	case "postgres":
		return "PgSQL"
	case "xmpp":
		return "XMPP"
	case "file":
		return "File"
	default:
		return full
	}
}

func buildBatchNote(rep *analyzer.DiagnosticReport, codes []string) string {
	var parts []string
	if rep.Handshake.ALPN != "" {
		parts = append(parts, "ALPN "+rep.Handshake.ALPN)
	}
	if rep.Handshake.ClientCertRequired {
		parts = append(parts, "mTLS required")
	} else if rep.Handshake.ClientCertRequested {
		parts = append(parts, "mTLS optional")
	}
	if len(codes) > 0 {
		parts = append(parts, codes[0])
		if len(codes) > 1 {
			parts = append(parts, fmt.Sprintf("+%d more", len(codes)-1))
		}
	}
	if len(parts) == 0 {
		return "OK"
	}
	return strings.Join(parts, ", ")
}
