package education

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thexsa/peep/internal/analyzer"
)

func TestMissingSANSayingsPool(t *testing.T) {
	if len(MissingSANSayings) < 25 {
		t.Fatalf("expected at least 25 sarcastic remarks in MissingSANSayings, got %d", len(MissingSANSayings))
	}

	seen := make(map[string]bool, len(MissingSANSayings))
	for i, s := range MissingSANSayings {
		if s == "" {
			t.Errorf("MissingSANSayings[%d] is empty", i)
		}
		if seen[s] {
			t.Errorf("duplicate remark in MissingSANSayings at index %d: %q", i, s)
		}
		seen[s] = true
	}

	// Verify random order / variety over repeated draws
	picked := make(map[string]bool)
	for i := 0; i < 100; i++ {
		picked[pick(MissingSANSayings)] = true
	}
	if len(picked) < 10 {
		t.Errorf("expected random variety across draws, only saw %d distinct remarks in 100 picks", len(picked))
	}
}

func TestMissingSANsWarnings_DeterministicAcrossFlags(t *testing.T) {
	sayingsSet := make(map[string]bool, len(MissingSANSayings))
	for _, s := range MissingSANSayings {
		sayingsSet[s] = true
	}

	for _, internalCA := range []bool{false, true} {
		report := &analyzer.DiagnosticReport{
			Handshake: analyzer.HandshakeAnalysis{
				TLSVersion:   "TLSv1.3",
				CipherSuite:  "TLS_AES_256_GCM_SHA384",
				CipherGrade:  analyzer.MainCharacterEnergy,
				VersionGrade: analyzer.MainCharacterEnergy,
				OverallGrade: analyzer.MainCharacterEnergy,
			},
			Chain: analyzer.ChainAnalysis{
				ChainLength:       2,
				ChainOrderCorrect: true,
				OverallGrade:      analyzer.WrittenInCrayon,
				Certificates: []analyzer.CertAnalysis{
					{
						Depth:          0,
						Role:           analyzer.RoleLeaf,
						CommonName:     "legacy.corp.local",
						DaysRemaining:  90,
						ValidityDays:   730, // > 398 days to test internalCA interaction
						ExpiryGrade:    analyzer.MainCharacterEnergy,
						SignatureGrade: analyzer.MainCharacterEnergy,
						KeyGrade:       analyzer.MainCharacterEnergy,
						HostnameMatch:  false,
						MissingSANs:    true,
						CNOnlyMatch:    true,
						OverallGrade:   analyzer.WrittenInCrayon,
					},
				},
			},
			InternalCAMode: internalCA,
		}

		warnings := BuildWarnings(report, internalCA)
		warnings = SuppressPublicCAOnlyWarnings(warnings)

		var foundMissingSAN, foundGenericMismatch bool
		for _, w := range warnings {
			if w.Code == "CERT_MISSING_SANS" {
				foundMissingSAN = true
				if w.Severity != analyzer.WrittenInCrayon {
					t.Errorf("CERT_MISSING_SANS severity = %v, want WrittenInCrayon", w.Severity)
				}
				if !sayingsSet[w.Why] {
					t.Errorf("CERT_MISSING_SANS Why %q did not come from MissingSANSayings", w.Why)
				}
			}
			if w.Code == "CERT_HOSTNAME_MISMATCH" {
				foundGenericMismatch = true
			}
		}

		if !foundMissingSAN {
			t.Fatalf("internalCA=%v: expected CERT_MISSING_SANS warning, got %+v", internalCA, warnings)
		}
		if foundGenericMismatch {
			t.Errorf("internalCA=%v: should not emit duplicate CERT_HOSTNAME_MISMATCH alongside CERT_MISSING_SANS", internalCA)
		}

		verdicts := EvaluateDualVerdict(report.Chain.OverallGrade, warnings)
		if verdicts.BrowserVerdict != analyzer.WrittenInCrayon {
			t.Errorf("internalCA=%v: BrowserVerdict = %v, want WrittenInCrayon", internalCA, verdicts.BrowserVerdict)
		}
		if verdicts.ServiceVerdict != analyzer.WrittenInCrayon {
			t.Errorf("internalCA=%v: ServiceVerdict = %v, want WrittenInCrayon", internalCA, verdicts.ServiceVerdict)
		}
	}
}

func TestCNOnlyWarning_WhenOtherSANsExist(t *testing.T) {
	report := &analyzer.DiagnosticReport{
		Handshake: analyzer.HandshakeAnalysis{
			TLSVersion:   "TLSv1.3",
			CipherGrade:  analyzer.MainCharacterEnergy,
			VersionGrade: analyzer.MainCharacterEnergy,
			OverallGrade: analyzer.MainCharacterEnergy,
		},
		Chain: analyzer.ChainAnalysis{
			ChainLength:       2,
			ChainOrderCorrect: true,
			OverallGrade:      analyzer.WrittenInCrayon,
			Certificates: []analyzer.CertAnalysis{
				{
					Depth:          0,
					Role:           analyzer.RoleLeaf,
					CommonName:     "api.example.com",
					DNSNames:       []string{"www.example.com"},
					DaysRemaining:  90,
					ValidityDays:   90,
					ExpiryGrade:    analyzer.MainCharacterEnergy,
					SignatureGrade: analyzer.MainCharacterEnergy,
					KeyGrade:       analyzer.MainCharacterEnergy,
					HostnameMatch:  false,
					MissingSANs:    false,
					CNOnlyMatch:    true,
					OverallGrade:   analyzer.WrittenInCrayon,
				},
			},
		},
	}

	warnings := BuildWarnings(report, false)
	var foundCNOnly bool
	for _, w := range warnings {
		if w.Code == "CERT_CN_ONLY" {
			foundCNOnly = true
			if w.Severity != analyzer.WrittenInCrayon {
				t.Errorf("CERT_CN_ONLY severity = %v, want WrittenInCrayon", w.Severity)
			}
		}
	}
	if !foundCNOnly {
		t.Fatalf("expected CERT_CN_ONLY warning, got %+v", warnings)
	}
}

func normalizeDocsJSONBytes(b []byte) []byte {
	return bytes.TrimSpace(bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n")))
}

func TestDocsJSONInSync(t *testing.T) {
	wantBytes, err := MarshalTopicsJSON()
	if err != nil {
		t.Fatalf("MarshalTopicsJSON error: %v", err)
	}

	docsPath := filepath.Join("..", "..", "docs.json")
	gotBytes, err := os.ReadFile(docsPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", docsPath, err)
	}

	var parsed []Topic
	if err := json.Unmarshal(gotBytes, &parsed); err != nil {
		t.Fatalf("docs.json is not valid JSON: %v", err)
	}
	if len(parsed) != len(GetTopics()) {
		t.Fatalf("docs.json topic count = %d, want %d", len(parsed), len(GetTopics()))
	}

	// Normalize CRLF -> LF so Git for Windows (core.autocrlf=true) checkouts compare cleanly.
	normGot := normalizeDocsJSONBytes(gotBytes)
	normWant := normalizeDocsJSONBytes(wantBytes)
	if !bytes.Equal(normGot, normWant) {
		t.Fatalf("docs.json is out of sync with internal/education/docs_content.go")
	}

	// Regression check: simulated Windows core.autocrlf=true CRLF checkout passes comparison.
	simulatedWindowsCRLF := bytes.ReplaceAll(wantBytes, []byte("\n"), []byte("\r\n"))
	if !bytes.Equal(normalizeDocsJSONBytes(simulatedWindowsCRLF), normWant) {
		t.Fatalf("CRLF-normalized docs.json failed sync comparison")
	}

	raw := string(normGot)
	for _, stale := range []string{"peep chain ", "or -vv "} {
		if strings.Contains(raw, stale) {
			t.Errorf("docs.json contains stale reference %q", stale)
		}
	}
}

func TestNotYetValidAndStaleOCSPAndNonHostSANWarnings(t *testing.T) {
	now := time.Now()
	staleRes := analyzer.OCSPResult{
		Status:       analyzer.OCSPGood,
		IsStale:      true,
		NextUpdate:   now.Add(-2 * time.Hour),
		ResponderURL: "http://ocsp.example.com",
	}
	report := &analyzer.DiagnosticReport{
		Handshake: analyzer.HandshakeAnalysis{
			TLSVersion:   "TLSv1.3",
			CipherGrade:  analyzer.MainCharacterEnergy,
			VersionGrade: analyzer.MainCharacterEnergy,
			OverallGrade: analyzer.MainCharacterEnergy,
		},
		Chain: analyzer.ChainAnalysis{
			ChainLength:       2,
			ChainOrderCorrect: true,
			OverallGrade:      analyzer.WrittenInCrayon,
			Certificates: []analyzer.CertAnalysis{
				{
					Depth:          0,
					Role:           analyzer.RoleLeaf,
					CommonName:     "workload.internal",
					NotBefore:      now.Add(48 * time.Hour),
					NotAfter:       now.Add(90 * 24 * time.Hour),
					IsNotYetValid:  true,
					MissingSANs:    true,
					HasNonHostSANs: true,
					URIs:           []string{"spiffe://corp.internal/ns/prod/sa/api"},
					OtherSANTypes:  []string{"otherName"},
					HostnameMatch:  false,
					ExpiryGrade:    analyzer.WrittenInCrayon,
					SignatureGrade: analyzer.MainCharacterEnergy,
					KeyGrade:       analyzer.MainCharacterEnergy,
					OverallGrade:   analyzer.WrittenInCrayon,
				},
			},
		},
	}

	warnings := append(BuildWarnings(report, false), CheckOCSPLiveWarnings(staleRes)...)
	codes := make(map[string]analyzer.Warning)
	for _, w := range warnings {
		codes[w.Code] = w
	}

	if _, ok := codes["CERT_NOT_YET_VALID"]; !ok {
		t.Errorf("expected CERT_NOT_YET_VALID warning, got %+v", warnings)
	}
	if _, ok := codes["OCSP_STALE"]; !ok {
		t.Errorf("expected OCSP_STALE warning for stale live OCSP response, got %+v", warnings)
	}
	if !BrowserSafeWarningCodes["OCSP_STALE"] {
		t.Errorf("expected OCSP_STALE to be in BrowserSafeWarningCodes")
	}
	missingW, ok := codes["CERT_MISSING_SANS"]
	if !ok {
		t.Fatalf("expected CERT_MISSING_SANS warning for URI/otherName-only SAN cert")
	}
	if !strings.Contains(missingW.Title, "DNS/IP") {
		t.Errorf("expected non-host SAN title to clarify missing DNS/IP SANs, got %q", missingW.Title)
	}
}

func TestChainWrongOrderDualVerdictAndCAFirstNuance(t *testing.T) {
	if BrowserSafeWarningCodes["CERT_VALIDITY_PERIOD"] || PublicCAOnlyWarningCodes["CERT_VALIDITY_PERIOD"] {
		t.Error("dead CERT_VALIDITY_PERIOD code should not appear in warning code maps")
	}

	// 1. [Leaf, Root, Intermediate]: leaf is at position 0 -> Browser PASS, Service FAIL, RootCauses=["CHAIN_WRONG_ORDER", ...]
	shuffledReport := &analyzer.DiagnosticReport{
		Target: analyzer.TargetInfo{ProbeType: "file"},
		Handshake: analyzer.HandshakeAnalysis{
			VersionGrade: analyzer.MainCharacterEnergy,
			CipherGrade:  analyzer.MainCharacterEnergy,
			OverallGrade: analyzer.MainCharacterEnergy,
		},
		Chain: analyzer.ChainAnalysis{
			ChainLength:        3,
			ChainOrderCorrect:  false,
			HasUnnecessaryRoot: true,
			TrustStoreVerified: true,
			OverallGrade:       analyzer.MainCharacterEnergy,
			Certificates: []analyzer.CertAnalysis{
				{Depth: 0, Role: analyzer.RoleLeaf, CommonName: "app.example.com", DaysRemaining: 90, ValidityDays: 90, HostnameMatch: true, OverallGrade: analyzer.MainCharacterEnergy},
				{Depth: 1, Role: analyzer.RoleRoot, CommonName: "Example Root CA", DaysRemaining: 3650, ValidityDays: 3650, HostnameMatch: true, IsCA: true, IsSelfSigned: true, OverallGrade: analyzer.MainCharacterEnergy},
				{Depth: 2, Role: analyzer.RoleIntermediate, CommonName: "Example Issuing CA", DaysRemaining: 365, ValidityDays: 365, HostnameMatch: true, IsCA: true, OverallGrade: analyzer.MainCharacterEnergy},
			},
		},
	}
	shuffledWarnings := BuildWarnings(shuffledReport, false)
	shuffledVerdicts := EvaluateDualVerdict(shuffledReport.Chain.OverallGrade, shuffledWarnings)
	if shuffledVerdicts.BrowserVerdict != analyzer.MainCharacterEnergy || shuffledVerdicts.ServiceVerdict != analyzer.WrittenInCrayon {
		t.Fatalf("expected Browser=PASS Service=FAIL on [Leaf, Root, Intermediate], got %+v", shuffledVerdicts)
	}
	foundRootCause := false
	for _, rc := range shuffledVerdicts.RootCauses {
		if rc == "CHAIN_WRONG_ORDER" {
			foundRootCause = true
		}
	}
	if !foundRootCause {
		t.Errorf("expected CHAIN_WRONG_ORDER in RootCauses, got %+v", shuffledVerdicts.RootCauses)
	}

	// 2. [Intermediate, Leaf] under -i: position 0 is a CA -> Browser FAIL, Service FAIL, warning notes CA at position 0
	reversedReport := &analyzer.DiagnosticReport{
		Target: analyzer.TargetInfo{ProbeType: "file"},
		Handshake: analyzer.HandshakeAnalysis{
			VersionGrade: analyzer.MainCharacterEnergy,
			CipherGrade:  analyzer.MainCharacterEnergy,
			OverallGrade: analyzer.MainCharacterEnergy,
		},
		Chain: analyzer.ChainAnalysis{
			ChainLength:       2,
			ChainOrderCorrect: false,
			OverallGrade:      analyzer.WrittenInCrayon,
			Certificates: []analyzer.CertAnalysis{
				{Depth: 0, Role: analyzer.RoleIntermediate, CommonName: "Example Issuing CA", DaysRemaining: 365, ValidityDays: 365, HostnameMatch: true, IsCA: true, OverallGrade: analyzer.MainCharacterEnergy},
				{Depth: 1, Role: analyzer.RoleLeaf, CommonName: "app.example.com", DaysRemaining: 90, ValidityDays: 90, HostnameMatch: true, OverallGrade: analyzer.MainCharacterEnergy},
			},
		},
	}
	revWarnings := BuildWarnings(reversedReport, false)
	revVerdicts := EvaluateDualVerdict(reversedReport.Chain.OverallGrade, revWarnings)
	if revVerdicts.BrowserVerdict != analyzer.WrittenInCrayon || revVerdicts.ServiceVerdict != analyzer.WrittenInCrayon {
		t.Fatalf("expected Browser=FAIL Service=FAIL on [Intermediate, Leaf], got %+v", revVerdicts)
	}
	var wrongOrder *analyzer.Warning
	for i := range revWarnings {
		if revWarnings[i].Code == "CHAIN_WRONG_ORDER" {
			wrongOrder = &revWarnings[i]
			break
		}
	}
	if wrongOrder == nil {
		t.Fatalf("expected CHAIN_WRONG_ORDER warning, got %+v", revWarnings)
	}
	if !strings.Contains(wrongOrder.Detail, "Position 0 is a CA") || !strings.Contains(strings.ToLower(wrongOrder.Detail), "browsers reject") {
		t.Errorf("expected CA-at-position-0 browser rejection detail, got Detail=%q Explain=%q", wrongOrder.Detail, wrongOrder.Explain)
	}
}
