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

func TestLegacySSLVersionAndProbeWarningsDualVerdictFail(t *testing.T) {
	for _, code := range []string{"SSL_V2", "SSL_V3", "PROBE_SSLV2", "PROBE_SSLV3"} {
		if BrowserSafeWarningCodes[code] {
			t.Errorf("%s must NOT be in BrowserSafeWarningCodes (both verdicts must be FAIL)", code)
		}
		if PublicCAOnlyWarningCodes[code] {
			t.Errorf("%s must NOT be in PublicCAOnlyWarningCodes", code)
		}
	}

	handshakeCases := []struct {
		version  string
		cipher   string
		wantCode string
		wantRFC  string
		wantCVE  string
	}{
		{
			version:  "SSLv2",
			cipher:   "SSL_CK_RC4_128_WITH_MD5",
			wantCode: "SSL_V2",
			wantRFC:  "RFC 6176",
			wantCVE:  "CVE-2016-0800",
		},
		{
			version:  "SSLv3",
			cipher:   "SSL_RSA_WITH_3DES_EDE_CBC_SHA",
			wantCode: "SSL_V3",
			wantRFC:  "RFC 7568",
			wantCVE:  "CVE-2014-3566",
		},
	}

	for _, tc := range handshakeCases {
		t.Run("handshake_"+tc.version, func(t *testing.T) {
			report := &analyzer.DiagnosticReport{
				Target: analyzer.TargetInfo{
					Host:      "legacy.example.com",
					Port:      "443",
					ProbeType: "tls",
				},
				Handshake: analyzer.HandshakeAnalysis{
					TLSVersion:   tc.version,
					CipherSuite:  tc.cipher,
					VersionGrade: analyzer.WrittenInCrayon,
					CipherGrade:  analyzer.WrittenInCrayon,
					OverallGrade: analyzer.WrittenInCrayon,
				},
				Chain: analyzer.ChainAnalysis{
					ChainLength:        2,
					ChainOrderCorrect:  true,
					TrustStoreVerified: true,
					OverallGrade:       analyzer.MainCharacterEnergy,
					Certificates: []analyzer.CertAnalysis{
						{
							Depth:          0,
							Role:           analyzer.RoleLeaf,
							CommonName:     "legacy.example.com",
							DaysRemaining:  90,
							ValidityDays:   90,
							ExpiryGrade:    analyzer.MainCharacterEnergy,
							SignatureGrade: analyzer.MainCharacterEnergy,
							KeyGrade:       analyzer.MainCharacterEnergy,
							HostnameMatch:  true,
							OverallGrade:   analyzer.MainCharacterEnergy,
						},
					},
				},
			}

			for _, internalCA := range []bool{false, true} {
				warnings := BuildWarnings(report, internalCA)
				warnings = SuppressPublicCAOnlyWarnings(warnings)

				var found *analyzer.Warning
				var foundCipherInsecure bool
				for i := range warnings {
					if warnings[i].Code == tc.wantCode {
						found = &warnings[i]
					}
					if warnings[i].Code == "CIPHER_INSECURE" {
						foundCipherInsecure = true
					}
				}
				if found == nil {
					t.Fatalf("internalCA=%v: expected %s warning, got %+v", internalCA, tc.wantCode, warnings)
				}
				if !foundCipherInsecure {
					t.Errorf("internalCA=%v: expected CIPHER_INSECURE alongside %s", internalCA, tc.wantCode)
				}
				if found.Severity != analyzer.WrittenInCrayon {
					t.Errorf("%s severity = %v, want WrittenInCrayon", tc.wantCode, found.Severity)
				}
				if found.Why == "" {
					t.Errorf("%s Why saying should not be empty", tc.wantCode)
				}
				for _, needle := range []string{tc.wantRFC, tc.wantCVE, "cryptographically broken", "unauthenticated cleartext SSL handshake"} {
					if !strings.Contains(found.Explain, needle) {
						t.Errorf("%s Explain missing %q: %q", tc.wantCode, needle, found.Explain)
					}
				}
				if !strings.Contains(found.Fix, "ssl_protocols TLSv1.2 TLSv1.3;") || !strings.Contains(found.Fix, "-SSLv2 -SSLv3") {
					t.Errorf("%s Fix missing nginx/Apache config snippet: %q", tc.wantCode, found.Fix)
				}
				if found.DocRef != "peep docs tls" {
					t.Errorf("%s DocRef = %q, want %q", tc.wantCode, found.DocRef, "peep docs tls")
				}

				// Even with MainCharacterEnergy baseGrade, warning alone must force FAIL on both verdicts.
				verdicts := EvaluateDualVerdict(analyzer.MainCharacterEnergy, warnings)
				if verdicts.BrowserVerdict != analyzer.WrittenInCrayon || verdicts.ServiceVerdict != analyzer.WrittenInCrayon {
					t.Fatalf("internalCA=%v: expected Browser=FAIL and Service=FAIL for %s, got %+v",
						internalCA, tc.wantCode, verdicts)
				}
				if len(verdicts.RootCauses) != 0 {
					t.Errorf("expected no verdict divergence for %s, got RootCauses=%v", tc.wantCode, verdicts.RootCauses)
				}
			}
		})
	}

	probeRes := analyzer.CipherEnumResult{
		TLSVersions: []analyzer.TLSVersionSupport{
			{Version: "SSLv2", VersionID: 0x0002, Supported: true, Grade: analyzer.WrittenInCrayon},
			{Version: "SSLv3", VersionID: 0x0300, Supported: true, Grade: analyzer.WrittenInCrayon},
			{Version: "TLSv1.0", VersionID: 0x0301, Supported: false, Grade: analyzer.WrittenInCrayon},
			{Version: "TLSv1.2", VersionID: 0x0303, Supported: true, Grade: analyzer.MainCharacterEnergy},
			{Version: "TLSv1.3", VersionID: 0x0304, Supported: true, Grade: analyzer.MainCharacterEnergy},
		},
	}

	probeWarnings := CheckTLSVersionProbeWarnings(probeRes)
	if len(probeWarnings) != 2 {
		t.Fatalf("expected 2 warnings (PROBE_SSLV2, PROBE_SSLV3), got %d: %+v", len(probeWarnings), probeWarnings)
	}

	probeByCode := make(map[string]analyzer.Warning, len(probeWarnings))
	for _, w := range probeWarnings {
		probeByCode[w.Code] = w
	}

	for _, want := range []struct {
		code  string
		title string
		rfc   string
		cve   string
	}{
		{"PROBE_SSLV2", "Server Supports SSL 2.0 (DROWN)", "RFC 6176", "CVE-2016-0800"},
		{"PROBE_SSLV3", "Server Supports SSL 3.0 (POODLE)", "RFC 7568", "CVE-2014-3566"},
	} {
		w, ok := probeByCode[want.code]
		if !ok {
			t.Fatalf("missing expected warning %s in %+v", want.code, probeWarnings)
		}
		if w.Severity != analyzer.WrittenInCrayon {
			t.Errorf("%s severity = %v, want WrittenInCrayon", want.code, w.Severity)
		}
		if w.Title != want.title {
			t.Errorf("%s Title = %q, want %q", want.code, w.Title, want.title)
		}
		if w.Why == "" {
			t.Errorf("%s Why saying should not be empty", want.code)
		}
		if !strings.Contains(w.Explain, want.rfc) || !strings.Contains(w.Explain, want.cve) {
			t.Errorf("%s Explain missing %s / %s: %q", want.code, want.rfc, want.cve, w.Explain)
		}
		if !strings.Contains(w.Fix, "ssl_protocols TLSv1.2 TLSv1.3;") || !strings.Contains(w.Fix, "SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1") {
			t.Errorf("%s Fix missing nginx/Apache directives: %q", want.code, w.Fix)
		}
		if w.DocRef != "peep docs tls" {
			t.Errorf("%s DocRef = %q, want %q", want.code, w.DocRef, "peep docs tls")
		}

		verdicts := EvaluateDualVerdict(analyzer.MainCharacterEnergy, []analyzer.Warning{w})
		if verdicts.BrowserVerdict != analyzer.WrittenInCrayon || verdicts.ServiceVerdict != analyzer.WrittenInCrayon {
			t.Errorf("%s dual verdicts = %+v, want both WrittenInCrayon (FAIL)", want.code, verdicts)
		}
	}
}
