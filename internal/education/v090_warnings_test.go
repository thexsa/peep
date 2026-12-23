package education

import (
	"strings"
	"testing"
	"time"

	"github.com/thexsa/peep/internal/analyzer"
)

func TestV090_AIADownloadHint_SanitizationAndChainEnrichment(t *testing.T) {
	t.Run("clean AIA URL produces curl + openssl DER-to-PEM command", func(t *testing.T) {
		hint := FormatAIADownloadHint("http://cacerts.example.com/ExampleIssuingCA.crt")
		for _, want := range []string{
			"curl -sL 'http://cacerts.example.com/ExampleIssuingCA.crt'",
			"openssl x509 -inform DER -outform PEM",
		} {
			if !strings.Contains(hint, want) {
				t.Errorf("FormatAIADownloadHint missing %q in %q", want, hint)
			}
		}
	})

	t.Run("malicious AIA URL neutralizes quotes, shell expansion, and ANSI escapes", func(t *testing.T) {
		evil := "http://evil.example.com/ca.crt';$(id);`whoami`\r\n\x1b]52;c;abc\x07"
		hint := FormatAIADownloadHint(evil)
		if hint == "" {
			t.Fatal("expected sanitized HTTP URL hint to be non-empty")
		}
		if strings.Count(hint, "'") != 2 {
			t.Errorf("expected exactly 2 wrapping single quotes in %q", hint)
		}
		for _, forbidden := range []string{"$(", "`", "\x1b", "\n", "\r", ";"} {
			if strings.Contains(hint, forbidden) {
				t.Errorf("FormatAIADownloadHint leaked %q in %q", forbidden, hint)
			}
		}

		// Non-HTTP schemes must be rejected completely
		for _, badScheme := range []string{"file:///etc/passwd", "javascript:alert(1)", "ldap://ad.corp/ca"} {
			if got := FormatAIADownloadHint(badScheme); got != "" {
				t.Errorf("expected non-HTTP AIA URL %q to be rejected, got %q", badScheme, got)
			}
		}
	})

	t.Run("CHAIN_LEAF_ONLY and CHAIN_MISSING_INTERMEDIATE Fix include AIA hint", func(t *testing.T) {
		report := &analyzer.DiagnosticReport{
			Target: analyzer.TargetInfo{ProbeType: "tls"},
			Handshake: analyzer.HandshakeAnalysis{
				TLSVersion:   "TLSv1.3",
				VersionGrade: analyzer.MainCharacterEnergy,
				CipherGrade:  analyzer.MainCharacterEnergy,
				OverallGrade: analyzer.MainCharacterEnergy,
			},
			Chain: analyzer.ChainAnalysis{
				ChainLength:                 1,
				ChainOrderCorrect:           true,
				HasMissingIntermediate:      true,
				LeafOnlyMissingIntermediate: true,
				OverallGrade:                analyzer.WrittenInCrayon,
				Certificates: []analyzer.CertAnalysis{{
					Depth:           0,
					Role:            analyzer.RoleLeaf,
					CommonName:      "api.example.com",
					HostnameMatch:   true,
					DaysRemaining:   90,
					ValidityDays:    90,
					IssuingCertURLs: []string{"http://aia.example.com/issuing.cer"},
					ExpiryGrade:     analyzer.MainCharacterEnergy,
					SignatureGrade:  analyzer.MainCharacterEnergy,
					KeyGrade:        analyzer.MainCharacterEnergy,
					OverallGrade:    analyzer.MainCharacterEnergy,
				}},
			},
		}

		warnings := BuildWarnings(report, false)
		found := false
		for _, w := range warnings {
			if w.Code == "CHAIN_LEAF_ONLY" || w.Code == "CHAIN_MISSING_INTERMEDIATE" {
				found = true
				if !strings.Contains(w.Fix, "curl -sL 'http://aia.example.com/issuing.cer'") {
					t.Errorf("expected %s Fix to include AIA download hint, got %q", w.Code, w.Fix)
				}
			}
		}
		if !found {
			t.Fatalf("expected missing-intermediate warning, got %+v", warnings)
		}
	})
}

func TestV090_KeyMismatch_MTLS_MinDays_AndZeroEmojiSayings(t *testing.T) {
	now := time.Now()

	// 1. Named 20-day leaf: BuildWarnings emits real CERT_EXPIRING, and ApplyMinDaysThreshold(..., 30)
	// replaces CERT_EXPIRING cleanly with a single CERT_EXPIRING_THRESHOLD (WrittenInCrayon).
	namedReport := &analyzer.DiagnosticReport{
		Target: analyzer.TargetInfo{ProbeType: "file"},
		Chain: analyzer.ChainAnalysis{
			ChainLength:        2,
			ChainOrderCorrect:  true,
			TrustStoreVerified: true,
			Certificates: []analyzer.CertAnalysis{
				{
					Depth:          0,
					Role:           analyzer.RoleLeaf,
					CommonName:     "api.example.com",
					DNSNames:       []string{"api.example.com"},
					NotBefore:      now.Add(-24 * time.Hour),
					NotAfter:       now.Add(20 * 24 * time.Hour),
					DaysRemaining:  20,
					ValidityDays:   90,
					HostnameMatch:  true,
					SignatureGrade: analyzer.MainCharacterEnergy,
					KeyGrade:       analyzer.MainCharacterEnergy,
				},
			},
		},
	}
	initial := BuildWarnings(namedReport, false)
	if len(initial) != 1 || initial[0].Code != "CERT_EXPIRING" {
		t.Fatalf("expected BuildWarnings to emit single CERT_EXPIRING, got %+v", initial)
	}
	updated, tripped := ApplyMinDaysThreshold(initial, namedReport.Chain, 30)
	if !tripped {
		t.Fatal("expected --min-days 30 to trip on 20-day leaf cert")
	}
	if len(updated) != 1 || updated[0].Code != "CERT_EXPIRING_THRESHOLD" || updated[0].Severity != analyzer.WrittenInCrayon {
		t.Fatalf("expected CERT_EXPIRING to be replaced by single CERT_EXPIRING_THRESHOLD, got %+v", updated)
	}

	// 2. SAN-only 20-day leaf (CommonName == "") + 25-day intermediate with --min-days 22:
	// Empty leaf prefix must replace ONLY the unprefixed leaf CERT_EXPIRING warning and
	// MUST NOT swallow the 25-day intermediate's "[Example Issuing CA] Certificate Expiring Soon" warning!
	sanOnlyReport := &analyzer.DiagnosticReport{
		Target: analyzer.TargetInfo{ProbeType: "file"},
		Chain: analyzer.ChainAnalysis{
			ChainLength:        2,
			ChainOrderCorrect:  true,
			TrustStoreVerified: true,
			Certificates: []analyzer.CertAnalysis{
				{
					Depth:          0,
					Role:           analyzer.RoleLeaf,
					CommonName:     "",
					DNSNames:       []string{"san-only.example.com"},
					NotBefore:      now.Add(-24 * time.Hour),
					NotAfter:       now.Add(20 * 24 * time.Hour),
					DaysRemaining:  20,
					ValidityDays:   90,
					HostnameMatch:  true,
					SignatureGrade: analyzer.MainCharacterEnergy,
					KeyGrade:       analyzer.MainCharacterEnergy,
				},
				{
					Depth:          1,
					Role:           analyzer.RoleIntermediate,
					CommonName:     "Example Issuing CA",
					NotBefore:      now.Add(-24 * time.Hour),
					NotAfter:       now.Add(25 * 24 * time.Hour),
					DaysRemaining:  25,
					ValidityDays:   365,
					HostnameMatch:  true,
					SignatureGrade: analyzer.MainCharacterEnergy,
					KeyGrade:       analyzer.MainCharacterEnergy,
				},
			},
		},
	}
	sanInitial := BuildWarnings(sanOnlyReport, false)
	sanUpdated, sanTripped := ApplyMinDaysThreshold(sanInitial, sanOnlyReport.Chain, 22)
	if !sanTripped {
		t.Fatal("expected --min-days 22 to trip on 20-day SAN-only leaf")
	}
	if len(sanUpdated) != 2 {
		t.Fatalf("expected 2 warnings (intermediate CERT_EXPIRING + leaf CERT_EXPIRING_THRESHOLD), got %+v", sanUpdated)
	}
	var sawInterExpiring, sawLeafThreshold bool
	for _, w := range sanUpdated {
		if w.Code == "CERT_EXPIRING" && strings.HasPrefix(w.Title, "[Example Issuing CA] ") {
			sawInterExpiring = true
		}
		if w.Code == "CERT_EXPIRING_THRESHOLD" && !strings.HasPrefix(w.Title, "[") {
			sawLeafThreshold = true
		}
	}
	if !sawInterExpiring || !sawLeafThreshold {
		t.Fatalf("expected preserved intermediate CERT_EXPIRING and unprefixed leaf CERT_EXPIRING_THRESHOLD, got %+v", sanUpdated)
	}

	// Key mismatch warning
	kmWarnings := CheckKeyMatchWarnings(&analyzer.KeyMatchResult{
		Checked: true,
		Matched: false,
		Detail:  "Private key (RSA 2048-bit) does NOT match leaf certificate public key (ECDSA P-256)",
	})
	if len(kmWarnings) != 1 || kmWarnings[0].Code != "CERT_KEY_MISMATCH" || kmWarnings[0].Severity != analyzer.WrittenInCrayon {
		t.Fatalf("unexpected CheckKeyMatchWarnings: %+v", kmWarnings)
	}

	// mTLS optional vs mandatory warnings
	optMTLS := CheckMTLSWarnings(analyzer.HandshakeAnalysis{
		ClientCertRequested: true,
		AcceptableCAs:       []string{"CN=Corp Client CA"},
	})
	if len(optMTLS) != 1 || optMTLS[0].Code != "MTLS_CLIENT_CERT_REQUESTED" || optMTLS[0].Severity != analyzer.MainCharacterEnergy {
		t.Fatalf("unexpected optional mTLS warning: %+v", optMTLS)
	}

	reqMTLS := CheckMTLSWarnings(analyzer.HandshakeAnalysis{
		ClientCertRequested: true,
		ClientCertRequired:  true,
		AcceptableCAs:       []string{"CN=Corp Client CA"},
	})
	if len(reqMTLS) != 1 || reqMTLS[0].Code != "MTLS_CLIENT_CERT_REQUIRED" || reqMTLS[0].Severity != analyzer.MallCopCredentials {
		t.Fatalf("unexpected mandatory mTLS warning: %+v", reqMTLS)
	}

	// Verify all v0.9.0 saying pools are strictly 7-bit printable ASCII (zero emojis!) with no duplicates
	pools := map[string][]string{
		"KeyMatchPassSayings":  KeyMatchPassSayings,
		"KeyMatchFailSayings":  KeyMatchFailSayings,
		"MTLSBouncerSayings":   MTLSBouncerSayings,
		"MinDaysSayings":       MinDaysSayings,
		"LocalFileSayings":     LocalFileSayings,
		"DriftDetectedSayings": DriftDetectedSayings,
		"DriftCleanSayings":    DriftCleanSayings,
	}
	for name, pool := range pools {
		if len(pool) < 6 {
			t.Errorf("%s should have at least 6 remarks, got %d", name, len(pool))
		}
		seen := make(map[string]bool)
		for idx, s := range pool {
			if s == "" || seen[s] {
				t.Errorf("%s[%d] empty or duplicate: %q", name, idx, s)
			}
			seen[s] = true
			for _, r := range s {
				if r < 0x20 || r > 0x7E {
					t.Errorf("%s[%d] contains non-ASCII or emoji rune U+%04X in %q", name, idx, r, s)
				}
			}
		}
	}
}
