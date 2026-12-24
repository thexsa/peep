package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/thexsa/peep/internal/analyzer"
)

func TestNoLeftPipeBorders(t *testing.T) {
	origPlain := PlainTextMode
	origTheme := Theme
	origCard := CardBorder
	origSection := SectionBorder
	origHeader := HeaderBorder
	defer func() {
		PlainTextMode = origPlain
		Theme = origTheme
		CardBorder = origCard
		SectionBorder = origSection
		HeaderBorder = origHeader
	}()

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	leaf := analyzer.CertAnalysis{
		Depth:         0,
		Role:          analyzer.RoleLeaf,
		Subject:       "CN=example.com",
		Issuer:        "CN=Example Issuing CA",
		CommonName:    "example.com",
		DNSNames:      []string{"example.com", "www.example.com"},
		NotBefore:     now.Add(-10 * 24 * time.Hour),
		NotAfter:      now.Add(80 * 24 * time.Hour),
		DaysRemaining: 80,
		SerialNumber:  "01AB",
		SignatureAlg:  "SHA256-RSA",
		KeyType:       "ECDSA",
		KeyBits:       256,
		Fingerprint:   "0123456789ABCDEF",
		HostnameMatch: true,
		OverallGrade:  analyzer.MainCharacterEnergy,
	}
	chain := analyzer.ChainAnalysis{
		Certificates:       []analyzer.CertAnalysis{leaf},
		ChainLength:        1,
		ChainOrderCorrect:  true,
		TrustStoreVerified: true,
		TrustedRootName:    "Example Root CA",
		OverallGrade:       analyzer.MainCharacterEnergy,
	}
	report := &analyzer.DiagnosticReport{
		Target: analyzer.TargetInfo{
			Host:     "example.com",
			Port:     "443",
			IP:       "192.0.2.10",
			Protocol: "Direct TLS",
		},
		Handshake: analyzer.HandshakeAnalysis{
			TLSVersion:   "TLSv1.3",
			VersionGrade: analyzer.MainCharacterEnergy,
			CipherSuite:  "TLS_AES_128_GCM_SHA256",
			CipherGrade:  analyzer.MainCharacterEnergy,
			ALPN:         "h2",
			OverallGrade: analyzer.MainCharacterEnergy,
		},
		Chain:         chain,
		OverallStatus: analyzer.MainCharacterEnergy,
		Verdicts: analyzer.DualVerdict{
			BrowserVerdict: analyzer.MainCharacterEnergy,
			ServiceVerdict: analyzer.MainCharacterEnergy,
		},
	}

	assertNoLeftPipes := func(t *testing.T, mode string) {
		t.Helper()
		samples := map[string]string{
			"RenderBanner":        RenderBanner("example.com", "443", "192.0.2.10", "Direct TLS"),
			"RenderSummaryHeader": RenderSummaryHeader("example.com", "443", "192.0.2.10", "Direct TLS", report),
			"RenderChainDiagram":  RenderChainDiagram(chain, 0),
			"RenderCertCard":      RenderCertCard(leaf),
			"RenderDualVerdict":   RenderDualVerdict(report.Verdicts),
			"RenderVersion":       RenderVersion("0.10.1", "homebrew", "darwin/arm64"),
		}
		for name, out := range samples {
			for i, line := range strings.Split(out, "\n") {
				clean := ansiEscapeRe.ReplaceAllString(line, "")
				trimmed := strings.TrimLeft(clean, " ")
				if strings.HasPrefix(trimmed, "┃") || strings.HasPrefix(trimmed, "│") || strings.HasPrefix(clean, "|  ") {
					t.Errorf("[%s] %s line %d still has a left pipe border: %q", mode, name, i+1, clean)
				}
				if clean == "  " {
					t.Errorf("[%s] %s line %d emitted trailing whitespace on blank line", mode, name, i+1)
				}
			}
		}
	}

	assertNoLeftPipes(t, "rich")
	EnablePlainText()
	assertNoLeftPipes(t, "plain-text")

	got := ApplyBorder([]string{"alpha", "", "beta"}, SectionBorder)
	if got != "  alpha\n\n  beta" {
		t.Errorf("ApplyBorder blank-line handling = %q, want %q", got, "  alpha\n\n  beta")
	}
}
