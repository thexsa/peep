package ui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/thexsa/peep/internal/analyzer"
)

func TestFormatChainExpiryThresholdsAndRenderChainDiagram(t *testing.T) {
	origPlain := PlainTextMode
	origTheme := Theme
	origCard := CardBorder
	origSection := SectionBorder
	origHeader := HeaderBorder
	origProfile := lipgloss.DefaultRenderer().ColorProfile()
	defer func() {
		PlainTextMode = origPlain
		Theme = origTheme
		CardBorder = origCard
		SectionBorder = origSection
		HeaderBorder = origHeader
		lipgloss.DefaultRenderer().SetColorProfile(origProfile)
	}()

	// Force TrueColor so SuccessStyle, WarningStyle, and ErrorStyle emit distinct ANSI codes
	// even when running tests without an attached TTY.
	PlainTextMode = false
	lipgloss.DefaultRenderer().SetColorProfile(termenv.TrueColor)
	Theme.SuccessStyle = lipgloss.NewStyle().Foreground(Theme.Success)
	Theme.WarningStyle = lipgloss.NewStyle().Foreground(Theme.Warning)
	Theme.ErrorStyle = lipgloss.NewStyle().Foreground(Theme.Error)

	// Sanity check that the three styles produce distinct outputs.
	if Theme.SuccessStyle.Render("x") == Theme.WarningStyle.Render("x") ||
		Theme.WarningStyle.Render("x") == Theme.ErrorStyle.Render("x") ||
		Theme.SuccessStyle.Render("x") == Theme.ErrorStyle.Render("x") {
		t.Fatalf("expected distinct ANSI renderings for Success/Warning/Error styles")
	}

	baseDate := time.Date(2027, 6, 15, 0, 0, 0, 0, time.UTC)
	dateLabel := baseDate.Format("Jan 02, 2006")

	makeCert := func(days int, expired, notYetValid bool) analyzer.CertAnalysis {
		return analyzer.CertAnalysis{
			Depth:         0,
			Role:          analyzer.RoleLeaf,
			CommonName:    "example.com",
			Subject:       "CN=example.com",
			DNSNames:      []string{"example.com"},
			HostnameMatch: true,
			NotBefore:     baseDate.Add(-90 * 24 * time.Hour),
			NotAfter:      baseDate,
			DaysRemaining: days,
			IsExpired:     expired,
			IsNotYetValid: notYetValid,
			KeyType:       "ECDSA P-256",
			SerialNumber:  "01AB",
			Fingerprint:   "DEADBEEF",
			OverallGrade:  analyzer.MainCharacterEnergy,
		}
	}

	t.Run("RenderChainDiagram expiry color alignment", func(t *testing.T) {
		cases := []struct {
			name      string
			days      int
			wantStyle lipgloss.Style
			badStyle1 lipgloss.Style
			badStyle2 lipgloss.Style
		}{
			{
				name:      "89 days renders with SuccessStyle (green)",
				days:      89,
				wantStyle: Theme.SuccessStyle,
				badStyle1: Theme.WarningStyle,
				badStyle2: Theme.ErrorStyle,
			},
			{
				name:      "31 days renders with SuccessStyle (green)",
				days:      31,
				wantStyle: Theme.SuccessStyle,
				badStyle1: Theme.WarningStyle,
				badStyle2: Theme.ErrorStyle,
			},
			{
				name:      "30 days renders with WarningStyle (yellow)",
				days:      30,
				wantStyle: Theme.WarningStyle,
				badStyle1: Theme.SuccessStyle,
				badStyle2: Theme.ErrorStyle,
			},
			{
				name:      "25 days renders with WarningStyle (yellow)",
				days:      25,
				wantStyle: Theme.WarningStyle,
				badStyle1: Theme.SuccessStyle,
				badStyle2: Theme.ErrorStyle,
			},
			{
				name:      "15 days renders with WarningStyle (yellow)",
				days:      15,
				wantStyle: Theme.WarningStyle,
				badStyle1: Theme.SuccessStyle,
				badStyle2: Theme.ErrorStyle,
			},
			{
				name:      "14 days renders with ErrorStyle (red)",
				days:      14,
				wantStyle: Theme.ErrorStyle,
				badStyle1: Theme.SuccessStyle,
				badStyle2: Theme.WarningStyle,
			},
			{
				name:      "10 days renders with ErrorStyle (red)",
				days:      10,
				wantStyle: Theme.ErrorStyle,
				badStyle1: Theme.SuccessStyle,
				badStyle2: Theme.WarningStyle,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cert := makeCert(tc.days, false, false)
				chain := analyzer.ChainAnalysis{
					Certificates:       []analyzer.CertAnalysis{cert},
					ChainLength:        1,
					ChainOrderCorrect:  true,
					TrustStoreVerified: true,
					OverallGrade:       analyzer.MainCharacterEnergy,
				}
				diagram := RenderChainDiagram(chain, 0)
				rawText := fmt.Sprintf("%d days (%s)", tc.days, dateLabel)

				wantRendered := tc.wantStyle.Render(rawText)
				if !strings.Contains(diagram, wantRendered) {
					t.Errorf("RenderChainDiagram(%d days) missing expected styled expiry %q in:\n%q",
						tc.days, wantRendered, diagram)
				}
				if strings.Contains(diagram, tc.badStyle1.Render(rawText)) {
					t.Errorf("RenderChainDiagram(%d days) unexpectedly used wrong style 1", tc.days)
				}
				if strings.Contains(diagram, tc.badStyle2.Render(rawText)) {
					t.Errorf("RenderChainDiagram(%d days) unexpectedly used wrong style 2", tc.days)
				}
			})
		}
	})

	t.Run("expired and not-yet-valid render with ErrorStyle", func(t *testing.T) {
		expiredCert := makeCert(-5, true, false)
		gotExp := formatChainExpiry(expiredCert)
		wantExp := Theme.ErrorStyle.Render("EXPIRED 5 days ago")
		if gotExp != wantExp {
			t.Errorf("formatChainExpiry(expired) = %q, want %q", gotExp, wantExp)
		}

		futureCert := makeCert(90, false, true)
		gotFuture := formatChainExpiry(futureCert)
		wantFuture := Theme.ErrorStyle.Render(fmt.Sprintf("NOT YET VALID (starts %s)", futureCert.NotBefore.Format("Jan 02, 2006")))
		if gotFuture != wantFuture {
			t.Errorf("formatChainExpiry(notYetValid) = %q, want %q", gotFuture, wantFuture)
		}
	})

	t.Run("reversed chain [Intermediate, Leaf] still renders leaf Missing-SAN callout", func(t *testing.T) {
		inter := analyzer.CertAnalysis{
			Depth:        0,
			Role:         analyzer.RoleIntermediate,
			CommonName:   "Example Intermediate CA",
			Subject:      "CN=Example Intermediate CA",
			IsCA:         true,
			MissingSANs:  false,
			NotBefore:    baseDate.Add(-365 * 24 * time.Hour),
			NotAfter:     baseDate.Add(365 * 24 * time.Hour),
			DaysRemaining: 365,
			KeyType:      "RSA 4096",
			SerialNumber: "00AA",
			Fingerprint:  "CAFEBABE",
			OverallGrade: analyzer.MainCharacterEnergy,
		}
		leafNoSAN := makeCert(60, false, false)
		leafNoSAN.Depth = 1
		leafNoSAN.DNSNames = nil
		leafNoSAN.MissingSANs = true
		leafNoSAN.CNOnlyMatch = true

		reversed := analyzer.ChainAnalysis{
			Certificates:      []analyzer.CertAnalysis{inter, leafNoSAN},
			ChainLength:       2,
			ChainOrderCorrect: false,
			OverallGrade:      analyzer.WrittenInCrayon,
		}
		diagram := RenderChainDiagram(reversed, 0)
		if !strings.Contains(diagram, "Leaf certificate has NO SANs (CN-only fallback)") {
			t.Errorf("expected Missing-SAN callout on reversed [Intermediate, Leaf] chain, got:\n%s", diagram)
		}
	})

	t.Run("RenderCRLResult and RenderCTLogResult sanitize untrusted TLSWarning and Error", func(t *testing.T) {
		crlOut := RenderCRLResult(analyzer.CRLResult{
			Available:   true,
			Fetched:     true,
			CRLEndpoint: "https://crl.example.com/ca.crl",
			TLSWarning:  "bad cert \x1b]0;pwned\x07warning",
		})
		if strings.Contains(crlOut, "\x1b]0;") || strings.Contains(crlOut, "\x07") {
			t.Errorf("RenderCRLResult failed to sanitize TLSWarning:\n%q", crlOut)
		}

		ctOut := RenderCTLogResult(analyzer.CTLogResult{
			Error: "malformed SCT \x1b[31mred\x1b[0m\x07payload",
		}, false)
		if strings.Contains(ctOut, "malformed SCT \x1b[31m") || strings.Contains(ctOut, "\x07") {
			t.Errorf("RenderCTLogResult failed to sanitize Error:\n%q", ctOut)
		}
	})
}
