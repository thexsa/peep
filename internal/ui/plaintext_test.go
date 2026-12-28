package ui

import (
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/thexsa/peep/internal/analyzer"
	"github.com/thexsa/peep/internal/education"
)

func assertStrict7BitASCIIAndNoEmoji(t *testing.T, label, s string) {
	t.Helper()

	if strings.Contains(s, "\x1b") {
		t.Errorf("%s contains ANSI escape code in plain-text mode: %q", label, s)
	}

	for idx, r := range s {
		if r == '\n' || r == '\t' || (r >= 0x20 && r <= 0x7E) {
			continue
		}
		t.Errorf("%s contains non-7-bit-ASCII rune U+%04X (%q) at byte %d in plain-text mode",
			label, r, string(r), idx)
	}

	// Extra belt-and-suspenders check: no Unicode Symbol/Other/So/Variation-Selector runes
	for _, r := range s {
		if r > unicode.MaxASCII {
			t.Errorf("%s leaked non-ASCII rune U+%04X", label, r)
		}
	}
}

func TestPlainTextMappingsAndZeroEmojiHardRule(t *testing.T) {
	// Snapshot and restore package-level theme state so other tests in package ui are unaffected.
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

	EnablePlainText()

	t.Run("exact symbol and emoji mappings", func(t *testing.T) {
		cases := []struct {
			in   string
			want string
		}{
			{"🌐 Browser: Main Character Energy", "[Browser] Browser: Main Character Energy"},
			{"🤖 Service/API: Mall Cop Credentials", "[Service] Service/API: Mall Cop Credentials"},
			{"👉 CHAIN_WRONG_ORDER", "-> CHAIN_WRONG_ORDER"},
			{"✓ Full chain → out.pem", "[OK] Full chain -> out.pem"},
			{"✗ Failed — bad cert…", "[FAIL] Failed -- bad cert..."},
			{"📸 POLAROID SAVED 💪 🎉", "POLAROID SAVED"},
		}
		for _, tc := range cases {
			got := StripEmoji(tc.in)
			if got != tc.want {
				t.Errorf("StripEmoji(%q) = %q, want %q", tc.in, got, tc.want)
			}
			assertStrict7BitASCIIAndNoEmoji(t, tc.in, got)
		}
	})

	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	sampleLeaf := analyzer.CertAnalysis{
		Depth:         0,
		Role:          analyzer.RoleLeaf,
		Subject:       "CN=legacy.corp.local",
		Issuer:        "CN=Corp Issuing CA",
		CommonName:    "legacy.corp.local",
		Organization:  "Example Corp",
		NotBefore:     now.Add(-30 * 24 * time.Hour),
		NotAfter:      now.Add(60 * 24 * time.Hour),
		DaysRemaining: 60,
		SerialNumber:  "01:AB:CD:EF",
		SignatureAlg:  "SHA256-RSA",
		KeyType:       "RSA",
		KeyBits:       2048,
		Fingerprint:   "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
		MissingSANs:   true,
		CNOnlyMatch:   true,
		OverallGrade:  analyzer.WrittenInCrayon,
	}
	sampleChain := analyzer.ChainAnalysis{
		Certificates:                []analyzer.CertAnalysis{sampleLeaf},
		ChainLength:                 1,
		HasMissingIntermediate:      true,
		LeafOnlyMissingIntermediate: true,
		NoIssuingCAInResponse:       true,
		HasUnnecessaryRoot:          true,
		ChainOrderCorrect:           false,
		TrustStoreVerified:          false,
		VerificationError:           "x509: certificate signed by unknown authority",
		SystemCAStorePath:           "Windows Certificate Store (Cert:\\LocalMachine\\Root)",
		OverallGrade:                analyzer.WrittenInCrayon,
	}
	sampleWarnings := []analyzer.Warning{
		{
			Code:     "CERT_MISSING_SANS",
			Severity: analyzer.WrittenInCrayon,
			Title:    "Certificate Has NO Subject Alternative Names (SANs)",
			Detail:   "Leaf cert has zero DNS/IP SANs — relies on Common Name.",
			Why:      PickSass(education.MissingSANSayings),
			Explain:  "Modern browsers — Chrome, Edge, Firefox, Safari — require SANs.",
			Fix:      "Re-issue with subjectAltName = DNS:legacy.corp.local",
			DocRef:   "certs",
		},
	}

	divergentVerdict := analyzer.DualVerdict{
		BrowserVerdict: analyzer.MainCharacterEnergy,
		ServiceVerdict: analyzer.MallCopCredentials,
		RootCauses:     []string{"CHAIN_WRONG_ORDER", "OCSP_STAPLE_MISSING"},
	}
	unnecessaryRootVerdict := analyzer.DualVerdict{
		BrowserVerdict: analyzer.MainCharacterEnergy,
		ServiceVerdict: analyzer.MallCopCredentials,
		RootCauses:     []string{"CHAIN_UNNECESSARY_ROOT"},
	}
	matchingFailVerdict := analyzer.DualVerdict{
		BrowserVerdict: analyzer.WrittenInCrayon,
		ServiceVerdict: analyzer.WrittenInCrayon,
		RootCauses:     []string{"CERT_MISSING_SANS"},
	}

	report := &analyzer.DiagnosticReport{
		Target: analyzer.TargetInfo{
			Host:     "legacy.corp.local",
			Port:     "443",
			IP:       "10.0.0.15",
			Protocol: "TLS",
		},
		Handshake: analyzer.HandshakeAnalysis{
			TLSVersion:   "TLSv1.3",
			VersionGrade: analyzer.MainCharacterEnergy,
			CipherSuite:  "TLS_AES_256_GCM_SHA384",
			CipherGrade:  analyzer.MainCharacterEnergy,
			OverallGrade: analyzer.MainCharacterEnergy,
		},
		Chain:         sampleChain,
		Warnings:      sampleWarnings,
		Verdicts:      divergentVerdict,
		OverallStatus: divergentVerdict.ServiceVerdict,
	}

	outputs := map[string]string{
		"RenderBanner":                RenderBanner("legacy.corp.local", "443", "10.0.0.15", "TLS"),
		"RenderSummaryHeader_Diverge": RenderSummaryHeader("legacy.corp.local", "443", "10.0.0.15", "TLS", report),
		"RenderDualVerdict_Diverge":   RenderDualVerdict(divergentVerdict),
		"RenderDualVerdict_UnnecRoot": RenderDualVerdict(unnecessaryRootVerdict),
		"RenderDualVerdict_Match":     RenderDualVerdict(matchingFailVerdict),
		"RenderCertCard":              RenderCertCard(sampleLeaf),
		"RenderChainDiagram":          RenderChainDiagram(sampleChain, 2),
		"RenderHandshakeCard":         RenderHandshakeCard(report.Handshake),
		"RenderWarnings_Explain":      RenderWarnings(sampleWarnings, true),
		"RenderVersion":               RenderVersion("0.8.0", "github-release", "windows/arm64"),
		"RenderUpdateNotification":    RenderUpdateNotification("0.7.0", "0.8.0"),
		"RenderOCSPResult": RenderOCSPResult(analyzer.OCSPResult{
			Status:       analyzer.OCSPGood,
			ResponderURL: "http://ocsp.example.com",
			ThisUpdate:   now.Add(-time.Hour),
			NextUpdate:   now.Add(time.Hour),
		}),
		"RenderOCSPStapleResult": RenderOCSPStapleResult(analyzer.OCSPStapleResult{
			Present:       false,
			HasMustStaple: true,
		}),
		"RenderCRLResult_LDAP": RenderCRLResult(analyzer.CRLResult{
			Available:    true,
			IsLDAP:       true,
			LDAPEndpoint: "ldap:///CN=CorpCA,CN=AIA,DC=corp,DC=local?certificateRevocationList",
		}),
		"RenderCTLogResult": func() string {
			ctRes := analyzer.CTLogResult{Found: true}
			sctSlice := reflect.MakeSlice(reflect.TypeOf(ctRes.SCTs), 1, 1)
			sctSlice.Index(0).FieldByName("LogID").SetString("0123456789abcdef0123456789abcdef")
			sctSlice.Index(0).FieldByName("Timestamp").Set(reflect.ValueOf(now))
			reflect.ValueOf(&ctRes.SCTs).Elem().Set(sctSlice)
			return RenderCTLogResult(ctRes, false)
		}(),
		"RenderCAOriginEvidence": RenderCAOriginEvidence(analyzer.DetectCAOrigin(sampleChain, nil, false)),
		"RenderCipherEnum": RenderCipherEnum(analyzer.CipherEnumResult{
			TLSVersions: []analyzer.TLSVersionSupport{
				{Version: "SSLv2", Supported: false, Grade: analyzer.WrittenInCrayon},
				{Version: "SSLv3", Supported: true, Grade: analyzer.WrittenInCrayon},
				{Version: "TLSv1.0", Supported: true, Grade: analyzer.WrittenInCrayon},
				{Version: "TLSv1.3", Supported: true, Grade: analyzer.MainCharacterEnergy},
			},
			SupportedSuites: []analyzer.CipherSuiteInfo{
				{Name: "TLS_AES_256_GCM_SHA384", Version: "TLSv1.3", Grade: analyzer.MainCharacterEnergy},
				{Name: "TLS_RSA_WITH_RC4_128_SHA", Version: "SSLv3–TLSv1.2", Grade: analyzer.WrittenInCrayon},
				{Name: "SSL_CK_DES_192_EDE3_CBC_WITH_MD5", Version: "SSLv2", Grade: analyzer.WrittenInCrayon},
			},
		}),
		"RenderCipherEnum_SSLv2Supported_SSLv3NotSupported": RenderCipherEnum(analyzer.CipherEnumResult{
			TLSVersions: []analyzer.TLSVersionSupport{
				{Version: "SSLv2", Supported: true, Grade: analyzer.WrittenInCrayon},
				{Version: "SSLv3", Supported: false, Grade: analyzer.WrittenInCrayon},
			},
			SupportedSuites: []analyzer.CipherSuiteInfo{
				{Name: "SSL_CK_RC4_128_WITH_MD5", Version: "SSLv2", Grade: analyzer.WrittenInCrayon},
			},
		}),
	}

	for name, out := range outputs {
		assertStrict7BitASCIIAndNoEmoji(t, name, out)
	}

	// Verify divergent verdict explicitly contains ASCII tags [Browser], [Service], and ->
	divOut := outputs["RenderDualVerdict_Diverge"]
	for _, token := range []string{"[Browser]", "[Service]", "-> CHAIN_WRONG_ORDER"} {
		if !strings.Contains(divOut, token) {
			t.Errorf("RenderDualVerdict plain-text output missing %q:\n%s", token, divOut)
		}
	}

	// Verify built-in docs TableOfContents and every topic render cleanly to 7-bit ASCII
	assertStrict7BitASCIIAndNoEmoji(t, "docs.TableOfContents", StripEmoji(education.TableOfContents()))
	for _, topic := range education.GetTopics() {
		assertStrict7BitASCIIAndNoEmoji(t, "docs."+topic.Name, StripEmoji(topic.Content))
	}

	// Verify v0.9.0 UI renderers (ALPN, mTLS, KeyMatch, Local File, Multi-Target Drift) emit strict 7-bit ASCII
	v090Handshake := analyzer.HandshakeAnalysis{
		TLSVersion:          "TLSv1.3",
		VersionGrade:        analyzer.MainCharacterEnergy,
		CipherSuite:         "TLS_AES_256_GCM_SHA384",
		CipherGrade:         analyzer.MainCharacterEnergy,
		ALPN:                "h2",
		ClientCertRequested: true,
		ClientCertRequired:  true,
		AcceptableCAs:       []string{"CN=Corp Client Issuing CA,O=Example Corp"},
		OverallGrade:        analyzer.MainCharacterEnergy,
	}
	assertStrict7BitASCIIAndNoEmoji(t, "RenderHandshakeCard_v090_ALPN_mTLS", RenderHandshakeCard(v090Handshake))

	localReport := *report
	localReport.Target = analyzer.TargetInfo{
		Host:      "api.example.com",
		Port:      "local",
		IP:        "local file",
		Protocol:  "Local PEM File",
		ProbeType: "file",
		SNI:       "api.example.com",
		File:      "./fullchain.pem",
	}
	localReport.KeyMatch = &analyzer.KeyMatchResult{
		Checked: true,
		Matched: true,
		KeyType: "ECDSA (P-256)",
		Detail:  "Private key (ECDSA P-256) matches leaf certificate public key",
	}
	assertStrict7BitASCIIAndNoEmoji(t, "RenderSummaryHeader_v090_LocalFile_KeyMatch",
		RenderSummaryHeader("api.example.com", "local", "local file", "Local PEM File", &localReport))

	multiOut := RenderMultiTargetSummary(
		[]MultiTargetRow{
			{Target: "web1.example.com:443", IP: "192.0.2.10", Proto: "TLS", TLS: "TLSv1.3", Status: "[PASS]", Grade: "pass", Serial: "AA01", Expires: "90d (2027-03-23)", Notes: "ALPN h2"},
			{Target: "web2.example.com:443", IP: "192.0.2.11", Proto: "TLS", TLS: "TLSv1.3", Status: "[WARN]", Grade: "warn", Serial: "9900", Expires: "20d (2027-01-12)", Notes: "CERT_EXPIRING"},
		},
		1, 1, 0, 0,
		[]DriftGroup{
			{Serial: "AA01", ShortSHA256: "0123456789AB", NotAfter: "2027-03-23", Targets: []string{"web1.example.com:443"}},
			{Serial: "9900", ShortSHA256: "FEDCBA987654", NotAfter: "2027-01-12", Targets: []string{"web2.example.com:443"}, IsEarliestExp: true},
		},
		true,
		false,
		15*time.Millisecond,
	)
	assertStrict7BitASCIIAndNoEmoji(t, "RenderMultiTargetSummary_v090_Drift", multiOut)
}

func TestSanitizeUntrusted_TerminalInjectionAndUTF8Preservation(t *testing.T) {
	origPlain := PlainTextMode
	defer func() { PlainTextMode = origPlain }()

	PlainTextMode = false

	attacks := []struct {
		name     string
		input    string
		mustHave string
		forbid   []string
	}{
		{
			name:     "CSI color and cursor clear",
			input:    "CN=evil.test\x1b[2J\x1b[31mFAKE",
			mustHave: "CN=evil.testFAKE",
			forbid:   []string{"\x1b"},
		},
		{
			name:     "OSC 52 clipboard injection BEL and ST terminators",
			input:    "before\x1b]52;c;ZWNobyBwd25lZA==\x07mid\x1b]0;title\x1b\\after",
			mustHave: "beforemidafter",
			forbid:   []string{"\x1b", "ZWNobyBwd25lZA==", "title"},
		},
		{
			name:     "DCS, UTF-8 C1 CSI, raw 8-bit C1 bytes, and CR/LF controls",
			input:    "CN=host\x1bP1$r\x1b\\\r\nOVERWRITE\u0085\u009b31m\x85",
			mustHave: "CN=host  OVERWRITE  ",
			forbid:   []string{"\x1b", "\r", "\n", "\u0085", "\u009b", "\x85", "31m"},
		},
		{
			name:     "Valid UTF-8 DN preserved in rich mode",
			input:    "O=TÜV Rheinland, OU=Société, CN=株式会社テスト",
			mustHave: "O=TÜV Rheinland, OU=Société, CN=株式会社テスト",
			forbid:   []string{"\x1b"},
		},
	}

	for _, tc := range attacks {
		t.Run(tc.name, func(t *testing.T) {
			got := SanitizeUntrusted(tc.input)
			if got != tc.mustHave {
				t.Errorf("SanitizeUntrusted(%q) = %q, want %q", tc.input, got, tc.mustHave)
			}
			for _, bad := range tc.forbid {
				if strings.Contains(got, bad) {
					t.Errorf("SanitizeUntrusted(%q) leaked forbidden %q in %q", tc.input, bad, got)
				}
			}
		})
	}

	// In plain-text mode, SanitizeUntrusted + StripEmoji produces strict 7-bit ASCII.
	PlainTextMode = true
	gotASCII := SanitizeUntrusted("O=TÜV\x1b]52;c;abc\x07 — example")
	assertStrict7BitASCIIAndNoEmoji(t, "SanitizeUntrusted(PlainTextMode)", gotASCII)
}
