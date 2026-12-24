package certgen

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenConfig_DefaultsProfilesAndRoundTrip(t *testing.T) {
	dir := t.TempDir()

	t.Run("RenderSampleGenConfig YAML and JSON round-trip with RFC 2606 defaults", func(t *testing.T) {
		for _, format := range []string{"yaml", "json"} {
			raw, err := RenderSampleGenConfig(format)
			if err != nil {
				t.Fatalf("RenderSampleGenConfig(%s): %v", format, err)
			}
			// Strict 7-bit ASCII check
			for idx, r := range string(raw) {
				if r != '\n' && r != '\t' && (r < 0x20 || r > 0x7E) {
					t.Fatalf("sample %s contains non-ASCII rune U+%04X at %d", format, r, idx)
				}
			}

			ext := ".yaml"
			if format == "json" {
				ext = ".json"
			}
			p := filepath.Join(dir, "sample"+ext)
			if err := os.WriteFile(p, raw, 0o644); err != nil {
				t.Fatalf("WriteFile(%s): %v", p, err)
			}

			cfg, loadedPath, err := LoadGenConfig(p)
			if err != nil {
				t.Fatalf("LoadGenConfig(%s): %v", format, err)
			}
			if loadedPath != p {
				t.Errorf("loadedPath = %q, want %q", loadedPath, p)
			}
			if cfg.Version != CurrentGenConfigVersion {
				t.Errorf("version = %d, want %d", cfg.Version, CurrentGenConfigVersion)
			}
			if cfg.Default.Org != "Example Corp" ||
				cfg.Default.OU != "Platform Operations" ||
				cfg.Default.Country != "US" ||
				cfg.Default.State != "California" ||
				cfg.Default.Locality != "San Francisco" {
				t.Errorf("unexpected default subject: %+v", cfg.Default)
			}

			for _, team := range []string{"platform", "web", "app", "sre"} {
				prof, err := ResolveGenProfile(cfg, team)
				if err != nil {
					t.Errorf("ResolveGenProfile(%s, %s): %v", format, team, err)
					continue
				}
				if prof.Org != "Example Corp" || prof.OU == "" {
					t.Errorf("resolved %s profile missing merged Org/OU: %+v", team, prof)
				}
			}

			// Case-insensitive lookup on "WEB"
			webProf, err := ResolveGenProfile(cfg, "WEB")
			if err != nil {
				t.Fatalf("ResolveGenProfile(WEB): %v", err)
			}
			if webProf.OU != "Web Services" || webProf.ADCS == nil || !*webProf.ADCS {
				t.Errorf("unexpected case-insensitive WEB profile: %+v", webProf)
			}

			// SRE profile overrides alg to rsa-2048 while inheriting default C/ST/L/O
			sreProf, err := ResolveGenProfile(cfg, "SRE")
			if err != nil {
				t.Fatalf("ResolveGenProfile(SRE): %v", err)
			}
			if sreProf.OU != "Site Reliability" || sreProf.Alg != string(KeyAlgRSA2048) || sreProf.Org != "Example Corp" {
				t.Errorf("unexpected SRE profile: %+v", sreProf)
			}

			// Missing profile returns error listing available profiles
			_, missingErr := ResolveGenProfile(cfg, "nonexistent")
			if missingErr == nil {
				t.Fatal("expected error for missing profile")
			}
			for _, avail := range []string{"app", "platform", "sre", "web"} {
				if !strings.Contains(missingErr.Error(), avail) {
					t.Errorf("missing profile error %q should list %q", missingErr.Error(), avail)
				}
			}
		}

		if _, err := RenderSampleGenConfig("toml"); err == nil {
			t.Error("expected error for unsupported format 'toml'")
		}
	})

	t.Run("LoadGenConfig missing default vs missing explicit path", func(t *testing.T) {
		missingDefault := filepath.Join(dir, "does-not-exist.yaml")
		t.Setenv("PEEP_GEN_CONFIG", missingDefault)

		if got := DefaultGenConfigPath(); got != missingDefault {
			t.Fatalf("DefaultGenConfigPath() = %q, want %q", got, missingDefault)
		}

		cfg, loadedPath, err := LoadGenConfig("")
		if err != nil || cfg != nil || loadedPath != "" {
			t.Fatalf("missing default config should return (nil, \"\", nil), got (%+v, %q, %v)", cfg, loadedPath, err)
		}

		if _, _, err := LoadGenConfig(missingDefault); err == nil {
			t.Fatal("missing explicit --config path must return an error")
		}
	})

	t.Run("DefaultGenConfigPath falls back from gen.yaml to gen.json when only gen.json exists", func(t *testing.T) {
		fakeHome := t.TempDir()
		t.Setenv("PEEP_GEN_CONFIG", "")
		t.Setenv("HOME", fakeHome)
		t.Setenv("USERPROFILE", fakeHome)
		t.Setenv("APPDATA", filepath.Join(fakeHome, ".config"))

		first := DefaultGenConfigPath()
		if !strings.HasSuffix(first, string(filepath.Separator)+"gen.yaml") {
			t.Fatalf("expected default gen.yaml path, got %q", first)
		}

		jsonPath := strings.TrimSuffix(first, ".yaml") + ".json"
		if err := os.MkdirAll(filepath.Dir(jsonPath), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		sampleJSON, _ := RenderSampleGenConfig("json")
		if err := os.WriteFile(jsonPath, sampleJSON, 0o644); err != nil {
			t.Fatalf("WriteFile(gen.json): %v", err)
		}

		if fallback := DefaultGenConfigPath(); fallback != jsonPath {
			t.Fatalf("expected fallback to %q when only gen.json exists, got %q", jsonPath, fallback)
		}
	})
}

func TestFormatADCSAttributes(t *testing.T) {
	t.Run("empty SANSet returns empty string", func(t *testing.T) {
		if got := FormatADCSAttributes(SANSet{}); got != "" {
			t.Fatalf("FormatADCSAttributes(empty) = %q, want empty", got)
		}
	})

	t.Run("single wildcard DNS", func(t *testing.T) {
		sans, err := ClassifySANs([]string{"*.apps.example.com"})
		if err != nil {
			t.Fatalf("ClassifySANs: %v", err)
		}
		got := FormatADCSAttributes(sans)
		want := "san:dns=*.apps.example.com"
		if got != want {
			t.Fatalf("FormatADCSAttributes = %q, want %q", got, want)
		}
	})

	t.Run("multi-DNS + IPv4 + IPv6 + URI + email deduplicated in order", func(t *testing.T) {
		u, _ := url.Parse("spiffe://cluster.example.com/ns/web/sa/app")
		sans := SANSet{
			DNSNames:         []string{"*.apps.example.com", "apps.example.com", "apps.example.com"},
			IPAddresses:      []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::42")},
			IPAddressStrings: []string{"192.0.2.10", "198.51.100.7"},
			URIs:             []*url.URL{u},
			URIStrings:       []string{"spiffe://cluster.example.com/ns/web/sa/app", "https://api.example.com/id"},
			EmailAddresses:   []string{"ops@example.com", "ops@example.com"},
		}
		got := FormatADCSAttributes(sans)
		want := "san:dns=*.apps.example.com&dns=apps.example.com&ipaddress=192.0.2.10&ipaddress=2001:db8::42&ipaddress=198.51.100.7&url=spiffe://cluster.example.com/ns/web/sa/app&url=https://api.example.com/id&email=ops@example.com"
		if got != want {
			t.Fatalf("FormatADCSAttributes =\n  %q\nwant:\n  %q", got, want)
		}
	})

	t.Run("InspectCSR automatically populates ADCSAttributes", func(t *testing.T) {
		dir := t.TempDir()
		signer, _, err := GeneratePrivateKey(KeyAlgECDSAP256)
		if err != nil {
			t.Fatalf("GeneratePrivateKey: %v", err)
		}
		sans, err := ClassifySANs([]string{"*.apps.example.com", "apps.example.com", "192.0.2.10"})
		if err != nil {
			t.Fatalf("ClassifySANs: %v", err)
		}
		csrPEM, _, err := GenerateCSR(CSRRequest{
			Subject: SubjectSpec{Organization: "Example Corp"},
			SANs:    sans,
			Signer:  signer,
		})
		if err != nil {
			t.Fatalf("GenerateCSR: %v", err)
		}
		csrPath := filepath.Join(dir, "adcs.csr")
		if err := os.WriteFile(csrPath, csrPEM, 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		analysis, err := InspectCSR(csrPath, "", nil)
		if err != nil {
			t.Fatalf("InspectCSR: %v", err)
		}
		want := "san:dns=*.apps.example.com&dns=apps.example.com&ipaddress=192.0.2.10"
		if analysis.ADCSAttributes != want {
			t.Fatalf("CSRAnalysis.ADCSAttributes = %q, want %q", analysis.ADCSAttributes, want)
		}
	})

	t.Run("rejects and omits SANs containing AD CS delimiters or control chars", func(t *testing.T) {
		sans := SANSet{
			DNSNames: []string{
				"safe.example.com",
				"evil.example.com&dns=dc01.corp.example.com",
				"evil.example.com=bad",
				"evil.example.com\nCertificateTemplate:SubCA",
				"evil.example.com\rInjected",
				"evil.example.com\x00null",
				"evil.example.com\x1b[31mred",
			},
			EmailAddresses: []string{
				"good@example.com",
				"bad&email=admin@example.com",
			},
		}
		got := FormatADCSAttributes(sans)
		want := "san:dns=safe.example.com&email=good@example.com"
		if got != want {
			t.Fatalf("FormatADCSAttributes(unsafe) = %q, want %q", got, want)
		}

		// Craft an untrusted CSR directly via crypto/x509 containing an injected SAN
		// and verify InspectCSR omits it from ADCSAttributes and emits a warning.
		dir := t.TempDir()
		signer, _, err := GeneratePrivateKey(KeyAlgECDSAP256)
		if err != nil {
			t.Fatalf("GeneratePrivateKey: %v", err)
		}
		csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			DNSNames: []string{
				"safe.example.com",
				"inject.example.com&dns=dc01.example.com",
				"crlf.example.com\nCertificateTemplate:SubCA",
			},
		}, signer)
		if err != nil {
			t.Fatalf("CreateCertificateRequest: %v", err)
		}
		csrPath := filepath.Join(dir, "inject.csr")
		if err := os.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		analysis, err := InspectCSR(csrPath, "", nil)
		if err != nil {
			t.Fatalf("InspectCSR: %v", err)
		}
		if analysis.ADCSAttributes != "san:dns=safe.example.com" {
			t.Fatalf("ADCSAttributes = %q, want %q", analysis.ADCSAttributes, "san:dns=safe.example.com")
		}
		joinedWarnings := strings.Join(analysis.Warnings, "\n")
		if !strings.Contains(joinedWarnings, "Omitted 2 SAN") {
			t.Errorf("expected warning about omitted unsafe AD CS SANs, got: %v", analysis.Warnings)
		}
	})
}

func TestDetectKeyAlgorithm_AllSupportedAndWeakRSAUpgrade(t *testing.T) {
	for _, alg := range SupportedKeyAlgorithms() {
		t.Run(string(alg), func(t *testing.T) {
			signer, _, err := GeneratePrivateKey(alg)
			if err != nil {
				t.Fatalf("GeneratePrivateKey(%s): %v", alg, err)
			}
			got, note, err := DetectKeyAlgorithm(signer.Public())
			if err != nil {
				t.Fatalf("DetectKeyAlgorithm(%s): %v", alg, err)
			}
			if got != alg {
				t.Errorf("DetectKeyAlgorithm = %q, want %q", got, alg)
			}
			if note != "" {
				t.Errorf("unexpected upgrade note for supported algorithm %s: %q", alg, note)
			}
		})
	}

	t.Run("weak RSA 1024 upgrades cleanly to rsa-2048 with note", func(t *testing.T) {
		weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatalf("rsa.GenerateKey(1024): %v", err)
		}
		got, note, err := DetectKeyAlgorithm(&weakRSA.PublicKey)
		if err != nil {
			t.Fatalf("DetectKeyAlgorithm(rsa-1024): %v", err)
		}
		if got != KeyAlgRSA2048 {
			t.Fatalf("DetectKeyAlgorithm(rsa-1024) = %q, want %q", got, KeyAlgRSA2048)
		}
		if !strings.Contains(note, "1024") || !strings.Contains(note, "rsa-2048") {
			t.Errorf("expected weak RSA upgrade note, got %q", note)
		}
	})

	t.Run("weak ECDSA P-224 upgrades cleanly to ecdsa-p256 with note", func(t *testing.T) {
		weakEC, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
		if err != nil {
			t.Fatalf("ecdsa.GenerateKey(P224): %v", err)
		}
		got, note, err := DetectKeyAlgorithm(&weakEC.PublicKey)
		if err != nil {
			t.Fatalf("DetectKeyAlgorithm(p224): %v", err)
		}
		if got != KeyAlgECDSAP256 {
			t.Fatalf("DetectKeyAlgorithm(p224) = %q, want %q", got, KeyAlgECDSAP256)
		}
		if !strings.Contains(note, "P-224") || !strings.Contains(note, "ecdsa-p256") {
			t.Errorf("expected weak ECDSA upgrade note, got %q", note)
		}
	})

	t.Run("nil and unsupported public keys fail cleanly", func(t *testing.T) {
		if _, _, err := DetectKeyAlgorithm(nil); err == nil {
			t.Error("expected error for nil public key")
		}
		if _, _, err := DetectKeyAlgorithm("not-a-key"); err == nil {
			t.Error("expected error for unsupported public key type")
		}
	})
}

func buildIndefiniteLengthPKCS7BER(t *testing.T, certs []*x509.Certificate) []byte {
	t.Helper()
	// Emulates real Microsoft AD CS certnew.p7b BER indefinite-length encoding:
	//   30 80 (ContentInfo)
	//     OID signedData
	//     a0 80 ([0] EXPLICIT content)
	//       30 80 (SignedData)
	//         INTEGER 1
	//         SET {} (digestAlgorithms)
	//         30 80 (encapContentInfo)
	//           OID data
	//         00 00
	//         a0 80 ([0] IMPLICIT certificates)
	//           <cert1 DER> <cert2 DER> ...
	//         00 00
	//         SET {} (signerInfos)
	//       00 00
	//     00 00
	//   00 00
	oidSignedDataDER, err := asn1.Marshal(oidPKCS7SignedData)
	if err != nil {
		t.Fatalf("marshal signedData OID: %v", err)
	}
	oidDataDER, err := asn1.Marshal(oidPKCS7Data)
	if err != nil {
		t.Fatalf("marshal data OID: %v", err)
	}

	var buf bytes.Buffer
	buf.Write([]byte{0x30, 0x80})             // ContentInfo SEQUENCE (indefinite)
	buf.Write(oidSignedDataDER)               // contentType = signedData
	buf.Write([]byte{0xa0, 0x80})             // [0] EXPLICIT content (indefinite)
	buf.Write([]byte{0x30, 0x80})             // SignedData SEQUENCE (indefinite)
	buf.Write([]byte{0x02, 0x01, 0x01})       // version = 1
	buf.Write([]byte{0x31, 0x00})             // digestAlgorithms = SET {}
	buf.Write([]byte{0x30, 0x80})             // encapContentInfo SEQUENCE (indefinite)
	buf.Write(oidDataDER)                     // contentType = data
	buf.Write([]byte{0x00, 0x00})             // EOC encapContentInfo
	buf.Write([]byte{0xa0, 0x80})             // [0] IMPLICIT certificates (indefinite)
	for _, c := range certs {
		buf.Write(c.Raw)
	}
	buf.Write([]byte{0x00, 0x00})             // EOC certificates
	buf.Write([]byte{0x31, 0x00})             // signerInfos = SET {}
	buf.Write([]byte{0x00, 0x00})             // EOC SignedData
	buf.Write([]byte{0x00, 0x00})             // EOC [0] content
	buf.Write([]byte{0x00, 0x00})             // EOC ContentInfo
	return buf.Bytes()
}

func TestParsePKCS7Certificates_DER_PEM_BERIndefinite_AndCorrupted(t *testing.T) {
	// Build a genuine 3-tier Root -> Intermediate -> Leaf chain.
	rootKey, _, err := GeneratePrivateKey(KeyAlgECDSAP256)
	if err != nil {
		t.Fatalf("GeneratePrivateKey(root): %v", err)
	}
	rootCert, _, _, err := GenerateCA(CAConfig{
		Subject: SubjectSpec{CommonName: "Example Enterprise Root CA", Organization: "Example Corp"},
		Signer:  rootKey,
	})
	if err != nil {
		t.Fatalf("GenerateCA(root): %v", err)
	}

	interKey, _, err := GeneratePrivateKey(KeyAlgECDSAP256)
	if err != nil {
		t.Fatalf("GeneratePrivateKey(inter): %v", err)
	}
	interCert, _, _, err := GenerateCA(CAConfig{
		Subject:      SubjectSpec{CommonName: "Example Enterprise Issuing CA", Organization: "Example Corp"},
		Signer:       interKey,
		ParentCert:   rootCert,
		ParentSigner: rootKey,
	})
	if err != nil {
		t.Fatalf("GenerateCA(inter): %v", err)
	}

	leafKey, _, err := GeneratePrivateKey(KeyAlgECDSAP256)
	if err != nil {
		t.Fatalf("GeneratePrivateKey(leaf): %v", err)
	}
	sans, _ := ClassifySANs([]string{"app.corp.example.com"})
	leafCert, _, _, err := GenerateCASignedLeaf(CertConfig{
		Subject: SubjectSpec{CommonName: "app.corp.example.com", Organization: "Example Corp"},
		SANs:    sans,
		Profile: ProfileServer,
		Signer:  leafKey,
		Days:    90,
	}, interCert, interKey, []*x509.Certificate{rootCert})
	if err != nil {
		t.Fatalf("GenerateCASignedLeaf: %v", err)
	}

	chain := []*x509.Certificate{leafCert, interCert, rootCert}

	verifyParsed := func(t *testing.T, got []*x509.Certificate) {
		t.Helper()
		if len(got) != len(chain) {
			t.Fatalf("parsed %d certs, want %d", len(got), len(chain))
		}
		for i := range chain {
			if !got[i].Equal(chain[i]) {
				t.Errorf("cert[%d] CN=%q does not match expected CN=%q", i, got[i].Subject.CommonName, chain[i].Subject.CommonName)
			}
		}
	}

	derP7B, err := BuildPKCS7DER(chain)
	if err != nil {
		t.Fatalf("BuildPKCS7DER: %v", err)
	}

	t.Run("DER PKCS#7 bundle parses all 3 certs in order", func(t *testing.T) {
		got, err := ParsePKCS7Certificates(derP7B)
		if err != nil {
			t.Fatalf("ParsePKCS7Certificates(DER): %v", err)
		}
		verifyParsed(t, got)
	})

	t.Run("PEM PKCS7 and CMS blocks parse cleanly", func(t *testing.T) {
		for _, blockType := range []string{"PKCS7", "CMS"} {
			pemBytes := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: derP7B})
			got, err := ParsePKCS7Certificates(pemBytes)
			if err != nil {
				t.Fatalf("ParsePKCS7Certificates(PEM %s): %v", blockType, err)
			}
			verifyParsed(t, got)
		}
	})

	t.Run("BER indefinite-length AD CS .p7b (raw and PEM) parses cleanly", func(t *testing.T) {
		berP7B := buildIndefiniteLengthPKCS7BER(t, chain)

		gotRaw, err := ParsePKCS7Certificates(berP7B)
		if err != nil {
			t.Fatalf("ParsePKCS7Certificates(BER raw): %v", err)
		}
		verifyParsed(t, gotRaw)

		berPEM := pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: berP7B})
		gotPEM, err := ParsePKCS7Certificates(berPEM)
		if err != nil {
			t.Fatalf("ParsePKCS7Certificates(BER PEM): %v", err)
		}
		verifyParsed(t, gotPEM)
	})

	t.Run("corrupted, truncated, wrong-OID, and empty inputs are rejected", func(t *testing.T) {
		berP7B := buildIndefiniteLengthPKCS7BER(t, chain)
		wrongOID, _ := asn1.Marshal(pkcs7ContentInfo{
			ContentType: oidPKCS7Data,
		})

		cases := []struct {
			name string
			data []byte
		}{
			{"empty", nil},
			{"garbage", []byte("not a pkcs7 bundle")},
			{"truncated DER", derP7B[:len(derP7B)/2]},
			{"unterminated BER", berP7B[:len(berP7B)-4]},
			{"primitive indefinite length", []byte{0x04, 0x80, 0x01, 0x02, 0x00, 0x00}},
			{"wrong contentType OID", wrongOID},
			{"raw X.509 leaf DER (not PKCS#7)", leafCert.Raw},
			{"non-PKCS7 PEM", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafCert.Raw})},
		}
		for _, tc := range cases {
			if _, err := ParsePKCS7Certificates(tc.data); err == nil {
				t.Errorf("case %q: expected error, got nil", tc.name)
			}
		}
	})
}
