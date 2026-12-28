package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/thexsa/peep/internal/analyzer"
	"github.com/thexsa/peep/internal/updater"
)

func buildTestChainWithDepth(t *testing.T, numIntermediates int, includeRoot bool) analyzer.ChainAnalysis {
	t.Helper()
	now := time.Now()

	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate(root): %v", err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)

	parentCert := rootCert
	parentKey := rootKey
	var interAnalyses []analyzer.CertAnalysis
	for i := 1; i <= numIntermediates; i++ {
		iKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		iTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(10 + i)),
			Subject:               pkix.Name{CommonName: "Test Intermediate CA " + string(rune('A'+i-1))},
			NotBefore:             now.Add(-24 * time.Hour),
			NotAfter:              now.Add(1825 * 24 * time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		iDER, err := x509.CreateCertificate(rand.Reader, iTmpl, parentCert, &iKey.PublicKey, parentKey)
		if err != nil {
			t.Fatalf("CreateCertificate(inter %d): %v", i, err)
		}
		iCert, _ := x509.ParseCertificate(iDER)
		interAnalyses = append(interAnalyses, analyzer.CertAnalysis{
			Role:       analyzer.RoleIntermediate,
			CommonName: iCert.Subject.CommonName,
			Subject:    iCert.Subject.String(),
			RawCert:    iCert,
		})
		parentCert = iCert
		parentKey = iKey
	}

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, parentCert, &leafKey.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("CreateCertificate(leaf): %v", err)
	}
	leafCert, _ := x509.ParseCertificate(leafDER)

	certs := []analyzer.CertAnalysis{
		{
			Role:       analyzer.RoleLeaf,
			CommonName: leafCert.Subject.CommonName,
			Subject:    leafCert.Subject.String(),
			RawCert:    leafCert,
		},
	}
	// Wire order: leaf -> closest issuing intermediate -> ... -> root
	for i := len(interAnalyses) - 1; i >= 0; i-- {
		certs = append(certs, interAnalyses[i])
	}
	if includeRoot {
		certs = append(certs, analyzer.CertAnalysis{
			Role:       analyzer.RoleRoot,
			CommonName: rootCert.Subject.CommonName,
			Subject:    rootCert.Subject.String(),
			RawCert:    rootCert,
		})
	}
	for i := range certs {
		certs[i].Depth = i
	}
	return analyzer.ChainAnalysis{
		Certificates: certs,
		ChainLength:  len(certs),
	}
}

func parsePEMCertsFromFile(t *testing.T, path string) []*x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", path, err)
	}
	var certs []*x509.Certificate
	for len(data) > 0 {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("ParseCertificate(%s): %v", path, err)
		}
		certs = append(certs, c)
	}
	return certs
}

func TestSaveCerts_SemanticSelectorsAndNumericBackcompat(t *testing.T) {
	defer resetV090TestFlags()
	flagJSON = false

	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	tmpDir := t.TempDir()
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	defer func() { _ = os.Chdir(origDir) }()

	fullChain3 := buildTestChainWithDepth(t, 1, true)
	chain2NoRoot := buildTestChainWithDepth(t, 1, false)
	chain2Inters := buildTestChainWithDepth(t, 2, true)
	leafOnly := buildTestChainWithDepth(t, 0, false)

	t.Run("l and leaf save <host>_leaf.pem with clean heading and no emojis", func(t *testing.T) {
		for _, sel := range []string{"l", "leaf", "LEAF"} {
			out, err := captureStdoutRun(t, func() error {
				return saveCerts(fullChain3, "example.com", sel)
			})
			if err != nil {
				t.Fatalf("saveCerts(%q) error: %v", sel, err)
			}
			certs := parsePEMCertsFromFile(t, filepath.Join(tmpDir, "example.com_leaf.pem"))
			if len(certs) != 1 || certs[0].Subject.CommonName != "example.com" {
				t.Fatalf("saveCerts(%q) saved unexpected certs: %+v", sel, certs)
			}
			if !strings.Contains(out, "CERTIFICATES SAVED") || !strings.Contains(out, "[OK]") || !strings.Contains(out, "->") {
				t.Errorf("saveCerts(%q) output missing clean markers:\n%s", sel, out)
			}
			if strings.Contains(out, "POLAROID") || strings.Contains(out, "📸") || strings.Contains(out, "✓") {
				t.Errorf("saveCerts(%q) output still contains legacy emoji/POLAROID:\n%s", sel, out)
			}
		}
	})

	t.Run("i and intermediate save <host>_intermediate.pem (1 or 2 intermediates) and error on 0", func(t *testing.T) {
		for _, sel := range []string{"i", "intermediate", "INTERMEDIATE"} {
			if _, err := captureStdoutRun(t, func() error {
				return saveCerts(chain2Inters, "multi.example.com", sel)
			}); err != nil {
				t.Fatalf("saveCerts(%q) error: %v", sel, err)
			}
			certs := parsePEMCertsFromFile(t, filepath.Join(tmpDir, "multi.example.com_intermediate.pem"))
			if len(certs) != 2 {
				t.Fatalf("saveCerts(%q) saved %d intermediates, want 2", sel, len(certs))
			}
			if certs[0].Subject.CommonName != "Test Intermediate CA B" || certs[1].Subject.CommonName != "Test Intermediate CA A" {
				t.Fatalf("intermediates out of order: [%s, %s]", certs[0].Subject.CommonName, certs[1].Subject.CommonName)
			}
		}

		if err := saveCerts(leafOnly, "leafonly.example.com", "i"); err == nil {
			t.Fatalf("expected error saving intermediate from leaf-only chain")
		}
	})

	t.Run("r and root save <host>_root.pem when present and return helpful error when absent", func(t *testing.T) {
		for _, sel := range []string{"r", "root", "ROOT"} {
			if _, err := captureStdoutRun(t, func() error {
				return saveCerts(fullChain3, "withroot.example.com", sel)
			}); err != nil {
				t.Fatalf("saveCerts(%q) error: %v", sel, err)
			}
			certs := parsePEMCertsFromFile(t, filepath.Join(tmpDir, "withroot.example.com_root.pem"))
			if len(certs) != 1 || certs[0].Subject.CommonName != "Test Root CA" {
				t.Fatalf("saveCerts(%q) saved unexpected root certs: %+v", sel, certs)
			}
		}

		err := saveCerts(chain2NoRoot, "noroot.example.com", "r")
		if err == nil {
			t.Fatalf("expected error saving root when server omitted root cert")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "no root") {
			t.Errorf("expected helpful 'no root' error message, got: %v", err)
		}
	})

	t.Run("c, chain, all, and empty save <host>_fullchain.pem", func(t *testing.T) {
		for _, sel := range []string{"", "c", "chain", "CHAIN", "all", "ALL"} {
			if _, err := captureStdoutRun(t, func() error {
				return saveCerts(fullChain3, "chain.example.com", sel)
			}); err != nil {
				t.Fatalf("saveCerts(%q) error: %v", sel, err)
			}
			certs := parsePEMCertsFromFile(t, filepath.Join(tmpDir, "chain.example.com_fullchain.pem"))
			if len(certs) != 3 {
				t.Fatalf("saveCerts(%q) saved %d certs, want 3", sel, len(certs))
			}
		}
	})

	t.Run("numeric indices preserve <host>_<idx>_<role>.pem backwards compatibility", func(t *testing.T) {
		if _, err := captureStdoutRun(t, func() error {
			return saveCerts(fullChain3, "num.example.com", "0")
		}); err != nil {
			t.Fatalf("saveCerts(\"0\") error: %v", err)
		}
		certs0 := parsePEMCertsFromFile(t, filepath.Join(tmpDir, "num.example.com_0_leaf.pem"))
		if len(certs0) != 1 || certs0[0].Subject.CommonName != "example.com" {
			t.Fatalf("saveCerts(\"0\") unexpected certs: %+v", certs0)
		}

		if _, err := captureStdoutRun(t, func() error {
			return saveCerts(fullChain3, "num.example.com", "1")
		}); err != nil {
			t.Fatalf("saveCerts(\"1\") error: %v", err)
		}
		certs1 := parsePEMCertsFromFile(t, filepath.Join(tmpDir, "num.example.com_1_issuing_ca.pem"))
		if len(certs1) != 1 || certs1[0].Subject.CommonName != "Test Intermediate CA A" {
			t.Fatalf("saveCerts(\"1\") unexpected certs: %+v", certs1)
		}

		if _, err := captureStdoutRun(t, func() error {
			return saveCerts(fullChain3, "num.example.com", "2")
		}); err != nil {
			t.Fatalf("saveCerts(\"2\") error: %v", err)
		}
		certs2 := parsePEMCertsFromFile(t, filepath.Join(tmpDir, "num.example.com_2_root_ca.pem"))
		if len(certs2) != 1 || certs2[0].Subject.CommonName != "Test Root CA" {
			t.Fatalf("saveCerts(\"2\") unexpected certs: %+v", certs2)
		}

		if err := saveCerts(fullChain3, "num.example.com", "99"); err == nil {
			t.Errorf("expected out-of-range index error for 99")
		}
		if err := saveCerts(fullChain3, "num.example.com", "bogus"); err == nil {
			t.Errorf("expected error for invalid selector \"bogus\"")
		}
	})
}

func TestRewriteSaveArgs_AllSelectorsAndHostnamePreservation(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{[]string{"peep", "-s", "l", "example.com"}, []string{"peep", "-s=l", "example.com"}},
		{[]string{"peep", "--save", "l", "example.com"}, []string{"peep", "--save=l", "example.com"}},
		{[]string{"peep", "-s=l", "example.com"}, []string{"peep", "-s=l", "example.com"}},
		{[]string{"peep", "--save=l", "example.com"}, []string{"peep", "--save=l", "example.com"}},
		{[]string{"peep", "-s", "leaf", "example.com"}, []string{"peep", "-s=leaf", "example.com"}},
		{[]string{"peep", "-s", "i", "example.com"}, []string{"peep", "-s=i", "example.com"}},
		{[]string{"peep", "--save", "intermediate", "example.com"}, []string{"peep", "--save=intermediate", "example.com"}},
		{[]string{"peep", "-s", "r", "example.com"}, []string{"peep", "-s=r", "example.com"}},
		{[]string{"peep", "--save", "root", "example.com"}, []string{"peep", "--save=root", "example.com"}},
		{[]string{"peep", "-s", "c", "example.com"}, []string{"peep", "-s=c", "example.com"}},
		{[]string{"peep", "--save", "chain", "example.com"}, []string{"peep", "--save=chain", "example.com"}},
		{[]string{"peep", "-s", "all", "example.com"}, []string{"peep", "-s=all", "example.com"}},
		{[]string{"peep", "-s", "0", "example.com"}, []string{"peep", "-s=0", "example.com"}},
		{[]string{"peep", "--polaroid", "leaf", "example.com"}, []string{"peep", "--polaroid=leaf", "example.com"}},
		// Bare -s / --save before a hostname MUST NOT consume the hostname!
		{[]string{"peep", "-s", "example.com"}, []string{"peep", "-s", "example.com"}},
		{[]string{"peep", "--save", "example.com"}, []string{"peep", "--save", "example.com"}},
		{[]string{"peep", "-s", "-d", "example.com"}, []string{"peep", "-s", "-d", "example.com"}},
		{[]string{"peep", "example.com", "-s"}, []string{"peep", "example.com", "-s"}},
		// Other value flags consuming "-s" and "--" terminator are respected
		{[]string{"peep", "docs", "--search", "-s", "l"}, []string{"peep", "docs", "--search", "-s", "l"}},
		{[]string{"peep", "--", "-s", "l"}, []string{"peep", "--", "-s", "l"}},
		// Combined short flags ending in 's' (excluding 'c')
		{[]string{"peep", "-es", "l", "example.com"}, []string{"peep", "-es=l", "example.com"}},
		{[]string{"peep", "-jeds", "0", "example.com"}, []string{"peep", "-jeds=0", "example.com"}},
		{[]string{"peep", "-es", "example.com"}, []string{"peep", "-es", "example.com"}},
		{[]string{"peep", "-cs", "l", "example.com"}, []string{"peep", "-cs", "l", "example.com"}},
		// Combined root value flags consume their argument without misdetecting subcommands
		{[]string{"peep", "-ef", "acme", "-s", "l"}, []string{"peep", "-ef", "acme", "-s=l"}},
		{[]string{"peep", "-ef", "l"}, []string{"peep", "-ef", "l"}},
		// scan subcommand supports -s/--save, while non-scan subcommands return rawArgs untouched
		{[]string{"peep", "scan", "-s", "l", "example.com"}, []string{"peep", "scan", "-s=l", "example.com"}},
		{[]string{"peep", "-e", "scan", "-es", "leaf", "example.com"}, []string{"peep", "-e", "scan", "-es=leaf", "example.com"}},
		{[]string{"peep", "acme", "-c", "l"}, []string{"peep", "acme", "-c", "l"}},
		{[]string{"peep", "acme", "issue", "-s", "l", "example.com"}, []string{"peep", "acme", "issue", "-s", "l", "example.com"}},
		{[]string{"peep", "-j", "gen", "csr", "-s", "l"}, []string{"peep", "-j", "gen", "csr", "-s", "l"}},
		{[]string{"peep", "portscan", "-s", "l", "example.com"}, []string{"peep", "portscan", "-s", "l", "example.com"}},
	}

	for _, tc := range cases {
		if got := rewriteSaveArgs(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("rewriteSaveArgs(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestHelpCleanliness_Placeholders_AndHiddenEasterEggAliases(t *testing.T) {
	defer resetV090TestFlags()

	var helpBuf bytes.Buffer
	origOut := rootCmd.OutOrStdout()
	rootCmd.SetOut(&helpBuf)
	defer rootCmd.SetOut(origOut)

	if err := rootCmd.Help(); err != nil {
		t.Fatalf("rootCmd.Help(): %v", err)
	}
	helpText := helpBuf.String()

	// 1. Default --help must contain zero alias hints, zero hidden flags, and zero emojis
	for _, forbidden := range []string{
		"(alias:",
		"--whytho",
		"--blindfold",
		"--shades",
		"--stare",
		"--polaroid",
		"--blink",
		"--show-me",
		"-r, --raw",
		"-f, --file",
		"📸", "💡", "✅", "❌", "⚠",
	} {
		if strings.Contains(helpText, forbidden) {
			t.Errorf("default --help unexpectedly contains %q:\n%s", forbidden, helpText)
		}
	}

	// 2. Default --help must show clean type placeholders and manual pointer
	for _, required := range []string{
		"--ca-bundle path",
		"--connect-to addr",
		"--sni host",
		"-k, --key path",
		"-P, --proto name",
		"-t, --timeout sec",
		"--min-days N",
		"--targets path",
		"-s, --save l|i|r|c",
		"Plain 7-bit ASCII output (no ANSI color or box-drawing)",
		"Show raw X.509 fields and PEM blocks (and include PEM in JSON)",
		"Run 'man peep' (or 'peep man') for the complete manual, or 'peep --examples' for jq recipes.",
	} {
		if !strings.Contains(helpText, required) {
			t.Errorf("default --help missing expected text %q:\n%s", required, helpText)
		}
	}

	// 3. All 7 Easter-egg aliases + raw + file remain registered, hidden, and parseable
	pflags := rootCmd.PersistentFlags()
	for _, hiddenName := range []string{
		"whytho", "blindfold", "shades", "stare", "polaroid", "blink", "show-me", "raw", "file",
	} {
		f := pflags.Lookup(hiddenName)
		if f == nil {
			t.Fatalf("hidden flag --%s is not registered", hiddenName)
		}
		if !f.Hidden {
			t.Errorf("flag --%s should be marked Hidden", hiddenName)
		}
	}

	// Confirm NoOptDefVal for --save and --polaroid is "c"
	if got := pflags.Lookup("save").NoOptDefVal; got != "c" {
		t.Errorf("--save NoOptDefVal = %q, want \"c\"", got)
	}
	if got := pflags.Lookup("polaroid").NoOptDefVal; got != "c" {
		t.Errorf("--polaroid NoOptDefVal = %q, want \"c\"", got)
	}

	// Verify Easter-egg flags actually bind their underlying variables when parsed
	resetV090TestFlags()
	flagSave = ""
	flagTimeout = 5
	flagExamples = false
	flagRaw = false
	if err := rootCmd.ParseFlags([]string{
		"--whytho", "--blindfold", "--shades", "--stare",
		"--polaroid=l", "--blink", "9", "--show-me", "-r", "-f", "./cert.pem",
	}); err != nil {
		t.Fatalf("ParseFlags(easter-eggs) failed: %v", err)
	}
	if !flagExplain || !flagInsecure || !flagPlainText || !flagVerbose || !flagExamples || !flagRaw {
		t.Errorf("expected all boolean Easter-egg/hidden flags to parse true: explain=%v insecure=%v plain=%v verbose=%v examples=%v raw=%v",
			flagExplain, flagInsecure, flagPlainText, flagVerbose, flagExamples, flagRaw)
	}
	if flagSave != "l" || flagTimeout != 9 || flagFile != "./cert.pem" {
		t.Errorf("expected value Easter-egg/hidden flags to parse: save=%q timeout=%d file=%q",
			flagSave, flagTimeout, flagFile)
	}

	// Reset flag state cleanly after ParseFlags test
	_ = rootCmd.ParseFlags([]string{})
	flagSave = ""
	flagTimeout = 5
	flagExamples = false
	flagRaw = false

	// Verify bare `-s example.com` defaults flagSave to "c" without consuming hostname
	rewritten := rewriteSaveArgs([]string{"peep", "-s", "example.com"})
	if err := rootCmd.ParseFlags(rewritten[1:]); err != nil {
		t.Fatalf("ParseFlags(-s example.com) failed: %v", err)
	}
	if flagSave != "c" {
		t.Errorf("bare -s example.com parsed flagSave = %q, want \"c\"", flagSave)
	}
	posArgs := rootCmd.Flags().Args()
	if len(posArgs) != 1 || posArgs[0] != "example.com" {
		t.Errorf("bare -s example.com positional args = %v, want [example.com]", posArgs)
	}

	// Restore clean flag defaults for subsequent tests
	_ = pflags.Set("save", "")
	pflags.Lookup("save").Changed = false
	pflags.Lookup("polaroid").Changed = false
}

func TestExamplesUseRFC2606AndUpdatedFlags(t *testing.T) {
	for _, name := range []string{"", "scan"} {
		es := getExamples(name)
		var joined strings.Builder
		for _, ex := range es.examples {
			joined.WriteString(ex.description)
			joined.WriteByte('\n')
			joined.WriteString(ex.command)
			joined.WriteByte('\n')
		}
		text := joined.String()
		for _, stale := range []string{"your.endpoint.com", "your.domain.com", "mail.company.com", "--whytho", "💡"} {
			if strings.Contains(text, stale) {
				t.Errorf("examples(%q) still contains stale text %q", name, stale)
			}
		}
		for _, want := range []string{"example.com", "--sni", "--connect-to"} {
			if !strings.Contains(text, want) {
				t.Errorf("examples(%q) missing %q", name, want)
			}
		}
	}
	rootText := ""
	for _, ex := range getExamples("").examples {
		rootText += ex.command + "\n"
	}
	for _, want := range []string{"-s l", "-s c"} {
		if !strings.Contains(rootText, want) {
			t.Errorf("root examples missing %q", want)
		}
	}
}

func TestValidateHost_RejectsMultiColonNonIPv6Targets(t *testing.T) {
	invalid := []string{
		"example.com:80:90",
		"https://example.com:80:90/path",
		"foo:bar:baz",
	}
	for _, target := range invalid {
		if _, _, err := parseAndValidateTarget(target); err == nil {
			t.Errorf("parseAndValidateTarget(%q) unexpectedly succeeded", target)
		}
		if _, err := parseAndValidateHostOnly(target); err == nil {
			t.Errorf("parseAndValidateHostOnly(%q) unexpectedly succeeded", target)
		}
	}

	valid := []struct {
		in       string
		wantHost string
		wantPort string
	}{
		{"example.com:8443", "example.com", "8443"},
		{"2001:db8::1", "2001:db8::1", "443"},
		{"[2001:db8::1]:8443", "2001:db8::1", "8443"},
		{"fe80::1%en0", "fe80::1%en0", "443"},
	}
	for _, tc := range valid {
		h, p, err := parseAndValidateTarget(tc.in)
		if err != nil {
			t.Fatalf("parseAndValidateTarget(%q) unexpected error: %v", tc.in, err)
		}
		if h != tc.wantHost || p != tc.wantPort {
			t.Errorf("parseAndValidateTarget(%q) = (%q, %q), want (%q, %q)", tc.in, h, p, tc.wantHost, tc.wantPort)
		}
	}
}

func TestEmptyJSONSlices_AndRawSerialZeroAndEKUs(t *testing.T) {
	defer resetV090TestFlags()

	// BUG-20: Empty portscan, find-certs, and chain JSON outputs serialize [] instead of null
	portOut, err := captureStdoutRun(t, func() error {
		return renderPortscanJSON("example.com", nil, 10*time.Millisecond)
	})
	if err != nil {
		t.Fatalf("renderPortscanJSON(nil): %v", err)
	}
	if !strings.Contains(portOut, `"open_ports": []`) || strings.Contains(portOut, `"open_ports": null`) {
		t.Errorf("expected open_ports: [], got:\n%s", portOut)
	}

	discOut, err := captureStdoutRun(t, func() error {
		return renderDiscoverJSON("example.com", nil, 10*time.Millisecond)
	})
	if err != nil {
		t.Fatalf("renderDiscoverJSON(nil): %v", err)
	}
	if !strings.Contains(discOut, `"certificates": []`) || strings.Contains(discOut, `"certificates": null`) {
		t.Errorf("expected certificates: [], got:\n%s", discOut)
	}

	emptyChainJSON, err := json.Marshal(buildEnrichedJSONChain(analyzer.ChainAnalysis{}))
	if err != nil {
		t.Fatalf("Marshal(buildEnrichedJSONChain): %v", err)
	}
	if !strings.Contains(string(emptyChainJSON), `"certificates":[]`) {
		t.Errorf("expected certificates:[], got: %s", string(emptyChainJSON))
	}

	// BUG-58: Serial 0 -> "00", standard Go EKUs + UnknownExtKeyUsage OIDs formatted
	if got := formatSerialColon(big.NewInt(0).Bytes()); got != "00" {
		t.Errorf("formatSerialColon(0) = %q, want \"00\"", got)
	}

	cert := &x509.Certificate{
		SerialNumber: big.NewInt(0),
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageIPSECEndSystem,
			x509.ExtKeyUsageIPSECTunnel,
			x509.ExtKeyUsageIPSECUser,
			x509.ExtKeyUsageMicrosoftServerGatedCrypto,
			x509.ExtKeyUsageNetscapeServerGatedCrypto,
			x509.ExtKeyUsageMicrosoftCommercialCodeSigning,
			x509.ExtKeyUsageMicrosoftKernelCodeSigning,
		},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{
			{1, 3, 6, 1, 4, 1, 311, 20, 2, 2},
		},
	}
	rawOut := renderSingleRawX509(analyzer.CertAnalysis{
		Role:       analyzer.RoleLeaf,
		CommonName: "zero.example.com",
		RawCert:    cert,
	})
	for _, want := range []string{
		"00",
		"IPSec End System",
		"IPSec Tunnel",
		"IPSec User",
		"Microsoft Server Gated Crypto",
		"Netscape Server Gated Crypto",
		"Microsoft Commercial Code Signing",
		"Microsoft Kernel Code Signing",
		"1.3.6.1.4.1.311.20.2.2",
	} {
		if !strings.Contains(rawOut, want) {
			t.Errorf("renderSingleRawX509 missing %q in:\n%s", want, rawOut)
		}
	}
}

func TestStartBackgroundUpdateCheck_SkipsOfflineFileFindCertsAndNoArgs(t *testing.T) {
	defer resetV090TestFlags()

	origVer := Version
	Version = "1.0.0"
	defer func() { Version = origVer }()

	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("USERPROFILE", tmpHome)
	t.Setenv("PEEP_NO_UPDATE_CHECK", "")

	flagJSON = false
	flagExamples = false
	flagFile = ""
	flagTargets = ""

	certPath := filepath.Join(t.TempDir(), "local.pem")
	if err := os.WriteFile(certPath, []byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"), 0600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	assertClosedImmediately := func(label string, ch <-chan *updater.UpdateInfo) {
		t.Helper()
		select {
		case val, ok := <-ch:
			if ok {
				t.Fatalf("%s: expected closed empty channel, got value %+v", label, val)
			}
		default:
			t.Fatalf("%s: expected channel to be closed synchronously before spawning goroutine", label)
		}
	}

	// 1. Explicit -f / --file
	flagFile = certPath
	assertClosedImmediately("flagFile set", startBackgroundUpdateCheck("peep", "peep", nil))
	flagFile = ""

	// 2. Positional local PEM file path on root and scan
	assertClosedImmediately("peep positional local file", startBackgroundUpdateCheck("peep", "peep", []string{certPath}))
	assertClosedImmediately("scan positional local file", startBackgroundUpdateCheck("scan", "peep scan", []string{certPath}))

	// 3. find-certs subcommand
	assertClosedImmediately("find-certs", startBackgroundUpdateCheck("find-certs", "peep find-certs", []string{"example.com"}))

	// 4. No-arg help invocations on peep and scan
	assertClosedImmediately("peep no args", startBackgroundUpdateCheck("peep", "peep", nil))
	assertClosedImmediately("scan no args", startBackgroundUpdateCheck("scan", "peep scan", []string{}))
}
