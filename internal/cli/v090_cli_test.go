package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildCLITestBundle(t *testing.T, dir, prefix, dnsSAN string, serial int64, daysValid int) (bundlePath, rootPath, keyPath, wrongKeyPath string) {
	t.Helper()
	now := time.Now()

	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CLI Test Root CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate(root): %v", err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)

	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "CLI Test Issuing CA"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("CreateCertificate(inter): %v", err)
	}
	interCert, _ := x509.ParseCertificate(interDER)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: dnsSAN},
		DNSNames:     []string{dnsSAN},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Duration(daysValid)*24*time.Hour + 2*time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, interCert, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("CreateCertificate(leaf): %v", err)
	}

	rootPath = filepath.Join(dir, prefix+"-root.pem")
	_ = os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), 0600)

	bundlePath = filepath.Join(dir, prefix+"-fullchain.pem")
	bundleBytes := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: interDER})...,
	)
	_ = os.WriteFile(bundlePath, bundleBytes, 0600)

	keyDER, _ := x509.MarshalPKCS8PrivateKey(leafKey)
	keyPath = filepath.Join(dir, prefix+"-leaf.key")
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600)

	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherDER, _ := x509.MarshalPKCS8PrivateKey(otherKey)
	wrongKeyPath = filepath.Join(dir, prefix+"-wrong.key")
	_ = os.WriteFile(wrongKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: otherDER}), 0600)

	return bundlePath, rootPath, keyPath, wrongKeyPath
}

func captureStdoutRun(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w

	runErr := fn()

	_ = w.Close()
	os.Stdout = origStdout

	outBytes, _ := io.ReadAll(r)
	_ = r.Close()
	return string(outBytes), runErr
}

func resetV090TestFlags() {
	flagSNI = ""
	flagConnectTo = ""
	flagFile = ""
	flagKey = ""
	flagFail = false
	flagMinDays = 0
	flagTargets = ""
	flagJSON = false
	flagPlainText = false
	flagInsecure = false
	flagInternalCA = false
	flagCABundle = ""
	flagConnCheck = false
	flagExplain = false
	flagDetails = false
	flagVerbose = false
}

func TestV090_ResolveTargetEndpoint_SNIAndConnectTo(t *testing.T) {
	// --connect-to without port inherits target port 8443
	ep, err := resolveTargetEndpoint("api.example.com:8443", "", "192.0.2.10")
	if err != nil {
		t.Fatalf("resolveTargetEndpoint error: %v", err)
	}
	if ep.TargetHost != "api.example.com" || ep.TargetPort != "8443" || ep.DialHost != "192.0.2.10" || ep.DialPort != "8443" {
		t.Fatalf("unexpected endpoint: %+v", ep)
	}
	if ep.VerifyHost != "api.example.com" || ep.SNIHost != "api.example.com" || ep.ConnectToLabel != "192.0.2.10:8443" {
		t.Fatalf("unexpected verify/SNI/connectTo fields: %+v", ep)
	}

	// --sni overrides SNI and SAN verification target when dialing raw IP
	ep2, err := resolveTargetEndpoint("192.0.2.10:443", "api.example.com", "")
	if err != nil {
		t.Fatalf("resolveTargetEndpoint(--sni) error: %v", err)
	}
	if ep2.DialHost != "192.0.2.10" || ep2.VerifyHost != "api.example.com" || ep2.SNIOverride != "api.example.com" {
		t.Fatalf("unexpected --sni endpoint: %+v", ep2)
	}

	// Invalid --sni with port or non-ASCII IDN rejected
	for _, badSNI := range []string{"api.example.com:443", "münchen.example.com"} {
		if _, err := resolveTargetEndpoint("192.0.2.10:443", badSNI, ""); err == nil {
			t.Errorf("expected --sni %q to fail validation", badSNI)
		}
	}
}

func TestV090_LocalFile_KeyMatch_ExitCodes_AndMinDays(t *testing.T) {
	defer resetV090TestFlags()

	dir := t.TempDir()
	bundle, rootCA, goodKey, badKey := buildCLITestBundle(t, dir, "svc", "api.example.com", 1001, 45)

	t.Run("healthy local bundle + matching --key exits 0", func(t *testing.T) {
		resetV090TestFlags()
		flagFile = bundle
		flagKey = goodKey
		flagSNI = "api.example.com"
		flagCABundle = rootCA
		flagInternalCA = true
		flagJSON = true
		flagFail = true
		flagMinDays = 30

		out, err := captureStdoutRun(t, func() error {
			return runPeep(rootCmd, nil)
		})
		if ExitCode(err) != 0 {
			t.Fatalf("expected exit code 0, got %d (err=%v)\nout=%s", ExitCode(err), err, out)
		}
		var parsed map[string]any
		if uErr := json.Unmarshal([]byte(out), &parsed); uErr != nil {
			t.Fatalf("invalid JSON output: %v\n%s", uErr, out)
		}
		km, _ := parsed["key_match"].(map[string]any)
		if km == nil || km["matched"] != true {
			t.Fatalf("expected key_match.matched=true, got %+v", km)
		}
	})

	t.Run("mismatched --key exits 0 without --fail and exits 2 with --fail", func(t *testing.T) {
		resetV090TestFlags()
		flagKey = badKey
		flagSNI = "api.example.com"
		flagCABundle = rootCA
		flagInternalCA = true
		flagJSON = true
		flagFail = false

		outNoFail, errNoFail := captureStdoutRun(t, func() error {
			return runPeep(rootCmd, []string{bundle})
		})
		if ExitCode(errNoFail) != 0 {
			t.Fatalf("expected exit code 0 without --fail, got %d", ExitCode(errNoFail))
		}
		if !strings.Contains(outNoFail, "CERT_KEY_MISMATCH") {
			t.Errorf("expected CERT_KEY_MISMATCH in JSON output:\n%s", outNoFail)
		}

		flagFail = true
		_, errWithFail := captureStdoutRun(t, func() error {
			return runPeep(rootCmd, []string{bundle})
		})
		if ExitCode(errWithFail) != 2 {
			t.Fatalf("expected exit code 2 with --fail on CERT_KEY_MISMATCH, got %d", ExitCode(errWithFail))
		}
	})

	t.Run("--min-days 60 on 45-day cert emits CERT_EXPIRING_THRESHOLD and exits 2", func(t *testing.T) {
		resetV090TestFlags()
		flagCABundle = rootCA
		flagInternalCA = true
		flagJSON = true
		flagMinDays = 60

		out, err := captureStdoutRun(t, func() error {
			return runPeep(rootCmd, []string{bundle})
		})
		if ExitCode(err) != 2 {
			t.Fatalf("expected exit code 2 for --min-days 60 on 45-day cert, got %d", ExitCode(err))
		}
		if !strings.Contains(out, "CERT_EXPIRING_THRESHOLD") {
			t.Errorf("expected CERT_EXPIRING_THRESHOLD in output:\n%s", out)
		}
	})

	t.Run("missing file exits 1", func(t *testing.T) {
		resetV090TestFlags()
		flagJSON = true
		_, err := captureStdoutRun(t, func() error {
			return runPeep(rootCmd, []string{filepath.Join(dir, "does-not-exist.pem")})
		})
		if ExitCode(err) != 1 {
			t.Fatalf("expected exit code 1 for missing file, got %d", ExitCode(err))
		}
	})
}

func TestV090_MultiTargetDrift_TargetsFile_AndDeterministicOrder(t *testing.T) {
	defer resetV090TestFlags()

	// 1. Verify --targets parser handles comments, blank lines, inline comments, and URL #fragments
	rawTargets := `
# Production web tier
web1.example.com:443   # node 1
https://web2.example.com:8443/health#frag

web3.example.com
`
	parsedTargets, err := parseTargetsFromReader(strings.NewReader(rawTargets))
	if err != nil {
		t.Fatalf("parseTargetsFromReader error: %v", err)
	}
	wantList := []string{"web1.example.com:443", "https://web2.example.com:8443/health#frag", "web3.example.com"}
	if strings.Join(parsedTargets, ",") != strings.Join(wantList, ",") {
		t.Fatalf("parseTargetsFromReader = %v, want %v", parsedTargets, wantList)
	}

	// 2. Verify multi-target drift detection & deterministic ordering across 3 nodes
	dir := t.TempDir()
	node1, root1, _, _ := buildCLITestBundle(t, dir, "node1", "app.example.com", 0xAA01, 90)
	node2Stale, _, _, _ := buildCLITestBundle(t, dir, "node2", "app.example.com", 0x9900, 12)

	// Same file inspected twice -> zero drift
	resetV090TestFlags()
	flagCABundle = root1
	flagInternalCA = true
	flagJSON = true
	sameOut, sameErr := captureStdoutRun(t, func() error {
		return runPeep(rootCmd, []string{node1, node1})
	})
	if ExitCode(sameErr) != 0 {
		t.Fatalf("expected exit 0 on identical nodes, got %d", ExitCode(sameErr))
	}
	var sameRep MultiTargetReport
	if err := json.Unmarshal([]byte(sameOut), &sameRep); err != nil {
		t.Fatalf("Unmarshal(sameRep): %v", err)
	}
	if sameRep.DriftDetected || len(sameRep.UniqueSerials) != 1 || sameRep.Total != 2 || sameRep.Passed != 2 {
		t.Fatalf("unexpected sameRep: %+v", sameRep)
	}

	// Mixed fleet via --targets file: [node1, node2Stale, node1] -> drift_detected=true, order preserved, --fail exits 2
	targetsFile := filepath.Join(dir, "targets.txt")
	_ = os.WriteFile(targetsFile, []byte("# Fleet check\n"+node1+"\n"+node2Stale+" # stale node\n"+node1+"\n"), 0600)

	resetV090TestFlags()
	flagTargets = targetsFile
	flagInsecure = true
	flagInternalCA = true
	flagJSON = true
	flagFail = true

	driftOut, driftErr := captureStdoutRun(t, func() error {
		return runPeep(rootCmd, nil)
	})
	if ExitCode(driftErr) != 2 {
		t.Fatalf("expected exit code 2 with --fail when node2 has <14d remaining, got %d (err=%v)", ExitCode(driftErr), driftErr)
	}
	var driftRep MultiTargetReport
	if err := json.Unmarshal([]byte(driftOut), &driftRep); err != nil {
		t.Fatalf("Unmarshal(driftRep): %v", err)
	}
	if !driftRep.DriftDetected || len(driftRep.UniqueSerials) != 2 || driftRep.Total != 3 {
		t.Fatalf("expected drift_detected=true and 2 unique serials across 3 targets, got %+v", driftRep)
	}
	if driftRep.Targets[0].SerialNumber != "AA01" || driftRep.Targets[1].SerialNumber != "9900" || driftRep.Targets[2].SerialNumber != "AA01" {
		t.Fatalf("input target order was not preserved: [%s, %s, %s]",
			driftRep.Targets[0].SerialNumber, driftRep.Targets[1].SerialNumber, driftRep.Targets[2].SerialNumber)
	}
}

func TestV090_CompletionsAndWhatsNew090ZeroEmoji(t *testing.T) {
	defer resetV090TestFlags()

	notes, ok := releaseNotes["0.9.0"]
	if !ok || strings.TrimSpace(notes) == "" {
		t.Fatal("expected releaseNotes[\"0.9.0\"] to be populated")
	}
	for i, r := range notes {
		if r != '\n' && (r < 0x20 || r > 0x7E) {
			t.Errorf("releaseNotes[\"0.9.0\"] contains non-ASCII or emoji rune U+%04X at %d", r, i)
		}
	}

	// 1. Verify all 4 shell completion script generators emit valid dynamic __complete wrappers
	shells := map[string]func(*bytes.Buffer) error{
		"bash":       func(b *bytes.Buffer) error { return rootCmd.GenBashCompletionV2(b, true) },
		"zsh":        func(b *bytes.Buffer) error { return rootCmd.GenZshCompletion(b) },
		"fish":       func(b *bytes.Buffer) error { return rootCmd.GenFishCompletion(b, true) },
		"powershell": func(b *bytes.Buffer) error { return rootCmd.GenPowerShellCompletionWithDesc(b) },
	}
	for shell, gen := range shells {
		var buf bytes.Buffer
		if err := gen(&buf); err != nil {
			t.Fatalf("completion generation failed for %s: %v", shell, err)
		}
		if !strings.Contains(buf.String(), "__complete") {
			t.Errorf("%s completion script missing Cobra __complete hook", shell)
		}
	}

	// 2. Verify Cobra's __complete engine returns every new v0.9.0 flag and all 11 --proto values
	var compOut, compErr bytes.Buffer
	rootCmd.SetOut(&compOut)
	rootCmd.SetErr(&compErr)
	defer func() {
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	}()

	rootCmd.SetArgs([]string{"__complete", "--"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("__complete -- failed: %v", err)
	}
	gotFlags := compOut.String()
	for _, fl := range []string{"--sni", "--connect-to", "--key", "--fail", "--min-days", "--targets"} {
		if !strings.Contains(gotFlags, fl) {
			t.Errorf("__complete -- missing flag %s in output:\n%s", fl, gotFlags)
		}
	}
	// --file (-f) is intentionally hidden from default help/completion (positional paths auto-detect)
	// while remaining registered and functional.
	if f := rootCmd.PersistentFlags().Lookup("file"); f == nil || f.Shorthand != "f" || !f.Hidden {
		t.Errorf("expected --file (-f) to remain registered and hidden, got %+v", f)
	}

	compOut.Reset()
	compErr.Reset()
	rootCmd.SetArgs([]string{"__complete", "--proto", ""})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("__complete --proto failed: %v", err)
	}
	gotProtos := compOut.String()
	for _, proto := range []string{"tls", "smtp", "rdp", "ldap", "ftp", "pop3", "imap", "mssql", "mysql", "postgres", "xmpp"} {
		if !strings.Contains(gotProtos, proto+"\t") {
			t.Errorf("__complete --proto missing protocol %q in output:\n%s", proto, gotProtos)
		}
	}
}
