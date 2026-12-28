package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"

	"github.com/thexsa/peep/internal/analyzer"
	"github.com/thexsa/peep/internal/certgen"
	"github.com/thexsa/peep/internal/ui"
)

func runCobraForTest(t *testing.T, args ...string) (string, error) {
	t.Helper()

	origPlain := ui.PlainTextMode
	origTheme := ui.Theme
	origCard := ui.CardBorder
	origSection := ui.SectionBorder
	origHeader := ui.HeaderBorder
	defer func() {
		ui.PlainTextMode = origPlain
		ui.Theme = origTheme
		ui.CardBorder = origCard
		ui.SectionBorder = origSection
		ui.HeaderBorder = origHeader
		resetV090TestFlags()
		flagExamples = false
		flagRaw = false
		flagSave = ""
		flagTimeout = 5
		resetFlagSetToDefaults(rootCmd.PersistentFlags())
		resetGenStateForTest()
		rootCmd.SetArgs(nil)
	}()

	resetV090TestFlags()
	flagExamples = false
	flagRaw = false
	flagSave = ""
	flagTimeout = 5
	resetFlagSetToDefaults(rootCmd.PersistentFlags())
	resetGenStateForTest()

	rootCmd.SetArgs(args)
	return captureStdoutRun(t, func() error {
		return rootCmd.Execute()
	})
}

func assertNoLeftPipesOrEmoji(t *testing.T, label, out string, requireStrictASCII bool) {
	t.Helper()
	for i, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimLeft(line, " ")
		if strings.HasPrefix(trimmed, "┃") || strings.HasPrefix(trimmed, "│") || strings.HasPrefix(line, "|  ") {
			t.Errorf("[%s] line %d has forbidden left pipe border: %q", label, i+1, line)
		}
	}
	if requireStrictASCII {
		for idx, r := range out {
			if r != '\n' && r != '\t' && (r < 0x20 || r > 0x7E) {
				t.Errorf("[%s] plain-text output contains non-ASCII rune U+%04X at byte %d in:\n%s", label, r, idx, out)
				break
			}
		}
		if strings.Contains(out, "\x1b[") {
			t.Errorf("[%s] plain-text output contains ANSI escape codes:\n%s", label, out)
		}
	}
	for _, emoji := range []string{"✅", "❌", "⚠", "🔑", "🔒", "📜", "💡", "📸", "🎉"} {
		if strings.Contains(out, emoji) {
			t.Errorf("[%s] output contains forbidden emoji %q:\n%s", label, emoji, out)
		}
	}
}

func assertMode0600(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat(%s): %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("file %s permissions = %04o, want 0600", path, perm)
	}
}

func TestGenKey_DefaultEncryptedStdoutAndJSON(t *testing.T) {
	dir := t.TempDir()

	t.Run("default ECDSA key writes 0600 file and clean borderless summary", func(t *testing.T) {
		keyPath := filepath.Join(dir, "default.key")
		out, err := runCobraForTest(t, "gen", "key", "-o", keyPath)
		if ExitCode(err) != 0 {
			t.Fatalf("peep gen key failed (exit %d): %v\nout=%s", ExitCode(err), err, out)
		}
		assertMode0600(t, keyPath)
		assertNoLeftPipesOrEmoji(t, "gen-key", out, false)
		if strings.Contains(out, "BEGIN PRIVATE KEY") {
			t.Errorf("default output must never print private key PEM:\n%s", out)
		}
		if !strings.Contains(out, "[PASS]") || !strings.Contains(out, "ecdsa-p256") {
			t.Errorf("unexpected gen key summary:\n%s", out)
		}

		// Refuses to clobber existing key without --overwrite.
		_, clobberErr := runCobraForTest(t, "gen", "key", "-o", keyPath)
		if ExitCode(clobberErr) != 1 {
			t.Fatalf("expected exit 1 on existing key without --overwrite, got %d", ExitCode(clobberErr))
		}
		// Succeeds with --overwrite.
		_, ovErr := runCobraForTest(t, "gen", "key", "-o", keyPath, "--overwrite")
		if ExitCode(ovErr) != 0 {
			t.Fatalf("expected exit 0 with --overwrite, got %d (%v)", ExitCode(ovErr), ovErr)
		}
	})

	t.Run("encrypted RSA key with --pub-out and --json never leaks private key bytes", func(t *testing.T) {
		t.Setenv("PEEP_TEST_KEY_PASS", "s3cr3t-p@ssphrase!")
		keyPath := filepath.Join(dir, "enc-rsa.key")
		pubPath := filepath.Join(dir, "enc-rsa.pub")

		out, err := runCobraForTest(t,
			"gen", "key",
			"--alg", "rsa-2048",
			"--encrypt",
			"--passphrase-env", "PEEP_TEST_KEY_PASS",
			"-o", keyPath,
			"--pub-out", pubPath,
			"--json",
		)
		if ExitCode(err) != 0 {
			t.Fatalf("peep gen key --encrypt --json failed (exit %d): %v\nout=%s", ExitCode(err), err, out)
		}
		if strings.Contains(out, "PRIVATE KEY") {
			t.Fatalf("JSON output leaked PRIVATE KEY string:\n%s", out)
		}

		var parsed genKeyJSON
		if uErr := json.Unmarshal([]byte(out), &parsed); uErr != nil {
			t.Fatalf("invalid JSON: %v\n%s", uErr, out)
		}
		if parsed.Action != "gen-key" || parsed.KeyPath != keyPath || parsed.PubPath != pubPath {
			t.Fatalf("unexpected JSON paths/action: %+v", parsed)
		}
		if !parsed.Metadata.Encrypted || parsed.Metadata.Algorithm != "rsa-2048" || parsed.Metadata.KeyBits != 2048 {
			t.Fatalf("unexpected key metadata: %+v", parsed.Metadata)
		}

		assertMode0600(t, keyPath)
		rawKey, _ := os.ReadFile(keyPath)
		if !strings.Contains(string(rawKey), "BEGIN ENCRYPTED PRIVATE KEY") {
			t.Fatalf("expected ENCRYPTED PRIVATE KEY header in %s", keyPath)
		}
		if _, _, loadErr := certgen.LoadPrivateKey(keyPath, nil); loadErr == nil {
			t.Fatalf("expected encrypted key to fail loading without passphrase")
		}
		if _, meta, loadErr := certgen.LoadPrivateKey(keyPath, []byte("s3cr3t-p@ssphrase!")); loadErr != nil || !meta.Encrypted {
			t.Fatalf("failed loading encrypted key with passphrase: err=%v meta=%+v", loadErr, meta)
		}
		rawPub, _ := os.ReadFile(pubPath)
		if !strings.Contains(string(rawPub), "BEGIN PUBLIC KEY") {
			t.Fatalf("expected PUBLIC KEY PEM in %s", pubPath)
		}
	})

	t.Run("passphrase-file and non-TTY error without passphrase source", func(t *testing.T) {
		passFile := filepath.Join(dir, "pass.txt")
		if err := os.WriteFile(passFile, []byte("file-passphrase-123\n"), 0o600); err != nil {
			t.Fatalf("WriteFile(pass): %v", err)
		}
		keyPath := filepath.Join(dir, "enc-file.key")
		_, err := runCobraForTest(t, "gen", "key", "--encrypt", "--passphrase-file", passFile, "-o", keyPath)
		if ExitCode(err) != 0 {
			t.Fatalf("expected exit 0 with --passphrase-file, got %d (%v)", ExitCode(err), err)
		}
		if _, _, loadErr := certgen.LoadPrivateKey(keyPath, []byte("file-passphrase-123")); loadErr != nil {
			t.Fatalf("failed loading key encrypted via --passphrase-file: %v", loadErr)
		}

		// Non-TTY --encrypt without env or file must fail cleanly with helpful instructions.
		outNoPass, errNoPass := runCobraForTest(t, "gen", "key", "--encrypt", "-o", filepath.Join(dir, "nopass.key"))
		if ExitCode(errNoPass) != 1 {
			t.Fatalf("expected exit 1 for non-TTY --encrypt without passphrase, got %d", ExitCode(errNoPass))
		}
		if !strings.Contains(outNoPass, "--passphrase-env") || !strings.Contains(outNoPass, "--passphrase-file") {
			t.Errorf("expected helpful passphrase flags hint, got:\n%s", outNoPass)
		}
	})

	t.Run("--stdout outputs PEM only when explicitly set and rejects --json", func(t *testing.T) {
		out, err := runCobraForTest(t, "gen", "key", "--alg", "ed25519", "--stdout")
		if ExitCode(err) != 0 {
			t.Fatalf("peep gen key --stdout failed: %v", err)
		}
		if !strings.Contains(out, "BEGIN PRIVATE KEY") || !strings.Contains(out, "END PRIVATE KEY") {
			t.Fatalf("expected raw PEM on --stdout, got:\n%s", out)
		}

		_, comboErr := runCobraForTest(t, "gen", "key", "--stdout", "--json")
		if ExitCode(comboErr) != 1 {
			t.Fatalf("expected exit 1 for --stdout --json combination, got %d", ExitCode(comboErr))
		}
	})
}

func TestGenCSR_OfflineCSRInspectionAndFromCert(t *testing.T) {
	dir := t.TempDir()

	// 1. Generate CSR + auto-generated fresh key in --out-dir
	csrOut, csrErr := runCobraForTest(t,
		"gen", "csr",
		"api.example.com", "*.api.example.com", "192.0.2.10",
		"--org", "Example Corp",
		"--country", "US",
		"--st", "CA",
		"--locality", "San Francisco",
		"--out-dir", dir,
		"--json",
	)
	if ExitCode(csrErr) != 0 {
		t.Fatalf("peep gen csr failed (exit %d): %v\nout=%s", ExitCode(csrErr), csrErr, csrOut)
	}
	if strings.Contains(csrOut, "PRIVATE KEY") {
		t.Fatalf("peep gen csr --json leaked PRIVATE KEY:\n%s", csrOut)
	}

	var csrRes genCSRJSON
	if err := json.Unmarshal([]byte(csrOut), &csrRes); err != nil {
		t.Fatalf("invalid gen csr JSON: %v\n%s", err, csrOut)
	}
	wantCSRPath := filepath.Join(dir, "api.example.com.csr")
	wantKeyPath := filepath.Join(dir, "api.example.com.key")
	if csrRes.CSRPath != wantCSRPath || csrRes.KeyPath != wantKeyPath {
		t.Fatalf("derived paths = (%s, %s), want (%s, %s)", csrRes.CSRPath, csrRes.KeyPath, wantCSRPath, wantKeyPath)
	}
	if csrRes.AuditStatus != "pass" || csrRes.CSR == nil || !csrRes.CSR.SignatureValid || csrRes.CSR.KeyMatch == nil || !csrRes.CSR.KeyMatch.Matched {
		t.Fatalf("expected [PASS] CSR self-audit, got %+v", csrRes)
	}
	assertMode0600(t, wantKeyPath)

	// 2. Offline CSR inspection: peep ./api.example.com.csr -k ./api.example.com.key (human + plain-text + JSON)
	humanOut, humanErr := runCobraForTest(t, wantCSRPath, "-k", wantKeyPath, "-p")
	if ExitCode(humanErr) != 0 {
		t.Fatalf("offline CSR inspection failed (exit %d): %v\nout=%s", ExitCode(humanErr), humanErr, humanOut)
	}
	assertNoLeftPipesOrEmoji(t, "csr-inspect-plain", humanOut, true)
	for _, want := range []string{"CSR DETAILS", "api.example.com", "*.api.example.com", "192.0.2.10", "[PASS]", "SPKI SHA-256", "Key Match"} {
		if !strings.Contains(humanOut, want) {
			t.Errorf("CSR inspection output missing %q:\n%s", want, humanOut)
		}
	}

	jsonOut, jsonErr := runCobraForTest(t, wantCSRPath, "-k", wantKeyPath, "--json", "--fail")
	if ExitCode(jsonErr) != 0 {
		t.Fatalf("offline CSR JSON inspection with --fail failed (exit %d): %v\nout=%s", ExitCode(jsonErr), jsonErr, jsonOut)
	}
	var csrReport jsonCSRReport
	if err := json.Unmarshal([]byte(jsonOut), &csrReport); err != nil {
		t.Fatalf("invalid CSR inspection JSON: %v\n%s", err, jsonOut)
	}
	if csrReport.Type != "csr" || csrReport.Status != "pass" || !csrReport.SignatureValid || csrReport.KeyMatch == nil || !csrReport.KeyMatch.Matched {
		t.Fatalf("unexpected CSR JSON report: %+v", csrReport)
	}

	// 3. Mismatched key on CSR inspection returns exit code 2 with --fail
	wrongKeyPath := filepath.Join(dir, "wrong.key")
	if _, err := runCobraForTest(t, "gen", "key", "-o", wrongKeyPath); err != nil {
		t.Fatalf("gen wrong key: %v", err)
	}
	mismatchOut, mismatchErr := runCobraForTest(t, wantCSRPath, "-k", wrongKeyPath, "--fail", "--json")
	if ExitCode(mismatchErr) != 2 {
		t.Fatalf("expected exit code 2 for CSR key mismatch with --fail, got %d (err=%v)\nout=%s", ExitCode(mismatchErr), mismatchErr, mismatchOut)
	}
	if !strings.Contains(mismatchOut, `"matched": false`) {
		t.Errorf("expected matched=false in mismatch JSON:\n%s", mismatchOut)
	}

	// 4. Tampered CSR PoP signature fails verification with exit code 2 under --fail
	rawCSRPEM, err := os.ReadFile(wantCSRPath)
	if err != nil {
		t.Fatalf("ReadFile(csr): %v", err)
	}
	blk, _ := pem.Decode(rawCSRPEM)
	tamperedDER := append([]byte(nil), blk.Bytes...)
	tamperedDER[len(tamperedDER)-1] ^= 0xFF
	tamperedPath := filepath.Join(dir, "tampered.req")
	if err := os.WriteFile(tamperedPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: tamperedDER}), 0o644); err != nil {
		t.Fatalf("WriteFile(tampered): %v", err)
	}
	if !hasCertFileExtension("tampered.req") || !hasCertFileExtension("api.csr") {
		t.Fatalf("expected .csr and .req to be recognized by hasCertFileExtension")
	}
	tamperedOut, tamperedErr := runCobraForTest(t, tamperedPath, "--fail", "--json")
	if ExitCode(tamperedErr) != 2 {
		t.Fatalf("expected exit code 2 for tampered CSR PoP with --fail, got %d (err=%v)\nout=%s", ExitCode(tamperedErr), tamperedErr, tamperedOut)
	}
	if !strings.Contains(tamperedOut, `"signature_valid": false`) {
		t.Errorf("expected signature_valid=false in tampered CSR JSON:\n%s", tamperedOut)
	}

	// 5. --from-cert clones Subject & SANs from an existing cert and merges extra SANs
	srcCert := filepath.Join(dir, "existing.pem")
	srcKey := filepath.Join(dir, "existing.key")
	if _, err := runCobraForTest(t,
		"gen", "self-signed",
		"svc.example.com", "10.0.0.5",
		"--org", "Original Org",
		"--ou", "Platform",
		"--country", "GB",
		"-o", srcCert,
		"--key-out", srcKey,
	); err != nil {
		t.Fatalf("gen self-signed source cert: %v", err)
	}

	clonedCSR := filepath.Join(dir, "cloned.csr")
	clonedOut, clonedErr := runCobraForTest(t,
		"gen", "csr",
		"--from-cert", srcCert,
		"--san", "extra.example.com",
		"-o", clonedCSR,
		"--json",
	)
	if ExitCode(clonedErr) != 0 {
		t.Fatalf("gen csr --from-cert failed (exit %d): %v\nout=%s", ExitCode(clonedErr), clonedErr, clonedOut)
	}
	var clonedRes genCSRJSON
	if err := json.Unmarshal([]byte(clonedOut), &clonedRes); err != nil {
		t.Fatalf("Unmarshal(cloned): %v", err)
	}
	if clonedRes.CSR == nil || clonedRes.CSR.CommonName != "svc.example.com" {
		t.Fatalf("cloned CSR CN = %+v, want svc.example.com", clonedRes.CSR)
	}
	if !strings.Contains(clonedRes.CSR.Subject, "O=Original Org") || !strings.Contains(clonedRes.CSR.Subject, "OU=Platform") {
		t.Errorf("cloned CSR subject missing cloned O/OU: %s", clonedRes.CSR.Subject)
	}
	wantDNS := strings.Join(clonedRes.CSR.DNSNames, ",")
	if wantDNS != "svc.example.com,extra.example.com" {
		t.Errorf("cloned CSR DNSNames = %q, want svc.example.com,extra.example.com", wantDNS)
	}
	if len(clonedRes.CSR.IPAddresses) != 1 || clonedRes.CSR.IPAddresses[0] != "10.0.0.5" {
		t.Errorf("cloned CSR IPAddresses = %v, want [10.0.0.5]", clonedRes.CSR.IPAddresses)
	}
}

func TestGenSelfSigned_SelfAuditJSONAndPlainTextASCII(t *testing.T) {
	dir := t.TempDir()

	// 1. JSON mode + analyzer self-audit
	jsonOut, err := runCobraForTest(t,
		"gen", "self-signed",
		"localhost", "127.0.0.1", "::1",
		"--org", "Dev Lab",
		"--days", "120",
		"--out-dir", dir,
		"--json",
	)
	if ExitCode(err) != 0 {
		t.Fatalf("gen self-signed --json failed (exit %d): %v\nout=%s", ExitCode(err), err, jsonOut)
	}
	if strings.Contains(jsonOut, "PRIVATE KEY") {
		t.Fatalf("self-signed JSON output leaked PRIVATE KEY:\n%s", jsonOut)
	}

	var res genSelfSignedJSON
	if uErr := json.Unmarshal([]byte(jsonOut), &res); uErr != nil {
		t.Fatalf("invalid JSON: %v\n%s", uErr, jsonOut)
	}
	if res.Action != "gen-self-signed" || res.AuditStatus != "pass" || res.Serial == "" || res.SHA256Fingerprint == "" {
		t.Fatalf("unexpected self-signed JSON payload: %+v", res)
	}
	if res.DaysRemaining < 118 || res.DaysRemaining > 120 {
		t.Errorf("unexpected days_remaining = %d (want ~119-120)", res.DaysRemaining)
	}
	if res.KeyMatch == nil || !res.KeyMatch.Matched {
		t.Fatalf("expected key_match.matched=true, got %+v", res.KeyMatch)
	}
	assertMode0600(t, res.KeyPath)

	// 2. Plain-text (-p) 7-bit ASCII check & zero left pipes
	plainOut, pErr := runCobraForTest(t,
		"gen", "self-signed",
		"app.local",
		"-o", filepath.Join(dir, "plain.pem"),
		"-p",
	)
	if ExitCode(pErr) != 0 {
		t.Fatalf("gen self-signed -p failed (exit %d): %v\nout=%s", ExitCode(pErr), pErr, plainOut)
	}
	assertNoLeftPipesOrEmoji(t, "self-signed-plain", plainOut, true)
	if !strings.Contains(plainOut, "[PASS]") || !strings.Contains(plainOut, "SELF-SIGNED CERTIFICATE GENERATED") {
		t.Errorf("plain-text self-signed output missing expected sections:\n%s", plainOut)
	}

	// 3. Client mTLS profile with SPIFFE URI SAN
	clientOut, cErr := runCobraForTest(t,
		"gen", "self-signed",
		"spiffe://cluster.local/ns/prod/sa/worker",
		"--profile", "client",
		"--cn", "worker-client",
		"-o", filepath.Join(dir, "client.pem"),
		"--json",
	)
	if ExitCode(cErr) != 0 {
		t.Fatalf("gen self-signed --profile client failed: %v\nout=%s", cErr, clientOut)
	}
	if !strings.Contains(clientOut, `"audit_status": "pass"`) {
		t.Errorf("expected audit_status pass for client profile:\n%s", clientOut)
	}
}

func TestGenCA_SignCSR_OneStepSign_AndVerifyFullchainWithPeep(t *testing.T) {
	dir := t.TempDir()

	// 1. Root CA rejects --pathlen < -1
	badPathLenOut, badPathLenErr := runCobraForTest(t,
		"gen", "ca", "Bad PathLen CA",
		"--pathlen", "-2",
		"--out-dir", dir,
	)
	if ExitCode(badPathLenErr) != 1 {
		t.Fatalf("expected exit 1 for --pathlen -2, got %d (err=%v)\nout=%s", ExitCode(badPathLenErr), badPathLenErr, badPathLenOut)
	}
	if !strings.Contains(badPathLenOut, "pathlen") {
		t.Errorf("expected clear pathlen error, got:\n%s", badPathLenOut)
	}

	// 1. Root CA
	rootOut, err := runCobraForTest(t,
		"gen", "ca", "Peep Test Root CA",
		"--org", "Peep Test PKI",
		"--out-dir", dir,
		"--json",
	)
	if ExitCode(err) != 0 {
		t.Fatalf("gen ca (root) failed: %v\nout=%s", err, rootOut)
	}
	if strings.Contains(rootOut, "PRIVATE KEY") {
		t.Fatalf("gen ca JSON leaked PRIVATE KEY:\n%s", rootOut)
	}
	var rootRes genCAJSON
	if err := json.Unmarshal([]byte(rootOut), &rootRes); err != nil {
		t.Fatalf("Unmarshal(rootRes): %v", err)
	}
	if rootRes.Role != "root-ca" || rootRes.AuditStatus != "pass" || rootRes.PathLen != 1 {
		t.Fatalf("unexpected rootRes: %+v", rootRes)
	}
	assertMode0600(t, rootRes.KeyPath)

	// 2. Intermediate CA with Name Constraints (--permitted-domain example.local)
	interOut, err := runCobraForTest(t,
		"gen", "ca", "Peep Test Issuing CA",
		"--ca", rootRes.CertPath,
		"--ca-key", rootRes.KeyPath,
		"--permitted-domain", "example.local",
		"--org", "Peep Test PKI",
		"--out-dir", dir,
		"--json",
	)
	if ExitCode(err) != 0 {
		t.Fatalf("gen ca (intermediate) failed: %v\nout=%s", err, interOut)
	}
	var interRes genCAJSON
	if err := json.Unmarshal([]byte(interOut), &interRes); err != nil {
		t.Fatalf("Unmarshal(interRes): %v", err)
	}
	if interRes.Role != "intermediate-ca" || interRes.AuditStatus != "pass" || !interRes.PathLenZero {
		t.Fatalf("unexpected interRes: %+v", interRes)
	}
	if len(interRes.PermittedDomains) != 1 || interRes.PermittedDomains[0] != "example.local" {
		t.Fatalf("expected PermittedDomains=[example.local], got %v", interRes.PermittedDomains)
	}
	if interRes.ChainPath == "" {
		t.Fatalf("expected ca-chain.pem ChainPath for intermediate CA")
	}
	assertMode0600(t, interRes.KeyPath)

	// 3. One-step leaf signing: peep gen sign api.example.local ...
	directOut, err := runCobraForTest(t,
		"gen", "sign",
		"api.example.local", "127.0.0.1",
		"--ca", interRes.CertPath,
		"--ca-key", interRes.KeyPath,
		"--days", "90",
		"--out-dir", dir,
		"--json",
	)
	if ExitCode(err) != 0 {
		t.Fatalf("gen sign (one-step) failed: %v\nout=%s", err, directOut)
	}
	if strings.Contains(directOut, "PRIVATE KEY") {
		t.Fatalf("gen sign JSON leaked PRIVATE KEY:\n%s", directOut)
	}
	var directRes genSignJSON
	if err := json.Unmarshal([]byte(directOut), &directRes); err != nil {
		t.Fatalf("Unmarshal(directRes): %v", err)
	}
	if directRes.Mode != "direct" || directRes.AuditStatus != "pass" || !directRes.TrustVerified || !directRes.ChainOrderCorrect {
		t.Fatalf("unexpected directRes: %+v", directRes)
	}
	if directRes.ChainLength != 2 {
		t.Fatalf("expected wire fullchain length 2 (leaf + intermediate, excluding root), got %d", directRes.ChainLength)
	}
	if directRes.KeyMatch == nil || !directRes.KeyMatch.Matched {
		t.Fatalf("expected key_match.matched=true, got %+v", directRes.KeyMatch)
	}
	assertMode0600(t, directRes.KeyPath)

	// Verify generated fullchain passes `peep <fullchain> --ca-bundle <root-ca>`!
	peepOut, peepErr := runCobraForTest(t,
		directRes.FullchainPath,
		"--ca-bundle", rootRes.CertPath,
		"-k", directRes.KeyPath,
		"--sni", "api.example.local",
		"--internal-ca",
		"--fail",
		"--json",
	)
	if ExitCode(peepErr) != 0 {
		t.Fatalf("peep <fullchain> --ca-bundle <root-ca> failed (exit %d): %v\nout=%s", ExitCode(peepErr), peepErr, peepOut)
	}
	var peepParsed map[string]any
	if err := json.Unmarshal([]byte(peepOut), &peepParsed); err != nil {
		t.Fatalf("Unmarshal(peepOut): %v\n%s", err, peepOut)
	}
	if peepParsed["overall_status"] != "pass" {
		t.Fatalf("expected overall_status=pass from peep verification, got %v\n%s", peepParsed["overall_status"], peepOut)
	}

	// 4. External CSR signing (including blocking malicious BasicConstraints CA:TRUE injection!)
	maliciousKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	bcVal, err := asn1.Marshal(struct {
		IsCA bool `asn1:"optional"`
	}{IsCA: true})
	if err != nil {
		t.Fatalf("asn1.Marshal(BasicConstraints): %v", err)
	}
	maliciousCSRDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "svc.example.local"},
		DNSNames: []string{"svc.example.local"},
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 19},
			Critical: true,
			Value:    bcVal,
		}},
	}, maliciousKey)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	maliciousCSRPath := filepath.Join(dir, "svc.example.local.csr")
	if err := os.WriteFile(maliciousCSRPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: maliciousCSRDER}), 0o644); err != nil {
		t.Fatalf("WriteFile(malicious CSR): %v", err)
	}

	signedLeafPath := filepath.Join(dir, "svc-signed.pem")
	signedFullchainPath := filepath.Join(dir, "svc-signed-fullchain.pem")
	csrSignOut, csrSignErr := runCobraForTest(t,
		"gen", "sign", maliciousCSRPath,
		"--ca", interRes.CertPath,
		"--ca-key", interRes.KeyPath,
		"-o", signedLeafPath,
		"--fullchain-out", signedFullchainPath,
		"--json",
	)
	if ExitCode(csrSignErr) != 0 {
		t.Fatalf("gen sign <csr> failed (exit %d): %v\nout=%s", ExitCode(csrSignErr), csrSignErr, csrSignOut)
	}
	var csrSignRes genSignJSON
	if err := json.Unmarshal([]byte(csrSignOut), &csrSignRes); err != nil {
		t.Fatalf("Unmarshal(csrSignRes): %v", err)
	}
	if csrSignRes.Mode != "csr" || csrSignRes.AuditStatus != "pass" || csrSignRes.KeyGenerated {
		t.Fatalf("unexpected csrSignRes: %+v", csrSignRes)
	}

	signedCerts, _, loadErr := analyzer.LoadLocalCertificates(signedLeafPath)
	if loadErr != nil || len(signedCerts) != 1 {
		t.Fatalf("LoadLocalCertificates(signedLeaf): err=%v len=%d", loadErr, len(signedCerts))
	}
	if signedCerts[0].IsCA {
		t.Fatalf("SECURITY FAILURE: signed leaf certificate allowed CSR CA:TRUE injection!")
	}

	// Verify CSR-signed fullchain also passes `peep <fullchain> --ca-bundle <root-ca>`!
	peepCSROut, peepCSRErr := runCobraForTest(t,
		signedFullchainPath,
		"--ca-bundle", rootRes.CertPath,
		"--sni", "svc.example.local",
		"--internal-ca",
		"--fail",
		"--json",
	)
	if ExitCode(peepCSRErr) != 0 {
		t.Fatalf("peep <csr-signed-fullchain> --ca-bundle <root-ca> failed (exit %d): %v\nout=%s", ExitCode(peepCSRErr), peepCSRErr, peepCSROut)
	}
}

func TestGenBundle_AllFormats(t *testing.T) {
	dir := t.TempDir()

	// Build Root -> Intermediate -> Leaf
	if _, err := runCobraForTest(t, "gen", "ca", "Bundle Root CA", "--out-dir", dir); err != nil {
		t.Fatalf("gen root ca: %v", err)
	}
	rootCert := filepath.Join(dir, "root-ca.pem")
	rootKey := filepath.Join(dir, "root-ca.key")

	if _, err := runCobraForTest(t, "gen", "ca", "Bundle Issuing CA", "--ca", rootCert, "--ca-key", rootKey, "--out-dir", dir); err != nil {
		t.Fatalf("gen inter ca: %v", err)
	}
	interCert := filepath.Join(dir, "intermediate-ca.pem")
	interKey := filepath.Join(dir, "intermediate-ca.key")

	if _, err := runCobraForTest(t, "gen", "sign", "bundle.example.local", "--ca", interCert, "--ca-key", interKey, "--out-dir", dir); err != nil {
		t.Fatalf("gen sign leaf: %v", err)
	}
	leafCert := filepath.Join(dir, "bundle.example.local.pem")
	leafKey := filepath.Join(dir, "bundle.example.local.key")

	// Chain file containing both intermediate and root to test stripping vs --include-root.
	interBytes, _ := os.ReadFile(interCert)
	rootBytes, _ := os.ReadFile(rootCert)
	bothCAs := filepath.Join(dir, "both-cas.pem")
	_ = os.WriteFile(bothCAs, append(interBytes, rootBytes...), 0o644)

	t.Run("fullchain excludes root by default and includes root with --include-root", func(t *testing.T) {
		fcNoRoot := filepath.Join(dir, "fc-no-root.pem")
		out, err := runCobraForTest(t, "gen", "bundle", "--cert", leafCert, "--chain", bothCAs, "--format", "fullchain", "-o", fcNoRoot, "--json")
		if ExitCode(err) != 0 {
			t.Fatalf("bundle fullchain failed: %v\nout=%s", err, out)
		}
		certs, _, loadErr := analyzer.LoadLocalCertificates(fcNoRoot)
		if loadErr != nil || len(certs) != 2 {
			t.Fatalf("expected 2 certs (leaf + inter), got len=%d err=%v", len(certs), loadErr)
		}

		fcWithRoot := filepath.Join(dir, "fc-with-root.pem")
		_, err = runCobraForTest(t, "gen", "bundle", "--cert", leafCert, "--chain", bothCAs, "--format", "fullchain", "--include-root", "-o", fcWithRoot)
		if ExitCode(err) != 0 {
			t.Fatalf("bundle fullchain --include-root failed: %v", err)
		}
		certsWithRoot, _, loadErr := analyzer.LoadLocalCertificates(fcWithRoot)
		if loadErr != nil || len(certsWithRoot) != 3 {
			t.Fatalf("expected 3 certs with --include-root, got len=%d err=%v", len(certsWithRoot), loadErr)
		}

		// Matching -k with --format fullchain verifies private key and succeeds.
		fcKeyMatch := filepath.Join(dir, "fc-key-match.pem")
		fcKeyOut, err := runCobraForTest(t, "gen", "bundle", "--cert", leafCert, "--chain", bothCAs, "-k", leafKey, "--format", "fullchain", "-o", fcKeyMatch, "--json")
		if ExitCode(err) != 0 {
			t.Fatalf("bundle fullchain -k (matching) failed: %v\nout=%s", err, fcKeyOut)
		}
		var fcKeyJSON genBundleJSON
		if uErr := json.Unmarshal([]byte(fcKeyOut), &fcKeyJSON); uErr != nil {
			t.Fatalf("Unmarshal(fcKeyOut): %v\n%s", uErr, fcKeyOut)
		}
		if !fcKeyJSON.KeyVerified {
			t.Errorf("expected key_verified=true for fullchain with matching -k: %+v", fcKeyJSON)
		}

		// Mismatched -k with --format fullchain MUST fail fast without writing output!
		fcKeyMismatch := filepath.Join(dir, "fc-key-mismatch.pem")
		fcBadOut, fcBadErr := runCobraForTest(t, "gen", "bundle", "--cert", leafCert, "--chain", bothCAs, "-k", interKey, "--format", "fullchain", "-o", fcKeyMismatch)
		if ExitCode(fcBadErr) != 1 {
			t.Fatalf("expected exit 1 for fullchain with mismatched -k, got %d (err=%v)\nout=%s", ExitCode(fcBadErr), fcBadErr, fcBadOut)
		}
		if !strings.Contains(strings.ToLower(fcBadOut), "does not match") {
			t.Errorf("expected key mismatch error for fullchain -k, got:\n%s", fcBadOut)
		}
		if _, statErr := os.Stat(fcKeyMismatch); !os.IsNotExist(statErr) {
			t.Errorf("output file %s must not be created on -k mismatch", fcKeyMismatch)
		}

		// Encrypted private key with -k and --key-passphrase-env on --format fullchain succeeds.
		t.Setenv("PEEP_BUNDLE_ENC_KEY_PASS", "bundle-enc-key-pass!")
		encKeyPath := filepath.Join(dir, "enc-leaf.key")
		loadedLeafKey, _, loadKeyErr := certgen.LoadPrivateKey(leafKey, nil)
		if loadKeyErr != nil {
			t.Fatalf("LoadPrivateKey(leafKey): %v", loadKeyErr)
		}
		encKeyPEM, encErr := certgen.EncodePrivateKeyPEM(loadedLeafKey, certgen.KeyFormatPKCS8, []byte("bundle-enc-key-pass!"))
		if encErr != nil {
			t.Fatalf("EncodePrivateKeyPEM: %v", encErr)
		}
		if wErr := os.WriteFile(encKeyPath, encKeyPEM, 0o600); wErr != nil {
			t.Fatalf("WriteFile(encKeyPath): %v", wErr)
		}
		fcEncKeyOut := filepath.Join(dir, "fc-enc-key.pem")
		fcEncJSON, fcEncErr := runCobraForTest(t, "gen", "bundle", "--cert", leafCert, "--chain", bothCAs, "-k", encKeyPath, "--key-passphrase-env", "PEEP_BUNDLE_ENC_KEY_PASS", "--format", "fullchain", "-o", fcEncKeyOut, "--json")
		if ExitCode(fcEncErr) != 0 {
			t.Fatalf("bundle fullchain -k (encrypted matching) failed: %v\nout=%s", fcEncErr, fcEncJSON)
		}
		if !strings.Contains(fcEncJSON, `"key_verified": true`) {
			t.Errorf("expected key_verified: true for encrypted matching -k:\n%s", fcEncJSON)
		}
	})

	t.Run("der outputs raw ASN.1 DER leaf cert and verifies -k when passed", func(t *testing.T) {
		derOut := filepath.Join(dir, "leaf.der")
		_, err := runCobraForTest(t, "gen", "bundle", "--cert", leafCert, "--chain", interCert, "--format", "der", "-o", derOut)
		if ExitCode(err) != 0 {
			t.Fatalf("bundle der failed: %v", err)
		}
		raw, err := os.ReadFile(derOut)
		if err != nil {
			t.Fatalf("ReadFile(der): %v", err)
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil || cert.Subject.CommonName != "bundle.example.local" {
			t.Fatalf("ParseCertificate(der) = %+v, err=%v", cert, err)
		}

		// Matching -k with --format der verifies key and succeeds.
		derKeyMatch := filepath.Join(dir, "leaf-key-match.der")
		derMatchOut, err := runCobraForTest(t, "gen", "bundle", "--cert", leafCert, "-k", leafKey, "--format", "der", "-o", derKeyMatch, "--json")
		if ExitCode(err) != 0 {
			t.Fatalf("bundle der -k (matching) failed: %v\nout=%s", err, derMatchOut)
		}
		var derKeyJSON genBundleJSON
		if uErr := json.Unmarshal([]byte(derMatchOut), &derKeyJSON); uErr != nil {
			t.Fatalf("Unmarshal(derMatchOut): %v\n%s", uErr, derMatchOut)
		}
		if !derKeyJSON.KeyVerified {
			t.Errorf("expected key_verified=true for der with matching -k: %+v", derKeyJSON)
		}

		// Mismatched -k with --format der MUST fail fast without writing output!
		derKeyMismatch := filepath.Join(dir, "leaf-key-mismatch.der")
		derBadOut, derBadErr := runCobraForTest(t, "gen", "bundle", "--cert", leafCert, "-k", interKey, "--format", "der", "-o", derKeyMismatch)
		if ExitCode(derBadErr) != 1 {
			t.Fatalf("expected exit 1 for der with mismatched -k, got %d (err=%v)\nout=%s", ExitCode(derBadErr), derBadErr, derBadOut)
		}
		if !strings.Contains(strings.ToLower(derBadOut), "does not match") {
			t.Errorf("expected key mismatch error for der -k, got:\n%s", derBadOut)
		}
		if _, statErr := os.Stat(derKeyMismatch); !os.IsNotExist(statErr) {
			t.Errorf("output file %s must not be created on -k mismatch", derKeyMismatch)
		}
	})

	t.Run("haproxy writes 0600 wire-order fullchain + private key without leaking key in JSON", func(t *testing.T) {
		hapOut := filepath.Join(dir, "haproxy.pem")
		out, err := runCobraForTest(t, "gen", "bundle", "--cert", leafCert, "--chain", bothCAs, "--key", leafKey, "--format", "haproxy", "-o", hapOut, "--json")
		if ExitCode(err) != 0 {
			t.Fatalf("bundle haproxy failed: %v\nout=%s", err, out)
		}
		if strings.Contains(out, "PRIVATE KEY") {
			t.Fatalf("haproxy JSON leaked PRIVATE KEY:\n%s", out)
		}
		if !strings.Contains(out, `"key_verified": true`) {
			t.Errorf("expected key_verified: true for haproxy bundle:\n%s", out)
		}
		assertMode0600(t, hapOut)
		raw, _ := os.ReadFile(hapOut)
		if !strings.Contains(string(raw), "BEGIN PRIVATE KEY") {
			t.Fatalf("haproxy bundle missing PRIVATE KEY block")
		}
		certs, _, loadErr := analyzer.LoadLocalCertificates(hapOut)
		if loadErr != nil || len(certs) != 2 {
			t.Fatalf("expected 2 certs in haproxy bundle (root excluded), got len=%d err=%v", len(certs), loadErr)
		}
	})

	t.Run("p12 modern, legacy, and passwordless", func(t *testing.T) {
		t.Setenv("PEEP_TEST_P12_PASS", "modern-p12-pass!")
		modernPath := filepath.Join(dir, "modern.p12")
		modOut, err := runCobraForTest(t,
			"gen", "bundle",
			"--cert", leafCert, "--chain", interCert, "--key", leafKey,
			"--format", "p12",
			"--p12-password-env", "PEEP_TEST_P12_PASS",
			"-o", modernPath,
			"--json",
		)
		if ExitCode(err) != 0 {
			t.Fatalf("bundle p12 modern failed: %v\nout=%s", err, modOut)
		}
		if strings.Contains(modOut, "PRIVATE KEY") || strings.Contains(modOut, "modern-p12-pass!") {
			t.Fatalf("p12 JSON leaked sensitive data:\n%s", modOut)
		}
		if !strings.Contains(modOut, `"key_verified": true`) {
			t.Errorf("expected key_verified: true for p12 bundle:\n%s", modOut)
		}
		assertMode0600(t, modernPath)
		pfxBytes, _ := os.ReadFile(modernPath)
		priv, leaf, caCerts, decErr := pkcs12.DecodeChain(pfxBytes, "modern-p12-pass!")
		if decErr != nil || priv == nil || leaf == nil || len(caCerts) != 1 {
			t.Fatalf("DecodeChain(modern): err=%v leaf=%v caLen=%d", decErr, leaf, len(caCerts))
		}

		// Legacy 3DES profile via --p12-password-file
		passFile := filepath.Join(dir, "p12-pass.txt")
		_ = os.WriteFile(passFile, []byte("legacy-p12-pass\n"), 0o600)
		legacyPath := filepath.Join(dir, "legacy.p12")
		legOut, err := runCobraForTest(t,
			"gen", "bundle",
			"--cert", leafCert, "--chain", interCert, "--key", leafKey,
			"--format", "p12",
			"--legacy",
			"--p12-password-file", passFile,
			"-o", legacyPath,
			"--json",
		)
		if ExitCode(err) != 0 {
			t.Fatalf("bundle p12 legacy failed: %v\nout=%s", err, legOut)
		}
		assertMode0600(t, legacyPath)
		if !strings.Contains(legOut, `"p12_profile": "legacy-3des"`) {
			t.Errorf("expected legacy-3des profile in JSON:\n%s", legOut)
		}
		legBytes, _ := os.ReadFile(legacyPath)
		if _, _, _, decErr := pkcs12.DecodeChain(legBytes, "legacy-p12-pass"); decErr != nil {
			t.Fatalf("DecodeChain(legacy): %v", decErr)
		}

		// Passwordless PKCS#12
		pwlessPath := filepath.Join(dir, "pwless.p12")
		if _, err := runCobraForTest(t,
			"gen", "bundle",
			"--cert", leafCert, "--chain", interCert, "--key", leafKey,
			"--format", "p12",
			"--p12-passwordless",
			"-o", pwlessPath,
		); err != nil {
			t.Fatalf("bundle p12 passwordless failed: %v", err)
		}
		assertMode0600(t, pwlessPath)
		pwlessBytes, _ := os.ReadFile(pwlessPath)
		if _, _, _, decErr := pkcs12.DecodeChain(pwlessBytes, ""); decErr != nil {
			t.Fatalf("DecodeChain(passwordless): %v", decErr)
		}
	})
}

func TestGenTrust_DryRunAndRejectLeafCert(t *testing.T) {
	dir := t.TempDir()

	if _, err := runCobraForTest(t, "gen", "ca", "Trust Test Root CA", "--out-dir", dir); err != nil {
		t.Fatalf("gen root ca: %v", err)
	}
	rootCA := filepath.Join(dir, "root-ca.pem")

	if _, err := runCobraForTest(t, "gen", "self-signed", "leaf.example.local", "-o", filepath.Join(dir, "leaf.pem")); err != nil {
		t.Fatalf("gen leaf cert: %v", err)
	}
	leafCert := filepath.Join(dir, "leaf.pem")

	// 1. Dry-run install JSON
	instOut, err := runCobraForTest(t, "gen", "trust", "install", rootCA, "--dry-run", "--json")
	if ExitCode(err) != 0 {
		t.Fatalf("gen trust install --dry-run --json failed (exit %d): %v\nout=%s", ExitCode(err), err, instOut)
	}
	var parsed genTrustJSON
	if uErr := json.Unmarshal([]byte(instOut), &parsed); uErr != nil {
		t.Fatalf("invalid trust JSON: %v\n%s", uErr, instOut)
	}
	if parsed.Action != "gen-trust-install" || !parsed.DryRun || parsed.Applied || parsed.TrustAction == nil || parsed.Store == "" || parsed.FingerprintSHA256 == "" {
		t.Fatalf("unexpected trust dry-run JSON: %+v", parsed)
	}

	// 2. Dry-run install with --user and -p strict ASCII (unsupported on Linux)
	plainOut, err := runCobraForTest(t, "gen", "trust", "install", rootCA, "--dry-run", "--user", "-p")
	if runtime.GOOS == "linux" {
		if ExitCode(err) != 1 {
			t.Fatalf("expected exit 1 for --user on Linux, got %d (err=%v)\nout=%s", ExitCode(err), err, plainOut)
		}
		if !strings.Contains(strings.ToLower(plainOut), "--user") {
			t.Errorf("expected --user unsupported message on Linux, got:\n%s", plainOut)
		}
	} else {
		if ExitCode(err) != 0 {
			t.Fatalf("gen trust install --dry-run --user -p failed: %v\nout=%s", err, plainOut)
		}
		assertNoLeftPipesOrEmoji(t, "trust-dry-run-plain", plainOut, true)
		if !strings.Contains(plainOut, "DRY RUN") || !strings.Contains(plainOut, "Trust Test Root CA") {
			t.Errorf("unexpected trust dry-run plain output:\n%s", plainOut)
		}
	}

	// 3. Dry-run uninstall JSON
	uninstOut, err := runCobraForTest(t, "gen", "trust", "uninstall", rootCA, "--dry-run", "--json")
	if ExitCode(err) != 0 {
		t.Fatalf("gen trust uninstall --dry-run failed: %v\nout=%s", err, uninstOut)
	}
	if !strings.Contains(uninstOut, `"action": "gen-trust-uninstall"`) {
		t.Errorf("unexpected uninstall JSON:\n%s", uninstOut)
	}

	// 4. Reject non-CA leaf cert!
	rejectOut, rejectErr := runCobraForTest(t, "gen", "trust", "install", leafCert, "--dry-run")
	if ExitCode(rejectErr) != 1 {
		t.Fatalf("expected exit code 1 rejecting non-CA leaf cert, got %d (err=%v)\nout=%s", ExitCode(rejectErr), rejectErr, rejectOut)
	}
	if !strings.Contains(strings.ToLower(rejectOut), "not a ca") {
		t.Errorf("expected 'not a CA' error message, got:\n%s", rejectOut)
	}
}

func TestGenExamplesAndShellCompletions(t *testing.T) {
	// 1. --examples works on gen and every subcommand (even those requiring positional args)
	for _, argv := range [][]string{
		{"gen", "--examples", "-p"},
		{"gen", "init", "--examples", "-p"},
		{"gen", "key", "--examples", "-p"},
		{"gen", "csr", "--examples", "-p"},
		{"gen", "self-signed", "--examples", "-p"},
		{"gen", "ca", "--examples", "-p"},
		{"gen", "sign", "--examples", "-p"},
		{"gen", "bundle", "--examples", "-p"},
		{"gen", "trust", "--examples", "-p"},
		{"gen", "trust", "install", "--examples", "-p"},
	} {
		out, err := runCobraForTest(t, argv...)
		if ExitCode(err) != 0 {
			t.Fatalf("peep %s failed (exit %d): %v", strings.Join(argv, " "), ExitCode(err), err)
		}
		assertNoLeftPipesOrEmoji(t, strings.Join(argv, " "), out, true)
		if !strings.Contains(out, "peep gen") {
			t.Errorf("peep %s output missing gen examples:\n%s", strings.Join(argv, " "), out)
		}
	}

	// 2. Shell completions for --alg, --key-format, --profile, and --format
	origOut := rootCmd.OutOrStdout()
	origErr := rootCmd.ErrOrStderr()
	defer func() {
		rootCmd.SetOut(origOut)
		rootCmd.SetErr(origErr)
		rootCmd.SetArgs(nil)
	}()

	checkComp := func(args []string, want ...string) {
		t.Helper()
		var outBuf, errBuf bytes.Buffer
		rootCmd.SetOut(&outBuf)
		rootCmd.SetErr(&errBuf)
		rootCmd.SetArgs(args)
		if err := rootCmd.Execute(); err != nil {
			t.Fatalf("__complete %v failed: %v", args, err)
		}
		got := outBuf.String()
		for _, w := range want {
			if !strings.Contains(got, w+"\t") {
				t.Errorf("__complete %v missing %q in:\n%s", args, w, got)
			}
		}
	}

	checkComp([]string{"__complete", "gen", "key", "--alg", ""}, "ecdsa-p256", "ecdsa-p384", "ed25519", "rsa-2048", "rsa-4096")
	checkComp([]string{"__complete", "gen", "key", "--key-format", ""}, "pkcs8", "legacy")
	checkComp([]string{"__complete", "gen", "self-signed", "--profile", ""}, "server", "client", "mtls", "code-signing")
	checkComp([]string{"__complete", "gen", "bundle", "--format", ""}, "fullchain", "haproxy", "der", "p12")
}

func TestGenEnterprise_InitTeamDefaultsAndADCSWorkflow(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "gen.yaml")
	t.Setenv("PEEP_GEN_CONFIG", cfgPath)

	// 1. peep gen init scaffolds gen.yaml cleanly in plain-text (-p) strict ASCII mode
	initOut, initErr := runCobraForTest(t, "gen", "init", "-p")
	if ExitCode(initErr) != 0 {
		t.Fatalf("peep gen init failed (exit %d): %v\nout=%s", ExitCode(initErr), initErr, initOut)
	}
	assertNoLeftPipesOrEmoji(t, "gen-init-plain", initOut, true)
	if !strings.Contains(initOut, "GEN DEFAULTS CONFIG CREATED") || !strings.Contains(initOut, "Example Corp") {
		t.Errorf("unexpected gen init output:\n%s", initOut)
	}
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected gen.yaml at %s: %v", cfgPath, err)
	}

	// Refuses to overwrite without --overwrite, succeeds with --overwrite --json
	if _, clobberErr := runCobraForTest(t, "gen", "init"); ExitCode(clobberErr) != 1 {
		t.Fatalf("expected exit 1 on gen init without --overwrite, got %d", ExitCode(clobberErr))
	}
	initJSONOut, initJSONErr := runCobraForTest(t, "gen", "init", "--overwrite", "--json")
	if ExitCode(initJSONErr) != 0 {
		t.Fatalf("peep gen init --overwrite --json failed: %v\nout=%s", initJSONErr, initJSONOut)
	}
	var initParsed genInitJSON
	if err := json.Unmarshal([]byte(initJSONOut), &initParsed); err != nil {
		t.Fatalf("invalid gen init JSON: %v\n%s", err, initJSONOut)
	}
	if initParsed.Action != "gen-init" || initParsed.Path != cfgPath || initParsed.Format != "yaml" || len(initParsed.Profiles) != 4 {
		t.Fatalf("unexpected gen init JSON: %+v", initParsed)
	}

	// 2. peep gen csr '*.apps.cluster.example.com' --team web --adcs (terminal plain-text)
	csrOutDir := filepath.Join(dir, "csr-plain")
	plainCSROut, plainCSRErr := runCobraForTest(t,
		"gen", "csr",
		"*.apps.cluster.example.com", "apps.cluster.example.com", "192.0.2.10",
		"--team", "web",
		"--adcs",
		"--out-dir", csrOutDir,
		"-p",
	)
	if ExitCode(plainCSRErr) != 0 {
		t.Fatalf("peep gen csr --team web --adcs failed (exit %d): %v\nout=%s", ExitCode(plainCSRErr), plainCSRErr, plainCSROut)
	}
	assertNoLeftPipesOrEmoji(t, "gen-csr-adcs-plain", plainCSROut, true)
	if strings.Contains(plainCSROut, "PRIVATE KEY") {
		t.Fatalf("gen csr output leaked PRIVATE KEY:\n%s", plainCSROut)
	}
	wantADCS := "san:dns=*.apps.cluster.example.com&dns=apps.cluster.example.com&ipaddress=192.0.2.10"
	for _, want := range []string{
		"O=Example Corp",
		"OU=Web Services",
		"C=US",
		"ST=California",
		"L=San Francisco",
		"AD CS Attributes:",
		wantADCS,
		"-----BEGIN CERTIFICATE REQUEST-----",
		"-----END CERTIFICATE REQUEST-----",
	} {
		if !strings.Contains(plainCSROut, want) {
			t.Errorf("gen csr --team web --adcs missing %q:\n%s", want, plainCSROut)
		}
	}

	// 3. Offline CSR inspection automatically displays AD CS Attributes (human & JSON)
	genCSRPath := filepath.Join(csrOutDir, "wildcard.apps.cluster.example.com.csr")
	inspectPlain, inspectErr := runCobraForTest(t, genCSRPath, "-p")
	if ExitCode(inspectErr) != 0 {
		t.Fatalf("offline CSR inspect failed: %v\nout=%s", inspectErr, inspectPlain)
	}
	assertNoLeftPipesOrEmoji(t, "csr-inspect-adcs", inspectPlain, true)
	if !strings.Contains(inspectPlain, "AD CS Attributes:") || !strings.Contains(inspectPlain, wantADCS) {
		t.Errorf("offline CSR inspection missing AD CS Attributes:\n%s", inspectPlain)
	}

	inspectJSON, inspectJSONErr := runCobraForTest(t, genCSRPath, "--json")
	if ExitCode(inspectJSONErr) != 0 {
		t.Fatalf("offline CSR inspect --json failed: %v", inspectJSONErr)
	}
	var csrRep jsonCSRReport
	if err := json.Unmarshal([]byte(inspectJSON), &csrRep); err != nil {
		t.Fatalf("Unmarshal(csrRep): %v", err)
	}
	if csrRep.ADCSAttributes != wantADCS {
		t.Errorf("offline CSR JSON adcs_attributes = %q, want %q", csrRep.ADCSAttributes, wantADCS)
	}

	// 4. JSON output includes adcs_attributes & csr_pem (enabled automatically via web profile's adcs: true) without leaking private key
	csrJSONDir := filepath.Join(dir, "csr-json")
	jsonCSROut, jsonCSRErr := runCobraForTest(t,
		"gen", "csr",
		"*.apps.cluster.example.com",
		"--subject-profile", "WEB",
		"--out-dir", csrJSONDir,
		"--json",
	)
	if ExitCode(jsonCSRErr) != 0 {
		t.Fatalf("gen csr --subject-profile WEB --json failed: %v\nout=%s", jsonCSRErr, jsonCSROut)
	}
	if strings.Contains(jsonCSROut, "PRIVATE KEY") {
		t.Fatalf("gen csr JSON leaked PRIVATE KEY:\n%s", jsonCSROut)
	}
	var csrJSON genCSRJSON
	if err := json.Unmarshal([]byte(jsonCSROut), &csrJSON); err != nil {
		t.Fatalf("Unmarshal(csrJSON): %v\n%s", err, jsonCSROut)
	}
	if csrJSON.ADCSAttributes != "san:dns=*.apps.cluster.example.com" {
		t.Errorf("adcs_attributes = %q, want san:dns=*.apps.cluster.example.com", csrJSON.ADCSAttributes)
	}
	if !strings.Contains(csrJSON.CSRPEM, "-----BEGIN CERTIFICATE REQUEST-----") {
		t.Errorf("expected csr_pem populated via web profile adcs:true, got %q", csrJSON.CSRPEM)
	}

	// 5. Explicit CLI flag overrides team OU, --no-config bypasses gen.yaml, and unknown team lists available profiles
	overridePath := filepath.Join(dir, "override.csr")
	ovOut, ovErr := runCobraForTest(t,
		"gen", "csr", "svc.corp.example.com",
		"--team", "web",
		"--ou", "Custom Override Team",
		"-o", overridePath,
		"--json",
	)
	if ExitCode(ovErr) != 0 {
		t.Fatalf("gen csr --ou override failed: %v\nout=%s", ovErr, ovOut)
	}
	if !strings.Contains(ovOut, "OU=Custom Override Team") || !strings.Contains(ovOut, "O=Example Corp") {
		t.Errorf("expected explicit --ou to override team while inheriting O:\n%s", ovOut)
	}

	noCfgPath := filepath.Join(dir, "nocfg.csr")
	noCfgOut, noCfgErr := runCobraForTest(t, "gen", "csr", "plain.corp.example.com", "--no-config", "-o", noCfgPath, "--json")
	if ExitCode(noCfgErr) != 0 {
		t.Fatalf("gen csr --no-config failed: %v\nout=%s", noCfgErr, noCfgOut)
	}
	if strings.Contains(noCfgOut, "Example Corp") {
		t.Errorf("--no-config should ignore gen.yaml defaults:\n%s", noCfgOut)
	}

	badTeamOut, badTeamErr := runCobraForTest(t, "gen", "csr", "svc.corp.example.com", "--team", "ghost")
	if ExitCode(badTeamErr) != 1 {
		t.Fatalf("expected exit 1 for unknown --team, got %d", ExitCode(badTeamErr))
	}
	if !strings.Contains(badTeamOut, "web") || !strings.Contains(badTeamOut, "platform") {
		t.Errorf("expected missing team error to list available profiles:\n%s", badTeamOut)
	}

	// 6. --print-csr prints CSR PEM cleanly without AD CS Attributes line, and includes csr_pem in JSON
	printPath := filepath.Join(dir, "print-only.csr")
	printPlain, printErr := runCobraForTest(t, "gen", "csr", "print.corp.example.com", "--team", "platform", "--print-csr", "-o", printPath, "-p")
	if ExitCode(printErr) != 0 {
		t.Fatalf("gen csr --print-csr failed: %v\nout=%s", printErr, printPlain)
	}
	assertNoLeftPipesOrEmoji(t, "gen-csr-print-only", printPlain, true)
	if !strings.Contains(printPlain, "-----BEGIN CERTIFICATE REQUEST-----") || strings.Contains(printPlain, "AD CS Attributes:") {
		t.Errorf("--print-csr should emit CSR PEM without AD CS Attributes line when adcs is false:\n%s", printPlain)
	}
	printJSON, printJSONErr := runCobraForTest(t, "gen", "csr", "print2.corp.example.com", "--team", "platform", "--print-csr", "-o", filepath.Join(dir, "print-only2.csr"), "--json")
	if ExitCode(printJSONErr) != 0 {
		t.Fatalf("gen csr --print-csr --json failed: %v", printJSONErr)
	}
	var printRes genCSRJSON
	if err := json.Unmarshal([]byte(printJSON), &printRes); err != nil {
		t.Fatalf("Unmarshal(printRes): %v", err)
	}
	if !strings.Contains(printRes.CSRPEM, "-----BEGIN CERTIFICATE REQUEST-----") {
		t.Errorf("expected csr_pem in JSON with --print-csr")
	}

	// 7. gen self-signed, gen ca, and gen sign also honor gen.yaml defaults + --team overrides
	ssOut, ssErr := runCobraForTest(t, "gen", "self-signed", "ss.corp.example.com", "--team", "sre", "-o", filepath.Join(dir, "ss.pem"), "--json")
	if ExitCode(ssErr) != 0 {
		t.Fatalf("gen self-signed --team sre failed: %v\nout=%s", ssErr, ssOut)
	}
	var ssRes genSelfSignedJSON
	if err := json.Unmarshal([]byte(ssOut), &ssRes); err != nil {
		t.Fatalf("Unmarshal(ssRes): %v", err)
	}
	if !strings.Contains(ssRes.Subject, "O=Example Corp") || !strings.Contains(ssRes.Subject, "OU=Site Reliability") || ssRes.KeyMetadata.Algorithm != "rsa-2048" {
		t.Errorf("gen self-signed --team sre did not apply defaults+profile: subj=%q alg=%q", ssRes.Subject, ssRes.KeyMetadata.Algorithm)
	}

	caOut, caErr := runCobraForTest(t, "gen", "ca", "Example Lab Root CA", "--team", "platform", "-o", filepath.Join(dir, "lab-root.pem"), "--json")
	if ExitCode(caErr) != 0 {
		t.Fatalf("gen ca --team platform failed: %v\nout=%s", caErr, caOut)
	}
	var caRes genCAJSON
	if err := json.Unmarshal([]byte(caOut), &caRes); err != nil {
		t.Fatalf("Unmarshal(caRes): %v", err)
	}
	if !strings.Contains(caRes.Subject, "O=Example Corp") || !strings.Contains(caRes.Subject, "OU=Platform Operations") {
		t.Errorf("gen ca --team platform did not apply defaults+profile: subj=%q", caRes.Subject)
	}

	signOut, signErr := runCobraForTest(t,
		"gen", "sign", "leaf.corp.example.com",
		"--ca", caRes.CertPath,
		"--ca-key", caRes.KeyPath,
		"--team", "app",
		"-o", filepath.Join(dir, "leaf-team.pem"),
		"--json",
	)
	if ExitCode(signErr) != 0 {
		t.Fatalf("gen sign --team app failed: %v\nout=%s", signErr, signOut)
	}
	var signRes genSignJSON
	if err := json.Unmarshal([]byte(signOut), &signRes); err != nil {
		t.Fatalf("Unmarshal(signRes): %v", err)
	}
	if !strings.Contains(signRes.Subject, "O=Example Corp") || !strings.Contains(signRes.Subject, "OU=Application Services") {
		t.Errorf("gen sign --team app did not apply defaults+profile: subj=%q", signRes.Subject)
	}
}

func TestGenEnterprise_CSRFromLiveEndpoint(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PEEP_GEN_CONFIG", filepath.Join(dir, "nonexistent-gen.yaml"))

	// Create a live TLS server with an ECDSA P-384 cert containing Subject + SANs.
	srvKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P384): %v", err)
	}
	now := time.Now()
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9001),
		Subject: pkix.Name{
			CommonName:         "portal.corp.example.com",
			Organization:       []string{"Example Corp"},
			OrganizationalUnit: []string{"Legacy Ops"},
			Country:            []string{"US"},
			Province:           []string{"California"},
			Locality:           []string{"San Francisco"},
		},
		DNSNames:    []string{"portal.corp.example.com", "*.portal.corp.example.com"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(60 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvCertDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, &srvKey.PublicKey, srvKey)
	if err != nil {
		t.Fatalf("CreateCertificate(live): %v", err)
	}
	srvPubSHA, _, err := certgen.SPKISHA256(&srvKey.PublicKey)
	if err != nil {
		t.Fatalf("SPKISHA256(live): %v", err)
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvCertDER},
			PrivateKey:  srvKey,
		}},
	}
	srv.StartTLS()
	defer srv.Close()

	liveTarget := srv.Listener.Addr().String()

	// 1. Clone from live endpoint with --ou override, extra --san, and --adcs (--json)
	csrPath := filepath.Join(dir, "live-renew.csr")
	keyPath := filepath.Join(dir, "live-renew.key")
	out, err := runCobraForTest(t,
		"gen", "csr",
		"--from-live", liveTarget,
		"--ou", "Web Services",
		"--san", "new.corp.example.com",
		"--adcs",
		"-o", csrPath,
		"--key-out", keyPath,
		"--json",
	)
	if ExitCode(err) != 0 {
		t.Fatalf("peep gen csr --from-live failed (exit %d): %v\nout=%s", ExitCode(err), err, out)
	}
	if strings.Contains(out, "PRIVATE KEY") {
		t.Fatalf("gen csr --from-live --json leaked PRIVATE KEY:\n%s", out)
	}
	assertMode0600(t, keyPath)

	var res genCSRJSON
	if uErr := json.Unmarshal([]byte(out), &res); uErr != nil {
		t.Fatalf("Unmarshal(from-live): %v\n%s", uErr, out)
	}
	if res.ClonedFrom != liveTarget {
		t.Errorf("cloned_from = %q, want %q", res.ClonedFrom, liveTarget)
	}
	if !res.KeyGenerated || res.KeyMetadata.Algorithm != "ecdsa-p384" {
		t.Errorf("expected freshly generated ecdsa-p384 matching live cert, got generated=%v alg=%q", res.KeyGenerated, res.KeyMetadata.Algorithm)
	}
	if res.KeyMetadata.PublicKeySHA256 == srvPubSHA {
		t.Fatal("SECURITY FAILURE: --from-live must generate a brand-new key, not reuse server key")
	}
	if res.CSR == nil || res.CSR.CommonName != "portal.corp.example.com" {
		t.Fatalf("unexpected cloned CSR: %+v", res.CSR)
	}
	if !strings.Contains(res.CSR.Subject, "O=Example Corp") || !strings.Contains(res.CSR.Subject, "OU=Web Services") {
		t.Errorf("expected cloned O and overridden OU in Subject, got %q", res.CSR.Subject)
	}
	gotDNS := strings.Join(res.CSR.DNSNames, ",")
	if gotDNS != "portal.corp.example.com,*.portal.corp.example.com,new.corp.example.com" {
		t.Errorf("cloned DNSNames = %q, want portal + wildcard + new", gotDNS)
	}
	wantADCS := "san:dns=portal.corp.example.com&dns=*.portal.corp.example.com&dns=new.corp.example.com&ipaddress=127.0.0.1"
	if res.ADCSAttributes != wantADCS {
		t.Errorf("adcs_attributes = %q, want %q", res.ADCSAttributes, wantADCS)
	}
	if !strings.Contains(res.CSRPEM, "-----BEGIN CERTIFICATE REQUEST-----") {
		t.Errorf("expected csr_pem when --adcs is set")
	}

	// 2. Weak RSA-1024 live cert upgrades cleanly to rsa-2048 and notes it
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(1024): %v", err)
	}
	weakTmpl := *srvTmpl
	weakTmpl.SerialNumber = big.NewInt(9002)
	weakTmpl.Subject.CommonName = "legacy.corp.example.com"
	weakTmpl.DNSNames = []string{"legacy.corp.example.com"}
	weakTmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	weakDER, err := x509.CreateCertificate(rand.Reader, &weakTmpl, &weakTmpl, &weakKey.PublicKey, weakKey)
	if err != nil {
		t.Fatalf("CreateCertificate(weak): %v", err)
	}
	weakSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	weakSrv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{weakDER},
			PrivateKey:  weakKey,
		}},
	}
	weakSrv.StartTLS()
	defer weakSrv.Close()

	weakCSRPath := filepath.Join(dir, "weak-upgrade.csr")
	weakOut, weakErr := runCobraForTest(t,
		"gen", "csr",
		"--from-live", weakSrv.Listener.Addr().String(),
		"-o", weakCSRPath,
		"--json",
	)
	if ExitCode(weakErr) != 0 {
		t.Fatalf("gen csr --from-live (weak RSA) failed: %v\nout=%s", weakErr, weakOut)
	}
	var weakRes genCSRJSON
	if err := json.Unmarshal([]byte(weakOut), &weakRes); err != nil {
		t.Fatalf("Unmarshal(weakRes): %v", err)
	}
	if weakRes.KeyMetadata.Algorithm != "rsa-2048" {
		t.Errorf("expected weak RSA-1024 to upgrade to rsa-2048, got %q", weakRes.KeyMetadata.Algorithm)
	}
	if len(weakRes.Notes) == 0 || !strings.Contains(weakRes.Notes[0], "1024") {
		t.Errorf("expected weak RSA upgrade note in JSON notes, got %v", weakRes.Notes)
	}

	// 3. Precedence with gen.yaml: cloned live cert overrides default:, while explicit --team overrides cloned cert OU
	cfgPath := filepath.Join(dir, "precedence-gen.yaml")
	sampleYAML, _ := certgen.RenderSampleGenConfig("yaml")
	if err := os.WriteFile(cfgPath, sampleYAML, 0o644); err != nil {
		t.Fatalf("WriteFile(precedence-gen.yaml): %v", err)
	}
	t.Setenv("PEEP_GEN_CONFIG", cfgPath)

	// Without --team: live cert OU ("Legacy Ops") and live cert Alg (ecdsa-p384) override gen.yaml default:
	liveDefaultOut, liveDefaultErr := runCobraForTest(t,
		"gen", "csr",
		"--from-live", liveTarget,
		"-o", filepath.Join(dir, "live-def.csr"),
		"--json",
	)
	if ExitCode(liveDefaultErr) != 0 {
		t.Fatalf("gen csr --from-live with default gen.yaml failed: %v\nout=%s", liveDefaultErr, liveDefaultOut)
	}
	var liveDefRes genCSRJSON
	if err := json.Unmarshal([]byte(liveDefaultOut), &liveDefRes); err != nil {
		t.Fatalf("Unmarshal(liveDefRes): %v", err)
	}
	if !strings.Contains(liveDefRes.CSR.Subject, "OU=Legacy Ops") || liveDefRes.KeyMetadata.Algorithm != "ecdsa-p384" {
		t.Errorf("expected live cert OU and alg to override default:, got subj=%q alg=%q", liveDefRes.CSR.Subject, liveDefRes.KeyMetadata.Algorithm)
	}

	// With --team web: team OU ("Web Services") and adcs:true override cloned live cert OU while preserving live cert alg (ecdsa-p384)
	liveTeamOut, liveTeamErr := runCobraForTest(t,
		"gen", "csr",
		"--from-live", liveTarget,
		"--team", "web",
		"-o", filepath.Join(dir, "live-team.csr"),
		"-p",
	)
	if ExitCode(liveTeamErr) != 0 {
		t.Fatalf("gen csr --from-live --team web failed: %v\nout=%s", liveTeamErr, liveTeamOut)
	}
	assertNoLeftPipesOrEmoji(t, "gen-csr-from-live-team-plain", liveTeamOut, true)
	for _, want := range []string{"Cloned From:", liveTarget, "OU=Web Services", "AD CS Attributes:", "-----BEGIN CERTIFICATE REQUEST-----"} {
		if !strings.Contains(liveTeamOut, want) {
			t.Errorf("gen csr --from-live --team web plain output missing %q:\n%s", want, liveTeamOut)
		}
	}

	// 4. Mutual exclusion with --from-cert
	if _, mutexErr := runCobraForTest(t, "gen", "csr", "--from-live", liveTarget, "--from-cert", csrPath); ExitCode(mutexErr) != 1 {
		t.Fatalf("expected exit 1 when combining --from-live and --from-cert, got %d", ExitCode(mutexErr))
	}
}

func TestGenEnterprise_PKCS7InspectAndBundle(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PEEP_GEN_CONFIG", filepath.Join(dir, "nonexistent-gen.yaml"))

	if !hasCertFileExtension("certnew.p7b") || !hasCertFileExtension("bundle.p7c") {
		t.Fatal("expected .p7b and .p7c to be recognized by hasCertFileExtension")
	}

	// Build Root -> Intermediate -> Leaf chain via peep gen
	if _, err := runCobraForTest(t, "gen", "ca", "Enterprise Test Root CA", "--out-dir", dir); err != nil {
		t.Fatalf("gen root ca: %v", err)
	}
	rootPath := filepath.Join(dir, "root-ca.pem")
	rootKeyPath := filepath.Join(dir, "root-ca.key")

	if _, err := runCobraForTest(t, "gen", "ca", "Enterprise Test Issuing CA", "--ca", rootPath, "--ca-key", rootKeyPath, "--out-dir", dir); err != nil {
		t.Fatalf("gen inter ca: %v", err)
	}
	interPath := filepath.Join(dir, "intermediate-ca.pem")
	interKeyPath := filepath.Join(dir, "intermediate-ca.key")

	if _, err := runCobraForTest(t, "gen", "sign", "app.corp.example.com", "--ca", interPath, "--ca-key", interKeyPath, "--out-dir", dir); err != nil {
		t.Fatalf("gen sign leaf: %v", err)
	}
	leafPath := filepath.Join(dir, "app.corp.example.com.pem")
	leafKeyPath := filepath.Join(dir, "app.corp.example.com.key")

	leafCerts, _, _ := analyzer.LoadLocalCertificates(leafPath)
	interCerts, _, _ := analyzer.LoadLocalCertificates(interPath)
	rootCerts, _, _ := analyzer.LoadLocalCertificates(rootPath)

	// Write DER PKCS#7 chain [leaf, inter] simulating AD CS download
	p7bDER, err := certgen.BuildPKCS7DER([]*x509.Certificate{leafCerts[0], interCerts[0]})
	if err != nil {
		t.Fatalf("BuildPKCS7DER: %v", err)
	}
	p7bPath := filepath.Join(dir, "chain.p7b")
	if err := os.WriteFile(p7bPath, p7bDER, 0o644); err != nil {
		t.Fatalf("WriteFile(chain.p7b): %v", err)
	}

	// Also write full 3-cert .p7b [root, inter, leaf] (out-of-order + root included) to test bundle wire ordering
	p7bFullDER, err := certgen.BuildPKCS7DER([]*x509.Certificate{rootCerts[0], interCerts[0], leafCerts[0]})
	if err != nil {
		t.Fatalf("BuildPKCS7DER(full): %v", err)
	}
	p7bFullPath := filepath.Join(dir, "certnew-full.p7b")
	if err := os.WriteFile(p7bFullPath, p7bFullDER, 0o644); err != nil {
		t.Fatalf("WriteFile(certnew-full.p7b): %v", err)
	}

	// 1. Inspect .p7b directly with peep + private key + --ca-bundle + --internal-ca
	inspectOut, inspectErr := runCobraForTest(t,
		p7bPath,
		"-k", leafKeyPath,
		"--ca-bundle", rootPath,
		"--sni", "app.corp.example.com",
		"--internal-ca",
		"--fail",
		"--json",
	)
	if ExitCode(inspectErr) != 0 {
		t.Fatalf("peep ./chain.p7b failed (exit %d): %v\nout=%s", ExitCode(inspectErr), inspectErr, inspectOut)
	}
	var inspected map[string]any
	if err := json.Unmarshal([]byte(inspectOut), &inspected); err != nil {
		t.Fatalf("Unmarshal(inspect .p7b): %v\n%s", err, inspectOut)
	}
	if inspected["overall_status"] != "pass" {
		t.Fatalf("expected overall_status=pass on .p7b, got %v\n%s", inspected["overall_status"], inspectOut)
	}
	targetMap, _ := inspected["target"].(map[string]any)
	if targetMap["protocol"] != "Local PKCS7 File" {
		t.Errorf("expected protocol 'Local PKCS7 File', got %v", targetMap["protocol"])
	}
	keyMatchMap, _ := inspected["key_match"].(map[string]any)
	if matched, _ := keyMatchMap["matched"].(bool); !matched {
		t.Errorf("expected key_match.matched=true on .p7b, got %v", keyMatchMap)
	}

	// 2. peep gen bundle --cert ./certnew-full.p7b --format fullchain unpacks, sorts wire-order, and strips root
	fullchainOut := filepath.Join(dir, "unpacked-fullchain.pem")
	fcOut, fcErr := runCobraForTest(t,
		"gen", "bundle",
		"--cert", p7bFullPath,
		"--format", "fullchain",
		"-o", fullchainOut,
		"--json",
	)
	if ExitCode(fcErr) != 0 {
		t.Fatalf("gen bundle fullchain from .p7b failed: %v\nout=%s", fcErr, fcOut)
	}
	unpacked, format, loadErr := analyzer.LoadLocalCertificates(fullchainOut)
	if loadErr != nil || format != "PEM" || len(unpacked) != 2 {
		t.Fatalf("unpacked fullchain: err=%v format=%q len=%d (want PEM, 2)", loadErr, format, len(unpacked))
	}
	if unpacked[0].Subject.CommonName != "app.corp.example.com" || unpacked[1].Subject.CommonName != "Enterprise Test Issuing CA" {
		t.Fatalf("unexpected wire order from .p7b: [0]=%q [1]=%q", unpacked[0].Subject.CommonName, unpacked[1].Subject.CommonName)
	}

	// 3. peep gen bundle --cert ./certnew-full.p7b -k ./leaf.key --format p12 builds valid PKCS#12
	t.Setenv("PEEP_P7B_P12_PASS", "p7b-to-p12-pass!")
	p12Out := filepath.Join(dir, "from-p7b.p12")
	p12JSON, p12Err := runCobraForTest(t,
		"gen", "bundle",
		"--cert", p7bFullPath,
		"-k", leafKeyPath,
		"--format", "p12",
		"--p12-password-env", "PEEP_P7B_P12_PASS",
		"-o", p12Out,
		"--json",
	)
	if ExitCode(p12Err) != 0 {
		t.Fatalf("gen bundle p12 from .p7b failed: %v\nout=%s", p12Err, p12JSON)
	}
	if strings.Contains(p12JSON, "PRIVATE KEY") || strings.Contains(p12JSON, "p7b-to-p12-pass!") {
		t.Fatalf("p12 JSON leaked sensitive material:\n%s", p12JSON)
	}
	assertMode0600(t, p12Out)
	rawP12, _ := os.ReadFile(p12Out)
	priv, leaf, caCerts, decErr := pkcs12.DecodeChain(rawP12, "p7b-to-p12-pass!")
	if decErr != nil || priv == nil || leaf == nil || leaf.Subject.CommonName != "app.corp.example.com" || len(caCerts) != 2 {
		t.Fatalf("DecodeChain(p12 from p7b): err=%v leaf=%v caLen=%d", decErr, leaf, len(caCerts))
	}
}
