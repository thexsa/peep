package certgen

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGeneratePrivateKey_AllSupportedAlgorithms(t *testing.T) {
	cases := []struct {
		alg         KeyAlgorithm
		wantAlg     string
		wantKeyType string
		wantBits    int
	}{
		{alg: "", wantAlg: "ecdsa-p256", wantKeyType: "ECDSA P-256", wantBits: 256},
		{alg: KeyAlgECDSAP256, wantAlg: "ecdsa-p256", wantKeyType: "ECDSA P-256", wantBits: 256},
		{alg: KeyAlgECDSAP384, wantAlg: "ecdsa-p384", wantKeyType: "ECDSA P-384", wantBits: 384},
		{alg: KeyAlgECDSAP521, wantAlg: "ecdsa-p521", wantKeyType: "ECDSA P-521", wantBits: 521},
		{alg: KeyAlgEd25519, wantAlg: "ed25519", wantKeyType: "Ed25519", wantBits: 256},
		{alg: KeyAlgRSA2048, wantAlg: "rsa-2048", wantKeyType: "RSA", wantBits: 2048},
		{alg: KeyAlgRSA3072, wantAlg: "rsa-3072", wantKeyType: "RSA", wantBits: 3072},
		{alg: KeyAlgRSA4096, wantAlg: "rsa-4096", wantKeyType: "RSA", wantBits: 4096},
	}

	for _, tc := range cases {
		name := string(tc.alg)
		if name == "" {
			name = "default"
		}
		t.Run(name, func(t *testing.T) {
			signer, meta, err := GeneratePrivateKey(tc.alg)
			if err != nil {
				t.Fatalf("GeneratePrivateKey(%q): %v", tc.alg, err)
			}
			if signer == nil {
				t.Fatal("expected non-nil signer")
			}
			if meta.Algorithm != tc.wantAlg {
				t.Errorf("Algorithm=%q, want %q", meta.Algorithm, tc.wantAlg)
			}
			if meta.KeyType != tc.wantKeyType {
				t.Errorf("KeyType=%q, want %q", meta.KeyType, tc.wantKeyType)
			}
			if meta.KeyBits != tc.wantBits {
				t.Errorf("KeyBits=%d, want %d", meta.KeyBits, tc.wantBits)
			}
			if meta.Format != string(KeyFormatPKCS8) || meta.Encrypted {
				t.Errorf("unexpected default format/encrypted: %+v", meta)
			}
			if len(meta.PublicKeySHA256) != 64 {
				t.Errorf("expected 64-char hex SPKI SHA-256, got %q", meta.PublicKeySHA256)
			}
			if meta.PublicKeyPin == "" {
				t.Error("expected non-empty base64 SPKI pin")
			}

			// Verify SPKISHA256 and PublicKeyPEM match metadata.
			hexStr, pinB64, err := SPKISHA256(signer.Public())
			if err != nil {
				t.Fatalf("SPKISHA256: %v", err)
			}
			if hexStr != meta.PublicKeySHA256 || pinB64 != meta.PublicKeyPin {
				t.Errorf("SPKISHA256 mismatch: got (%s, %s), meta has (%s, %s)",
					hexStr, pinB64, meta.PublicKeySHA256, meta.PublicKeyPin)
			}

			pubPEM, err := PublicKeyPEM(signer.Public())
			if err != nil {
				t.Fatalf("PublicKeyPEM: %v", err)
			}
			blk, _ := pem.Decode(pubPEM)
			if blk == nil || blk.Type != "PUBLIC KEY" {
				t.Fatalf("unexpected public key PEM block: %v", blk)
			}
			parsedPub, err := x509.ParsePKIXPublicKey(blk.Bytes)
			if err != nil || !publicKeysEqual(parsedPub, signer.Public()) {
				t.Fatalf("parsed public key did not match signer public key (err=%v)", err)
			}

			// Verify JSON metadata never contains private key PEM markers.
			rawJSON, err := json.Marshal(meta)
			if err != nil {
				t.Fatalf("json.Marshal(meta): %v", err)
			}
			if strings.Contains(string(rawJSON), "PRIVATE KEY") {
				t.Fatalf("KeyMetadata JSON leaked private key material: %s", rawJSON)
			}
		})
	}
}

func TestGeneratePrivateKey_RejectWeakAndUnknown(t *testing.T) {
	badAlgs := []KeyAlgorithm{
		"rsa-512",
		"rsa-1024",
		"rsa-1536",
		"dsa-2048",
		"ecdsa-p192",
		"unknown-alg",
	}
	for _, alg := range badAlgs {
		if _, _, err := GeneratePrivateKey(alg); err == nil {
			t.Errorf("expected GeneratePrivateKey(%q) to fail", alg)
		}
	}
}

func TestEncodeAndLoadPrivateKey_FormatsAndPBES2RoundTrip(t *testing.T) {
	dir := t.TempDir()
	passphrase := []byte("correct-horse-battery-staple-42!")

	algs := []struct {
		alg            KeyAlgorithm
		wantLegacyType string
	}{
		{KeyAlgECDSAP256, "EC PRIVATE KEY"},
		{KeyAlgRSA2048, "RSA PRIVATE KEY"},
		{KeyAlgEd25519, "PRIVATE KEY"}, // Ed25519 always uses PKCS#8
	}

	for _, tc := range algs {
		t.Run(string(tc.alg), func(t *testing.T) {
			signer, origMeta, err := GeneratePrivateKey(tc.alg)
			if err != nil {
				t.Fatalf("GeneratePrivateKey: %v", err)
			}

			// 1. Unencrypted PKCS#8 PEM round-trip.
			pkcs8PEM, err := EncodePrivateKeyPEM(signer, KeyFormatPKCS8, nil)
			if err != nil {
				t.Fatalf("EncodePrivateKeyPEM(pkcs8): %v", err)
			}
			blk, _ := pem.Decode(pkcs8PEM)
			if blk == nil || blk.Type != "PRIVATE KEY" {
				t.Fatalf("expected PRIVATE KEY PEM block, got %v", blk)
			}
			pkcs8Path := filepath.Join(dir, string(tc.alg)+"-pkcs8.pem")
			if err := WriteFileAtomic(pkcs8Path, pkcs8PEM, 0o600, true); err != nil {
				t.Fatalf("WriteFileAtomic: %v", err)
			}
			loaded, loadedMeta, err := LoadPrivateKey(pkcs8Path, nil)
			if err != nil {
				t.Fatalf("LoadPrivateKey(pkcs8): %v", err)
			}
			assertSameSigner(t, signer, loaded, origMeta, loadedMeta, "pkcs8", false)

			// 2. Unencrypted Legacy PEM round-trip.
			legacyPEM, err := EncodePrivateKeyPEM(signer, KeyFormatLegacy, nil)
			if err != nil {
				t.Fatalf("EncodePrivateKeyPEM(legacy): %v", err)
			}
			blk, _ = pem.Decode(legacyPEM)
			if blk == nil || blk.Type != tc.wantLegacyType {
				t.Fatalf("expected %q PEM block, got %v", tc.wantLegacyType, blk)
			}
			legacyPath := filepath.Join(dir, string(tc.alg)+"-legacy.pem")
			if err := WriteFileAtomic(legacyPath, legacyPEM, 0o600, true); err != nil {
				t.Fatalf("WriteFileAtomic: %v", err)
			}
			loaded, loadedMeta, err = LoadPrivateKey(legacyPath, nil)
			if err != nil {
				t.Fatalf("LoadPrivateKey(legacy): %v", err)
			}
			wantFmt := "legacy"
			if tc.alg == KeyAlgEd25519 {
				wantFmt = "pkcs8"
			}
			assertSameSigner(t, signer, loaded, origMeta, loadedMeta, wantFmt, false)

			// 3. Raw DER round-trip.
			rawDER, err := x509.MarshalPKCS8PrivateKey(signer)
			if err != nil {
				t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
			}
			derPath := filepath.Join(dir, string(tc.alg)+".der")
			if err := WriteFileAtomic(derPath, rawDER, 0o600, true); err != nil {
				t.Fatalf("WriteFileAtomic(der): %v", err)
			}
			loaded, loadedMeta, err = LoadPrivateKey(derPath, nil)
			if err != nil {
				t.Fatalf("LoadPrivateKey(der): %v", err)
			}
			assertSameSigner(t, signer, loaded, origMeta, loadedMeta, "pkcs8", false)

			// 4. Encrypted PBES2 PKCS#8 PEM round-trip.
			encPEM, err := EncodePrivateKeyPEM(signer, KeyFormatPKCS8, passphrase)
			if err != nil {
				t.Fatalf("EncodePrivateKeyPEM(encrypted): %v", err)
			}
			blk, _ = pem.Decode(encPEM)
			if blk == nil || blk.Type != "ENCRYPTED PRIVATE KEY" {
				t.Fatalf("expected ENCRYPTED PRIVATE KEY PEM block, got %v", blk)
			}
			encPath := filepath.Join(dir, string(tc.alg)+"-enc.pem")
			if err := WriteFileAtomic(encPath, encPEM, 0o600, true); err != nil {
				t.Fatalf("WriteFileAtomic(enc): %v", err)
			}

			// Missing passphrase must fail cleanly.
			if _, _, err := LoadPrivateKey(encPath, nil); err == nil {
				t.Fatal("expected error loading encrypted key without passphrase")
			}

			// Wrong passphrase must fail cleanly.
			if _, _, err := LoadPrivateKey(encPath, []byte("wrong-passphrase")); err == nil {
				t.Fatal("expected error loading encrypted key with wrong passphrase")
			}

			// Correct passphrase must decrypt and match original key.
			loaded, loadedMeta, err = LoadPrivateKey(encPath, passphrase)
			if err != nil {
				t.Fatalf("LoadPrivateKey(encrypted): %v", err)
			}
			assertSameSigner(t, signer, loaded, origMeta, loadedMeta, "pkcs8", true)
		})
	}
}

func TestPBES2_OpenSSLInterop(t *testing.T) {
	opensslBin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl binary not found in PATH")
	}

	dir := t.TempDir()
	pass := "peep-interop-pass-2026!"

	// 1. peep encrypts -> OpenSSL decrypts.
	signer, origMeta, err := GeneratePrivateKey(KeyAlgECDSAP256)
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	encPEM, err := EncodePrivateKeyPEM(signer, KeyFormatPKCS8, []byte(pass))
	if err != nil {
		t.Fatalf("EncodePrivateKeyPEM: %v", err)
	}
	peepEncPath := filepath.Join(dir, "peep-enc.pem")
	if err := WriteFileAtomic(peepEncPath, encPEM, 0o600, true); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}

	cmd := exec.Command(opensslBin, "pkey", "-in", peepEncPath, "-passin", "pass:"+pass, "-pubout")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("openssl failed to decrypt peep PBES2 key: %v\noutput: %s", err, out)
	}
	wantPubPEM, err := PublicKeyPEM(signer.Public())
	if err != nil {
		t.Fatalf("PublicKeyPEM: %v", err)
	}
	gotPubPEM := bytes.TrimSpace(bytes.ReplaceAll(out, []byte("\r\n"), []byte("\n")))
	wantPubNorm := bytes.TrimSpace(bytes.ReplaceAll(wantPubPEM, []byte("\r\n"), []byte("\n")))
	if !bytes.Equal(gotPubPEM, wantPubNorm) {
		t.Fatalf("openssl decrypted public key mismatch:\ngot:\n%s\nwant:\n%s", out, wantPubPEM)
	}

	// 2. OpenSSL encrypts (PBES2) -> peep decrypts.
	osslEncPath := filepath.Join(dir, "ossl-enc.pem")
	plainPath := filepath.Join(dir, "plain.pem")
	plainPEM, err := EncodePrivateKeyPEM(signer, KeyFormatPKCS8, nil)
	if err != nil {
		t.Fatalf("EncodePrivateKeyPEM(plain): %v", err)
	}
	if err := WriteFileAtomic(plainPath, plainPEM, 0o600, true); err != nil {
		t.Fatalf("WriteFileAtomic(plain): %v", err)
	}
	cmd = exec.Command(opensslBin, "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-v2prf", "hmacWithSHA256",
		"-in", plainPath, "-out", osslEncPath, "-passout", "pass:"+pass)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl pkcs8 -topk8 failed: %v\noutput: %s", err, out)
	}

	loaded, loadedMeta, err := LoadPrivateKey(osslEncPath, []byte(pass))
	if err != nil {
		t.Fatalf("peep LoadPrivateKey failed on OpenSSL PBES2 key: %v", err)
	}
	assertSameSigner(t, signer, loaded, origMeta, loadedMeta, "pkcs8", true)
}

func TestLoadPrivateKey_RejectsOpenSSHAndLegacyEncrypted(t *testing.T) {
	dir := t.TempDir()

	sshPath := filepath.Join(dir, "id_ed25519")
	_ = os.WriteFile(sshPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600)
	if _, _, err := LoadPrivateKey(sshPath, nil); err == nil || !strings.Contains(err.Error(), "OpenSSH") {
		t.Fatalf("expected OpenSSH rejection error, got: %v", err)
	}

	legacyEncPath := filepath.Join(dir, "legacy-enc.pem")
	_ = os.WriteFile(legacyEncPath, []byte("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"), 0o600)
	if _, _, err := LoadPrivateKey(legacyEncPath, []byte("pass")); err == nil || !strings.Contains(err.Error(), "deprecated") {
		t.Fatalf("expected legacy encrypted PEM rejection error, got: %v", err)
	}
}

func assertSameSigner(t *testing.T, orig, loaded crypto.Signer, origMeta, loadedMeta KeyMetadata, wantFmt string, wantEncrypted bool) {
	t.Helper()
	if !publicKeysEqual(orig.Public(), loaded.Public()) {
		t.Fatal("loaded key public key does not match original")
	}
	if loadedMeta.PublicKeySHA256 != origMeta.PublicKeySHA256 {
		t.Errorf("PublicKeySHA256=%q, want %q", loadedMeta.PublicKeySHA256, origMeta.PublicKeySHA256)
	}
	if loadedMeta.Format != wantFmt {
		t.Errorf("Format=%q, want %q", loadedMeta.Format, wantFmt)
	}
	if loadedMeta.Encrypted != wantEncrypted {
		t.Errorf("Encrypted=%v, want %v", loadedMeta.Encrypted, wantEncrypted)
	}
}
