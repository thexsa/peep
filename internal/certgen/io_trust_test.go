package certgen

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteFileAtomic_PermissionsAndNoClobber(t *testing.T) {
	dir := t.TempDir()
	nestedPath := filepath.Join(dir, "a", "b", "c", "private.key")
	secretV1 := []byte("secret-key-v1")
	secretV2 := []byte("secret-key-v2-replacement")

	// Creates parent directories and writes with 0600 permissions.
	if err := WriteFileAtomic(nestedPath, secretV1, 0o600, false); err != nil {
		t.Fatalf("WriteFileAtomic(create): %v", err)
	}
	got, err := os.ReadFile(nestedPath)
	if err != nil || !bytes.Equal(got, secretV1) {
		t.Fatalf("content mismatch after create: err=%v got=%q", err, got)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(nestedPath)
		if err != nil {
			t.Fatalf("os.Stat: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions on private key, got %04o", fi.Mode().Perm())
		}
	}

	// Refuses to clobber existing file when overwrite == false.
	err = WriteFileAtomic(nestedPath, secretV2, 0o600, false)
	if err == nil {
		t.Fatal("expected WriteFileAtomic(overwrite=false) to refuse clobbering existing file")
	}
	if !strings.Contains(err.Error(), "--overwrite") {
		t.Errorf("expected error to advise --overwrite, got: %v", err)
	}
	got, _ = os.ReadFile(nestedPath)
	if !bytes.Equal(got, secretV1) {
		t.Fatalf("original file was modified despite overwrite=false")
	}

	// Replaces atomically when overwrite == true, retaining 0600 mode.
	if err := WriteFileAtomic(nestedPath, secretV2, 0o600, true); err != nil {
		t.Fatalf("WriteFileAtomic(overwrite=true): %v", err)
	}
	got, _ = os.ReadFile(nestedPath)
	if !bytes.Equal(got, secretV2) {
		t.Fatalf("expected updated contents %q, got %q", secretV2, got)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(nestedPath)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions after overwrite, got %04o", fi.Mode().Perm())
		}
	}

	// Rejects directory target.
	if err := WriteFileAtomic(dir, secretV1, 0o600, true); err == nil {
		t.Fatal("expected WriteFileAtomic on directory path to fail")
	}
}

func TestZeroBytes(t *testing.T) {
	buf := []byte("super-secret-private-key-material")
	ZeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte at index %d was not zeroed: %d", i, b)
		}
	}
}

func TestPlanTrustInstallAndUninstall_ValidCAvsNonCALeaf(t *testing.T) {
	dir := t.TempDir()

	// Valid Root CA.
	caSigner, _, err := GeneratePrivateKey(KeyAlgECDSAP256)
	if err != nil {
		t.Fatalf("GeneratePrivateKey(ca): %v", err)
	}
	_, caPEM, _, err := GenerateCA(CAConfig{
		Subject: SubjectSpec{CommonName: "Peep Test Root CA"},
		Signer:  caSigner,
	})
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	caPath := filepath.Join(dir, "root-ca.pem")
	if err := WriteFileAtomic(caPath, caPEM, 0o644, true); err != nil {
		t.Fatalf("WriteFileAtomic(ca): %v", err)
	}

	installPlan, err := PlanTrustInstall(caPath)
	if err != nil {
		t.Fatalf("PlanTrustInstall(valid CA): %v", err)
	}
	if installPlan.OS != runtime.GOOS {
		t.Errorf("OS=%q, want %q", installPlan.OS, runtime.GOOS)
	}
	if installPlan.Store == "" || installPlan.FingerprintSHA1 == "" || installPlan.FingerprintSHA256 == "" {
		t.Errorf("incomplete TrustAction plan: %+v", installPlan)
	}

	uninstallPlan, err := PlanTrustUninstall(caPath)
	if err != nil {
		t.Fatalf("PlanTrustUninstall(valid CA): %v", err)
	}
	if uninstallPlan.OS != runtime.GOOS || uninstallPlan.Store == "" {
		t.Errorf("incomplete uninstall TrustAction plan: %+v", uninstallPlan)
	}

	if runtime.GOOS == "darwin" {
		if !installPlan.NeedsAdmin || len(installPlan.Command) == 0 || filepath.Base(installPlan.Command[0]) != "security" || !filepath.IsAbs(installPlan.Command[0]) {
			t.Errorf("unexpected darwin system trust plan: %+v", installPlan)
		}
		if !strings.Contains(strings.Join(installPlan.Command, " "), "-r trustRoot") {
			t.Errorf("expected self-signed root CA on darwin to use -r trustRoot: %v", installPlan.Command)
		}
		if !strings.Contains(uninstallPlan.Notes, "'/Library/Keychains/System.keychain'") {
			t.Errorf("expected shell-quoted keychain path in darwin uninstall notes, got: %q", uninstallPlan.Notes)
		}
		userPlan, err := PlanTrustInstallWithOptions(caPath, TrustOptions{UserStore: true})
		if err != nil {
			t.Fatalf("PlanTrustInstallWithOptions(user): %v", err)
		}
		if userPlan.NeedsAdmin || !strings.Contains(userPlan.Store, "login.keychain") {
			t.Errorf("unexpected darwin user trust plan: %+v", userPlan)
		}

		// Non-self-signed Intermediate CA on macOS must use -r trustAsRoot.
		interSigner, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
		rootCerts, _ := parseFirstCert(caPEM, caPath)
		_, interPEM, _, err := GenerateCA(CAConfig{
			Subject:      SubjectSpec{CommonName: "Peep Test Issuing CA"},
			Signer:       interSigner,
			ParentCert:   rootCerts,
			ParentSigner: caSigner,
		})
		if err != nil {
			t.Fatalf("GenerateCA(intermediate): %v", err)
		}
		interPath := filepath.Join(dir, "inter-ca.pem")
		if err := WriteFileAtomic(interPath, interPEM, 0o644, true); err != nil {
			t.Fatalf("WriteFileAtomic(inter): %v", err)
		}
		interPlan, err := PlanTrustInstall(interPath)
		if err != nil {
			t.Fatalf("PlanTrustInstall(intermediate): %v", err)
		}
		if !strings.Contains(strings.Join(interPlan.Command, " "), "-r trustAsRoot") {
			t.Errorf("expected non-self-signed intermediate CA on darwin to use -r trustAsRoot: %v", interPlan.Command)
		}
	}

	if runtime.GOOS == "linux" {
		if _, err := PlanTrustInstallWithOptions(caPath, TrustOptions{UserStore: true}); err == nil {
			t.Errorf("expected PlanTrustInstallWithOptions(UserStore=true) to fail on Linux")
		}
		if _, err := PlanTrustUninstallWithOptions(caPath, TrustOptions{UserStore: true}); err == nil {
			t.Errorf("expected PlanTrustUninstallWithOptions(UserStore=true) to fail on Linux")
		}
	}

	// Non-CA self-signed leaf certificate MUST be rejected!
	leafSigner, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
	leafSANs, _ := ClassifySANs([]string{"leaf.example.com"})
	_, leafPEM, err := GenerateSelfSigned(CertConfig{
		SANs:    leafSANs,
		Profile: ProfileServer,
		Signer:  leafSigner,
	})
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	leafPath := filepath.Join(dir, "leaf.pem")
	_ = WriteFileAtomic(leafPath, leafPEM, 0o644, true)

	if _, err := PlanTrustInstall(leafPath); err == nil || !strings.Contains(err.Error(), "not a CA") {
		t.Fatalf("expected PlanTrustInstall to reject non-CA leaf cert, got: %v", err)
	}
	if _, err := PlanTrustUninstall(leafPath); err == nil || !strings.Contains(err.Error(), "not a CA") {
		t.Fatalf("expected PlanTrustUninstall to reject non-CA leaf cert, got: %v", err)
	}
}

func TestWriteValidatedTrustTempFile_AndShellQuote(t *testing.T) {
	pemData := []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	tmpPath, cleanup, err := writeValidatedTrustTempFile(pemData)
	if err != nil {
		t.Fatalf("writeValidatedTrustTempFile: %v", err)
	}
	got, err := os.ReadFile(tmpPath)
	if err != nil || !bytes.Equal(got, pemData) {
		t.Fatalf("temp file mismatch: err=%v got=%q", err, got)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(tmpPath); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("expected 0600 temp cert file, got fi=%v err=%v", fi, err)
		}
		if di, err := os.Stat(filepath.Dir(tmpPath)); err != nil || di.Mode().Perm() != 0o700 {
			t.Errorf("expected 0700 temp cert dir, got di=%v err=%v", di, err)
		}
	}
	cleanup()
	if _, err := os.Stat(filepath.Dir(tmpPath)); !os.IsNotExist(err) {
		t.Errorf("expected temp dir to be removed on cleanup, stat err=%v", err)
	}

	if q := shellQuotePOSIX("/Users/Jane O'Connor/Library/Keychains/login.keychain-db"); q != `'/Users/Jane O'"'"'Connor/Library/Keychains/login.keychain-db'` {
		t.Errorf("unexpected shellQuotePOSIX output: %s", q)
	}
}
