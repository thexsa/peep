package certgen

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"path/filepath"
	"strings"
	"testing"
)

func TestCSR_GenerateLoadInspectAndKeyMatch(t *testing.T) {
	dir := t.TempDir()

	signer, meta, err := GeneratePrivateKey(KeyAlgECDSAP256)
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	otherSigner, _, err := GeneratePrivateKey(KeyAlgEd25519)
	if err != nil {
		t.Fatalf("GeneratePrivateKey(other): %v", err)
	}

	sans, err := ClassifySANs([]string{"api.example.com", "192.0.2.42", "spiffe://cluster.local/ns/prod/sa/api", "ops@example.com"})
	if err != nil {
		t.Fatalf("ClassifySANs: %v", err)
	}

	// Leave CommonName empty to verify auto-population from first DNS SAN.
	csrPEM, csrDER, err := GenerateCSR(CSRRequest{
		Subject: SubjectSpec{Organization: "Acme"},
		SANs:    sans,
		Signer:  signer,
	})
	if err != nil {
		t.Fatalf("GenerateCSR: %v", err)
	}

	pemPath := filepath.Join(dir, "req.csr")
	derPath := filepath.Join(dir, "req.der")
	keyPath := filepath.Join(dir, "key.pem")
	encKeyPath := filepath.Join(dir, "key-enc.pem")
	otherKeyPath := filepath.Join(dir, "other.pem")

	pass := []byte("csr-key-passphrase!")
	keyPEM, _ := EncodePrivateKeyPEM(signer, KeyFormatPKCS8, nil)
	encKeyPEM, _ := EncodePrivateKeyPEM(signer, KeyFormatPKCS8, pass)
	otherKeyPEM, _ := EncodePrivateKeyPEM(otherSigner, KeyFormatPKCS8, nil)

	_ = WriteFileAtomic(pemPath, csrPEM, 0o644, true)
	_ = WriteFileAtomic(derPath, csrDER, 0o644, true)
	_ = WriteFileAtomic(keyPath, keyPEM, 0o600, true)
	_ = WriteFileAtomic(encKeyPath, encKeyPEM, 0o600, true)
	_ = WriteFileAtomic(otherKeyPath, otherKeyPEM, 0o600, true)

	// LoadCSR (PEM and DER) and IsCSRFile.
	csrFromPEM, fmtPEM, err := LoadCSR(pemPath)
	if err != nil || fmtPEM != "PEM" || csrFromPEM.Subject.CommonName != "api.example.com" {
		t.Fatalf("LoadCSR(PEM): err=%v fmt=%q cn=%q", err, fmtPEM, csrFromPEM.Subject.CommonName)
	}
	csrFromDER, fmtDER, err := LoadCSR(derPath)
	if err != nil || fmtDER != "DER" || csrFromDER.Subject.CommonName != "api.example.com" {
		t.Fatalf("LoadCSR(DER): err=%v fmt=%q", err, fmtDER)
	}
	if !IsCSRFile(pemPath) || !IsCSRFile(derPath) {
		t.Fatal("expected IsCSRFile to return true for PEM and DER CSRs")
	}
	if IsCSRFile(keyPath) {
		t.Fatal("expected IsCSRFile to return false for a private key file")
	}

	// InspectCSR with matching unencrypted key.
	analysis, err := InspectCSR(pemPath, keyPath, nil)
	if err != nil {
		t.Fatalf("InspectCSR(match): %v", err)
	}
	if !analysis.SignatureValid {
		t.Fatal("expected SignatureValid=true")
	}
	if analysis.CommonName != "api.example.com" {
		t.Errorf("CommonName=%q, want api.example.com", analysis.CommonName)
	}
	if analysis.PublicKeySHA256 != meta.PublicKeySHA256 {
		t.Errorf("PublicKeySHA256=%q, want %q", analysis.PublicKeySHA256, meta.PublicKeySHA256)
	}
	if len(analysis.Warnings) != 0 {
		t.Errorf("expected no warnings on healthy CSR, got: %v", analysis.Warnings)
	}
	if analysis.KeyMatch == nil || !analysis.KeyMatch.Checked || !analysis.KeyMatch.Matched {
		t.Fatalf("expected KeyMatch matched=true, got: %+v", analysis.KeyMatch)
	}

	// InspectCSR with matching encrypted PBES2 key.
	analysisEnc, err := InspectCSR(pemPath, encKeyPath, pass)
	if err != nil {
		t.Fatalf("InspectCSR(encrypted match): %v", err)
	}
	if analysisEnc.KeyMatch == nil || !analysisEnc.KeyMatch.Matched {
		t.Fatalf("expected encrypted KeyMatch matched=true, got: %+v", analysisEnc.KeyMatch)
	}

	// InspectCSR with mismatched key.
	analysisMismatch, err := InspectCSR(pemPath, otherKeyPath, nil)
	if err != nil {
		t.Fatalf("InspectCSR(mismatch): %v", err)
	}
	if analysisMismatch.KeyMatch == nil || !analysisMismatch.KeyMatch.Checked || analysisMismatch.KeyMatch.Matched {
		t.Fatalf("expected KeyMatch matched=false, got: %+v", analysisMismatch.KeyMatch)
	}

	// BUG-46: GenerateCSR rejects weak RSA (< 2048) and weak ECDSA (< P-256) signers.
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(1024): %v", err)
	}
	if _, _, err := GenerateCSR(CSRRequest{SANs: sans, Signer: weakRSA}); err == nil || !strings.Contains(err.Error(), "2048") {
		t.Errorf("expected GenerateCSR to reject RSA-1024 signer, got: %v", err)
	}
	weakEC, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P224): %v", err)
	}
	if _, _, err := GenerateCSR(CSRRequest{SANs: sans, Signer: weakEC}); err == nil || !strings.Contains(err.Error(), "P-256") {
		t.Errorf("expected GenerateCSR to reject ECDSA P-224 signer, got: %v", err)
	}
}

func TestInspectCSR_WarningsForMissingSANsWeakKeyAndMaliciousCAExtension(t *testing.T) {
	dir := t.TempDir()

	// Create a weak 1024-bit RSA key directly via stdlib to verify InspectCSR flags it.
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(1024): %v", err)
	}

	bcVal, err := asn1.Marshal(struct {
		IsCA bool `asn1:"optional"`
	}{IsCA: true})
	if err != nil {
		t.Fatalf("asn1.Marshal(BasicConstraints): %v", err)
	}

	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "cn-only.example.com"},
		ExtraExtensions: []pkix.Extension{{
			Id:       oidBasicConstraints,
			Critical: true,
			Value:    bcVal,
		}},
	}, weakKey)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}

	csrPath := filepath.Join(dir, "suspect.csr")
	_ = WriteFileAtomic(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o644, true)

	analysis, err := InspectCSR(csrPath, "", nil)
	if err != nil {
		t.Fatalf("InspectCSR: %v", err)
	}
	joined := strings.Join(analysis.Warnings, "\n")
	if !strings.Contains(joined, "no Subject Alternative Names") {
		t.Errorf("expected missing SANs warning, got: %v", analysis.Warnings)
	}
	if !strings.Contains(joined, "Weak RSA key size") {
		t.Errorf("expected weak RSA key warning, got: %v", analysis.Warnings)
	}
	if !strings.Contains(joined, "CA:TRUE") {
		t.Errorf("expected CA:TRUE request warning, got: %v", analysis.Warnings)
	}
}

func TestInspectCSR_UnknownPublicKeyHashesRawSPKIAndEmitsWarning(t *testing.T) {
	dir := t.TempDir()

	// Build a minimal DER PKCS#10 CertificationRequest whose SubjectPublicKeyInfo
	// carries an unrecognized OID (1.2.3.4.5.6.7) so x509.ParseCertificateRequest
	// parses the CSR with csr.PublicKey == nil while preserving RawSubjectPublicKeyInfo.
	type spkiAlg struct {
		Algorithm asn1.ObjectIdentifier
	}
	type spki struct {
		Algorithm spkiAlg
		PublicKey asn1.BitString
	}
	type certReqInfo struct {
		Version int
		Subject pkix.RDNSequence
		SPKI    spki
		Attrs   asn1.RawValue `asn1:"tag:0,optional"`
	}
	type certReq struct {
		Info      certReqInfo
		SigAlg    pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}

	der, err := asn1.Marshal(certReq{
		Info: certReqInfo{
			Version: 0,
			Subject: pkix.Name{CommonName: "unknown-key.example.com"}.ToRDNSequence(),
			SPKI: spki{
				Algorithm: spkiAlg{Algorithm: asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6, 7}},
				PublicKey: asn1.BitString{Bytes: []byte{0x01, 0x02, 0x03, 0x04}, BitLength: 32},
			},
			Attrs: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: nil},
		},
		SigAlg: pkix.AlgorithmIdentifier{
			Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, // ecdsa-with-SHA256
		},
		Signature: asn1.BitString{Bytes: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}, BitLength: 64},
	})
	if err != nil {
		t.Fatalf("asn1.Marshal(unknown-key CSR): %v", err)
	}

	csrPath := filepath.Join(dir, "unknown-key.csr")
	if err := WriteFileAtomic(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o644, true); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}

	analysis, err := InspectCSR(csrPath, "", nil)
	if err != nil {
		t.Fatalf("InspectCSR(unknown key) failed unexpectedly: %v", err)
	}
	if analysis.KeyType != "Unknown" {
		t.Errorf("KeyType = %q, want Unknown", analysis.KeyType)
	}
	if len(analysis.PublicKeySHA256) != 64 || analysis.PublicKeyPin == "" {
		t.Errorf("expected SPKI SHA-256 and pin hashed from RawSubjectPublicKeyInfo, got sha=%q pin=%q",
			analysis.PublicKeySHA256, analysis.PublicKeyPin)
	}
	joined := strings.Join(analysis.Warnings, "\n")
	if !strings.Contains(joined, "Unrecognized CSR public key algorithm") {
		t.Errorf("expected unreachable unknown-key warning to fire, got warnings: %v", analysis.Warnings)
	}
}
