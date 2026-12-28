package analyzer

import (
	"crypto/ecdsa"
	"crypto/ed25519"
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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestV090_LoadLocalCertificates_Ordered_Reversed_AndDER(t *testing.T) {
	now := time.Now()
	make90DayCA := func(cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano() & 0x7fffffff),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             now.Add(-24 * time.Hour),
			NotAfter:              now.Add(365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		signerCert, signerKey := tmpl, k
		if parent != nil {
			signerCert, signerKey = parent, parentKey
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &k.PublicKey, signerKey)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, k
	}

	root, rootKey := make90DayCA("Offline Root CA", nil, nil)
	inter, interKey := make90DayCA("Offline Issuing CA", root, rootKey)

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(777),
		Subject:      pkix.Name{CommonName: "app.example.com"},
		DNSNames:     []string{"app.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, inter, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatalf("CreateCertificate(leaf): %v", err)
	}
	leaf, _ := x509.ParseCertificate(leafDER)

	dir := t.TempDir()
	rootPath := filepath.Join(dir, "root.pem")
	_ = os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0600)

	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	interPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.Raw})

	t.Run("ordered PEM bundle passes offline chain and optional SNI verification", func(t *testing.T) {
		orderedPath := filepath.Join(dir, "fullchain.pem")
		_ = os.WriteFile(orderedPath, append(append([]byte{}, leafPEM...), interPEM...), 0600)

		certs, format, err := LoadLocalCertificates(orderedPath)
		if err != nil {
			t.Fatalf("LoadLocalCertificates: %v", err)
		}
		if format != "PEM" || len(certs) != 2 {
			t.Fatalf("format=%q len=%d, want PEM and 2", format, len(certs))
		}

		// Offline without --sni: skips hostname mismatch while verifying chain against root.pem
		chainNoSNI := AnalyzeChain(&tls.ConnectionState{PeerCertificates: certs}, "", false, rootPath)
		if !chainNoSNI.TrustStoreVerified || !chainNoSNI.ChainOrderCorrect || chainNoSNI.OverallGrade != MainCharacterEnergy {
			t.Fatalf("unexpected chainNoSNI: verified=%v order=%v grade=%v err=%q",
				chainNoSNI.TrustStoreVerified, chainNoSNI.ChainOrderCorrect, chainNoSNI.OverallGrade, chainNoSNI.VerificationError)
		}
		if chainNoSNI.Certificates[0].HostChecked {
			t.Error("expected HostChecked=false when no hostname/SNI was specified")
		}

		// Offline WITH --sni wrong.example.com: flags hostname mismatch
		chainBadSNI := AnalyzeChain(&tls.ConnectionState{PeerCertificates: certs}, "wrong.example.com", false, rootPath)
		if chainBadSNI.Certificates[0].HostnameMatch || chainBadSNI.OverallGrade != WrittenInCrayon {
			t.Fatalf("expected hostname mismatch on wrong --sni, got match=%v grade=%v",
				chainBadSNI.Certificates[0].HostnameMatch, chainBadSNI.OverallGrade)
		}
	})

	t.Run("reversed PEM bundle [Intermediate, Leaf] preserves file order and flags CHAIN_WRONG_ORDER without false missing intermediate", func(t *testing.T) {
		revPath := filepath.Join(dir, "reversed.pem")
		_ = os.WriteFile(revPath, append(append([]byte{}, interPEM...), leafPEM...), 0600)

		certs, _, err := LoadLocalCertificates(revPath)
		if err != nil {
			t.Fatalf("LoadLocalCertificates(reversed): %v", err)
		}
		if certs[0].Subject.CommonName != "Offline Issuing CA" || certs[1].Subject.CommonName != "app.example.com" {
			t.Fatal("LoadLocalCertificates did not preserve exact file certificate order")
		}

		chain := AnalyzeChain(&tls.ConnectionState{PeerCertificates: certs}, "app.example.com", false, rootPath)
		if chain.ChainOrderCorrect {
			t.Fatal("expected ChainOrderCorrect=false on reversed [Intermediate, Leaf] bundle")
		}
		if chain.HasMissingIntermediate {
			t.Fatal("expected HasMissingIntermediate=false when intermediate IS present in reversed bundle")
		}
		if chain.Certificates[0].Role != RoleIntermediate || chain.Certificates[1].Role != RoleLeaf {
			t.Fatalf("unexpected roles on reversed bundle: [0]=%v [1]=%v", chain.Certificates[0].Role, chain.Certificates[1].Role)
		}
		if chain.Certificates[0].MissingSANs {
			t.Error("intermediate CA at index 0 must not be falsely flagged for MissingSANs")
		}
		if chain.TrustStoreVerified {
			t.Error("reversed bundle must not pass wire-order TrustStoreVerified")
		}
		if gotLeaf := FindLeafCert(certs); gotLeaf == nil || gotLeaf.Subject.CommonName != "app.example.com" {
			t.Fatalf("FindLeafCert on reversed bundle returned %v", gotLeaf)
		}
	})

	t.Run("raw DER certificate file parses offline", func(t *testing.T) {
		derPath := filepath.Join(dir, "leaf.der")
		_ = os.WriteFile(derPath, leaf.Raw, 0600)

		certs, format, err := LoadLocalCertificates(derPath)
		if err != nil {
			t.Fatalf("LoadLocalCertificates(DER): %v", err)
		}
		if format != "DER" || len(certs) != 1 || certs[0].Subject.CommonName != "app.example.com" {
			t.Fatalf("unexpected DER load result: format=%q len=%d", format, len(certs))
		}
	})

	t.Run("OpenSSL TRUSTED CERTIFICATE PEM block with trailing X509_CERT_AUX data parses cleanly", func(t *testing.T) {
		// Append synthetic OpenSSL X509_CERT_AUX ASN.1 SEQUENCE after the DER X.509 certificate
		auxDER, err := asn1.Marshal(struct {
			Trust []asn1.ObjectIdentifier
		}{
			Trust: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}},
		})
		if err != nil {
			t.Fatalf("asn1.Marshal(aux): %v", err)
		}
		trustedBytes := append(append([]byte{}, leaf.Raw...), auxDER...)
		trustedPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "TRUSTED CERTIFICATE",
			Bytes: trustedBytes,
		})
		trustedPath := filepath.Join(dir, "trusted.pem")
		if err := os.WriteFile(trustedPath, trustedPEM, 0o600); err != nil {
			t.Fatalf("WriteFile(trusted.pem): %v", err)
		}
		certs, format, err := LoadLocalCertificates(trustedPath)
		if err != nil {
			t.Fatalf("LoadLocalCertificates(TRUSTED CERTIFICATE): %v", err)
		}
		if format != "PEM" || len(certs) != 1 || !certs[0].Equal(leaf) {
			t.Fatalf("unexpected TRUSTED CERTIFICATE result: format=%q len=%d", format, len(certs))
		}
	})

	t.Run("PKCS#7 .p7b chain (DER, PEM PKCS7, and BER indefinite-length) loads as PKCS7", func(t *testing.T) {
		oidData := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
		oidSignedDataDER, _ := asn1.Marshal(oidPKCS7SignedData)
		oidDataDER, _ := asn1.Marshal(oidData)

		// Build DER PKCS#7 containing [leaf, inter]
		var certConcat []byte
		certConcat = append(certConcat, leaf.Raw...)
		certConcat = append(certConcat, inter.Raw...)
		emptySet := asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: []byte{}}
		encapDER, _ := asn1.Marshal(struct{ ContentType asn1.ObjectIdentifier }{oidData})
		sdDER, err := asn1.Marshal(pkcs7SignedData{
			Version:          1,
			DigestAlgorithms: emptySet,
			ContentInfo:      asn1.RawValue{FullBytes: encapDER},
			Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certConcat},
			SignerInfos:      emptySet,
		})
		if err != nil {
			t.Fatalf("marshal SignedData: %v", err)
		}
		derP7B, err := asn1.Marshal(pkcs7ContentInfo{
			ContentType: oidPKCS7SignedData,
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdDER},
		})
		if err != nil {
			t.Fatalf("marshal ContentInfo: %v", err)
		}

		// Build BER indefinite-length .p7b (Microsoft AD CS certnew.p7b style)
		var berP7B []byte
		berP7B = append(berP7B, 0x30, 0x80)
		berP7B = append(berP7B, oidSignedDataDER...)
		berP7B = append(berP7B, 0xa0, 0x80, 0x30, 0x80, 0x02, 0x01, 0x01, 0x31, 0x00, 0x30, 0x80)
		berP7B = append(berP7B, oidDataDER...)
		berP7B = append(berP7B, 0x00, 0x00, 0xa0, 0x80)
		berP7B = append(berP7B, certConcat...)
		berP7B = append(berP7B, 0x00, 0x00, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)

		samples := []struct {
			name string
			data []byte
		}{
			{"chain-der.p7b", derP7B},
			{"chain-pem.p7b", pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: derP7B})},
			{"chain-ber.p7b", berP7B},
		}

		for _, tc := range samples {
			p := filepath.Join(dir, tc.name)
			if err := os.WriteFile(p, tc.data, 0o600); err != nil {
				t.Fatalf("WriteFile(%s): %v", tc.name, err)
			}
			certs, format, err := LoadLocalCertificates(p)
			if err != nil {
				t.Fatalf("LoadLocalCertificates(%s): %v", tc.name, err)
			}
			if format != "PKCS7" || len(certs) != 2 {
				t.Fatalf("%s: format=%q len=%d, want PKCS7 and 2", tc.name, format, len(certs))
			}
			if certs[0].Subject.CommonName != "app.example.com" || certs[1].Subject.CommonName != "Offline Issuing CA" {
				t.Fatalf("%s: unexpected certs: [0]=%q [1]=%q", tc.name, certs[0].Subject.CommonName, certs[1].Subject.CommonName)
			}
			chain := AnalyzeChain(&tls.ConnectionState{PeerCertificates: certs}, "app.example.com", false, rootPath)
			if !chain.TrustStoreVerified || !chain.ChainOrderCorrect || chain.OverallGrade != MainCharacterEnergy {
				t.Fatalf("%s: chain verification failed: verified=%v order=%v grade=%v err=%q",
					tc.name, chain.TrustStoreVerified, chain.ChainOrderCorrect, chain.OverallGrade, chain.VerificationError)
			}
		}

		// Corrupted .p7b must surface both DER and PKCS#7 parse errors.
		corruptP7B := filepath.Join(dir, "corrupt.p7b")
		if err := os.WriteFile(corruptP7B, berP7B[:len(berP7B)-4], 0o600); err != nil {
			t.Fatalf("WriteFile(corrupt.p7b): %v", err)
		}
		_, _, corruptErr := LoadLocalCertificates(corruptP7B)
		if corruptErr == nil {
			t.Fatal("expected error loading corrupted .p7b")
		}
		if !strings.Contains(corruptErr.Error(), "DER:") || !strings.Contains(corruptErr.Error(), "PKCS#7:") {
			t.Errorf("expected both DER and PKCS#7 errors surfaced, got: %v", corruptErr)
		}
	})
}

func TestV090_CheckPrivateKeyMatch_RSA_ECDSA_Ed25519_AndEncryptedRejection(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()

	makeSelfSigned := func(pub any, signer any) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(501),
			Subject:      pkix.Name{CommonName: "keytest.example.com"},
			DNSNames:     []string{"keytest.example.com"},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}
		return cert
	}

	t.Run("RSA PKCS#1 match and mismatch without leaking key material", func(t *testing.T) {
		rsaA, _ := rsa.GenerateKey(rand.Reader, 2048)
		rsaB, _ := rsa.GenerateKey(rand.Reader, 2048)
		certA := makeSelfSigned(&rsaA.PublicKey, rsaA)

		keyAPath := filepath.Join(dir, "rsa_a.key")
		keyAPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaA)})
		_ = os.WriteFile(keyAPath, keyAPEM, 0600)

		keyBPath := filepath.Join(dir, "rsa_b.key")
		keyBPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaB)})
		_ = os.WriteFile(keyBPath, keyBPEM, 0600)

		matchRes, err := CheckPrivateKeyMatch(certA, keyAPath)
		if err != nil || !matchRes.Matched {
			t.Fatalf("expected RSA key match, got res=%+v err=%v", matchRes, err)
		}

		mismatchRes, err := CheckPrivateKeyMatch(certA, keyBPath)
		if err != nil || mismatchRes.Matched {
			t.Fatalf("expected RSA key mismatch, got res=%+v err=%v", mismatchRes, err)
		}

		encoded, _ := json.Marshal(mismatchRes)
		if strings.Contains(string(encoded), "PRIVATE KEY") {
			t.Fatalf("JSON output leaked PEM marker: %s", string(encoded))
		}
	})

	t.Run("ECDSA SEC1 with EC PARAMETERS, DH PARAMETERS, PUBLIC KEY, and X509 CRL header blocks matches with consistent label", func(t *testing.T) {
		ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		cert := makeSelfSigned(&ecKey.PublicKey, ecKey)
		sec1, err := x509.MarshalECPrivateKey(ecKey)
		if err != nil {
			t.Fatalf("MarshalECPrivateKey: %v", err)
		}
		spki, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey: %v", err)
		}

		var combined []byte
		combined = append(combined, pem.EncodeToMemory(&pem.Block{Type: "DH PARAMETERS", Bytes: []byte{0x30, 0x00}})...)
		combined = append(combined, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})...)
		combined = append(combined, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte{0x30, 0x00}})...)
		combined = append(combined, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
		combined = append(combined, pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}})...)
		combined = append(combined, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})...)

		ecPath := filepath.Join(dir, "ecdsa.key")
		_ = os.WriteFile(ecPath, combined, 0600)

		res, err := CheckPrivateKeyMatch(cert, ecPath)
		if err != nil || !res.Matched {
			t.Fatalf("expected ECDSA key match, got res=%+v err=%v", res, err)
		}
		if res.KeyType != "ECDSA P-256" || res.KeyType != res.CertKeyType {
			t.Errorf("KeyType=%q CertKeyType=%q, want both \"ECDSA P-256\"", res.KeyType, res.CertKeyType)
		}
		wantDetail := "Private key (ECDSA P-256 256-bit) matches leaf certificate public key"
		if res.Detail != wantDetail {
			t.Errorf("Detail = %q, want %q", res.Detail, wantDetail)
		}
	})

	t.Run("Ed25519 PKCS#8 matches cleanly", func(t *testing.T) {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		cert := makeSelfSigned(pub, priv)
		pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
		}
		edPath := filepath.Join(dir, "ed25519.key")
		_ = os.WriteFile(edPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0600)

		res, err := CheckPrivateKeyMatch(cert, edPath)
		if err != nil || !res.Matched || res.KeyType != "Ed25519" {
			t.Fatalf("expected Ed25519 key match, got res=%+v err=%v", res, err)
		}
	})

	t.Run("Encrypted PEM private keys are detected with clear message", func(t *testing.T) {
		encPKCS8 := filepath.Join(dir, "enc_pkcs8.key")
		_ = os.WriteFile(encPKCS8, pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1, 2, 3}}), 0600)

		encLegacy := filepath.Join(dir, "enc_legacy.key")
		_ = os.WriteFile(encLegacy, pem.EncodeToMemory(&pem.Block{
			Type:    "RSA PRIVATE KEY",
			Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,0123456789ABCDEF"},
			Bytes:   []byte{1, 2, 3},
		}), 0600)

		dummyCert := &x509.Certificate{}
		for _, p := range []string{encPKCS8, encLegacy} {
			_, err := CheckPrivateKeyMatch(dummyCert, p)
			if err == nil || !strings.Contains(err.Error(), "passphrase-encrypted") {
				t.Errorf("expected passphrase-encrypted error for %s, got %v", p, err)
			}
		}
	})
}
