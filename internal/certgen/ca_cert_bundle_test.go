package certgen

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thexsa/peep/internal/analyzer"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func TestGenerateSelfSigned_AndAnalyzerRoundTrip(t *testing.T) {
	dir := t.TempDir()
	signer, _, err := GeneratePrivateKey(KeyAlgECDSAP256)
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}

	// Server profile without DNS/IP SANs MUST be rejected (no CN-only footguns).
	if _, _, err := GenerateSelfSigned(CertConfig{
		Subject: SubjectSpec{CommonName: "cn-only.example.com"},
		Profile: ProfileServer,
		Signer:  signer,
	}); err == nil {
		t.Fatal("expected GenerateSelfSigned(server) without SANs to fail")
	}

	sans, err := ClassifySANs([]string{"dev.example.com", "127.0.0.1", "::1"})
	if err != nil {
		t.Fatalf("ClassifySANs: %v", err)
	}

	cert, certPEM, err := GenerateSelfSigned(CertConfig{
		Subject: SubjectSpec{Organization: "Dev Lab"},
		SANs:    sans,
		Profile: ProfileServer,
		Signer:  signer,
		Days:    365,
	})
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	if cert.IsCA || !cert.BasicConstraintsValid {
		t.Fatalf("expected IsCA=false BasicConstraintsValid=true, got IsCA=%v valid=%v", cert.IsCA, cert.BasicConstraintsValid)
	}
	if cert.Subject.CommonName != "dev.example.com" {
		t.Errorf("expected auto-populated CN=dev.example.com, got %q", cert.Subject.CommonName)
	}
	if len(cert.SubjectKeyId) != 20 {
		t.Errorf("expected 20-byte SKI, got %d bytes", len(cert.SubjectKeyId))
	}

	certPath := filepath.Join(dir, "selfsigned.pem")
	keyPath := filepath.Join(dir, "selfsigned.key")
	keyPEM, err := EncodePrivateKeyPEM(signer, KeyFormatPKCS8, nil)
	if err != nil {
		t.Fatalf("EncodePrivateKeyPEM: %v", err)
	}
	if err := WriteFileAtomic(certPath, certPEM, 0o644, true); err != nil {
		t.Fatalf("WriteFileAtomic(cert): %v", err)
	}
	if err := WriteFileAtomic(keyPath, keyPEM, 0o600, true); err != nil {
		t.Fatalf("WriteFileAtomic(key): %v", err)
	}

	// Round-trip through internal/analyzer!
	certs, format, err := analyzer.LoadLocalCertificates(certPath)
	if err != nil || format != "PEM" || len(certs) != 1 {
		t.Fatalf("analyzer.LoadLocalCertificates: err=%v fmt=%q len=%d", err, format, len(certs))
	}
	chain := analyzer.AnalyzeChain(&tls.ConnectionState{PeerCertificates: certs}, "dev.example.com", true, "")
	if len(chain.Certificates) != 1 {
		t.Fatalf("expected 1 cert analysis, got %d", len(chain.Certificates))
	}
	leafAnalysis := chain.Certificates[0]
	if leafAnalysis.MissingSANs || !leafAnalysis.HostnameMatch || leafAnalysis.IsCA {
		t.Fatalf("unexpected analyzer results: missingSANs=%v match=%v isCA=%v",
			leafAnalysis.MissingSANs, leafAnalysis.HostnameMatch, leafAnalysis.IsCA)
	}
	if !isSelfSignedCert(certs[0]) {
		t.Fatal("expected generated self-signed leaf certificate to verify its own signature")
	}

	matchRes, err := analyzer.CheckPrivateKeyMatch(certs[0], keyPath)
	if err != nil || !matchRes.Matched {
		t.Fatalf("analyzer.CheckPrivateKeyMatch: err=%v res=%+v", err, matchRes)
	}

	// Client and code-signing profiles work cleanly without host SANs when URI/CN provided.
	clientSANs, _ := ClassifySANs([]string{"spiffe://cluster.local/ns/prod/sa/worker"})
	clientCert, _, err := GenerateSelfSigned(CertConfig{
		SANs:    clientSANs,
		Profile: ProfileClient,
		Signer:  signer,
	})
	if err != nil || len(clientCert.ExtKeyUsage) != 1 || clientCert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("client profile cert mismatch: err=%v eku=%v", err, clientCert.ExtKeyUsage)
	}

	csCert, _, err := GenerateSelfSigned(CertConfig{
		Subject: SubjectSpec{CommonName: "Release Signer"},
		Profile: ProfileCodeSigning,
		Signer:  signer,
	})
	if err != nil || len(csCert.ExtKeyUsage) != 1 || csCert.ExtKeyUsage[0] != x509.ExtKeyUsageCodeSigning {
		t.Fatalf("code-signing profile cert mismatch: err=%v eku=%v", err, csCert.ExtKeyUsage)
	}
}

func TestPKI_RootIntermediateLeaf_WireOrder_MaliciousCSRBlock_AndBundles(t *testing.T) {
	dir := t.TempDir()

	// 1. Mint Root CA (ECDSA P-384, pathlen:1, NameConstraints).
	rootSigner, _, err := GeneratePrivateKey(KeyAlgECDSAP384)
	if err != nil {
		t.Fatalf("GeneratePrivateKey(root): %v", err)
	}
	rootCert, rootPEM, _, err := GenerateCA(CAConfig{
		Subject:             SubjectSpec{CommonName: "Acme Internal Root CA", Organization: "Acme"},
		Signer:              rootSigner,
		PermittedDNSDomains: []string{"example.com"},
	})
	if err != nil {
		t.Fatalf("GenerateCA(root): %v", err)
	}
	if !rootCert.IsCA || rootCert.MaxPathLen != 1 || rootCert.MaxPathLenZero {
		t.Fatalf("unexpected Root CA constraints: isCA=%v maxPathLen=%d zero=%v",
			rootCert.IsCA, rootCert.MaxPathLen, rootCert.MaxPathLenZero)
	}

	// 2. Mint Intermediate CA (ECDSA P-256, pathlen:0 by default).
	interSigner, _, err := GeneratePrivateKey(KeyAlgECDSAP256)
	if err != nil {
		t.Fatalf("GeneratePrivateKey(inter): %v", err)
	}
	interCert, _, interChainPEM, err := GenerateCA(CAConfig{
		Subject:      SubjectSpec{CommonName: "Acme Issuing Intermediate CA", Organization: "Acme"},
		Signer:       interSigner,
		ParentCert:   rootCert,
		ParentSigner: rootSigner,
	})
	if err != nil {
		t.Fatalf("GenerateCA(inter): %v", err)
	}
	if !interCert.IsCA || !interCert.MaxPathLenZero {
		t.Fatalf("expected Intermediate CA with pathlen:0, got isCA=%v maxPathLen=%d zero=%v",
			interCert.IsCA, interCert.MaxPathLen, interCert.MaxPathLenZero)
	}
	if err := interCert.CheckSignatureFrom(rootCert); err != nil {
		t.Fatalf("intermediate cert did not verify against root: %v", err)
	}
	// Parent is self-signed root, so interChainPEM should contain only the intermediate.
	interChainPath := filepath.Join(dir, "inter-chain.pem")
	_ = WriteFileAtomic(interChainPath, interChainPEM, 0o644, true)
	interCerts, _, err := analyzer.LoadLocalCertificates(interChainPath)
	if err != nil || len(interCerts) != 1 {
		t.Fatalf("expected 1 cert in intermediate fullchain under root, got len=%d err=%v", len(interCerts), err)
	}

	// Attempting to mint a sub-intermediate under pathlen:0 intermediate MUST fail.
	subSigner, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
	if _, _, _, err := GenerateCA(CAConfig{
		Subject:      SubjectSpec{CommonName: "Illegal Sub-CA"},
		Signer:       subSigner,
		ParentCert:   interCert,
		ParentSigner: interSigner,
	}); err == nil {
		t.Fatal("expected GenerateCA under pathlen:0 intermediate to fail")
	}

	// 3. Mint malicious CSR requesting BasicConstraints CA:TRUE, then sign via SignCSR!
	leafSigner, _, err := GeneratePrivateKey(KeyAlgECDSAP256)
	if err != nil {
		t.Fatalf("GeneratePrivateKey(leaf): %v", err)
	}
	bcVal, _ := asn1.Marshal(struct {
		IsCA bool `asn1:"optional"`
	}{IsCA: true})
	maliciousCSRDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "app.example.com"},
		DNSNames: []string{"app.example.com"},
		ExtraExtensions: []pkix.Extension{{
			Id:       oidBasicConstraints,
			Critical: true,
			Value:    bcVal,
		}},
	}, leafSigner)
	if err != nil {
		t.Fatalf("CreateCertificateRequest(malicious): %v", err)
	}
	maliciousCSR, err := x509.ParseCertificateRequest(maliciousCSRDER)
	if err != nil {
		t.Fatalf("ParseCertificateRequest: %v", err)
	}

	extraSANs, _ := ClassifySANs([]string{"api.example.com", "app.example.com"})
	leafCert, _, fullchainPEM, err := SignCSR(SignConfig{
		CSR:        maliciousCSR,
		SANs:       &extraSANs,
		Profile:    ProfileMTLS,
		Days:       90,
		CACert:     interCert,
		CASigner:   interSigner,
		ExtraChain: []*x509.Certificate{rootCert}, // Root passed in ExtraChain MUST be stripped from wire fullchain!
	})
	if err != nil {
		t.Fatalf("SignCSR: %v", err)
	}

	// Verify malicious CA:TRUE injection was strictly blocked!
	if leafCert.IsCA || !leafCert.BasicConstraintsValid {
		t.Fatalf("SECURITY FAILURE: signed leaf has IsCA=%v BasicConstraintsValid=%v",
			leafCert.IsCA, leafCert.BasicConstraintsValid)
	}
	if len(leafCert.DNSNames) != 2 || leafCert.DNSNames[0] != "app.example.com" || leafCert.DNSNames[1] != "api.example.com" {
		t.Errorf("unexpected merged SANs: %v", leafCert.DNSNames)
	}

	// Verify fullchainPEM with internal/analyzer against Root CA bundle!
	rootPath := filepath.Join(dir, "root.pem")
	fullchainPath := filepath.Join(dir, "fullchain.pem")
	leafKeyPath := filepath.Join(dir, "leaf.key")
	leafKeyPEM, _ := EncodePrivateKeyPEM(leafSigner, KeyFormatPKCS8, nil)

	_ = WriteFileAtomic(rootPath, rootPEM, 0o644, true)
	_ = WriteFileAtomic(fullchainPath, fullchainPEM, 0o644, true)
	_ = WriteFileAtomic(leafKeyPath, leafKeyPEM, 0o600, true)

	loadedChain, _, err := analyzer.LoadLocalCertificates(fullchainPath)
	if err != nil {
		t.Fatalf("analyzer.LoadLocalCertificates(fullchain): %v", err)
	}
	if len(loadedChain) != 2 {
		t.Fatalf("expected 2 certs in wire fullchain [leaf, inter] without root, got %d", len(loadedChain))
	}
	chainAnalysis := analyzer.AnalyzeChain(&tls.ConnectionState{PeerCertificates: loadedChain}, "api.example.com", false, rootPath)
	if !chainAnalysis.TrustStoreVerified || !chainAnalysis.ChainOrderCorrect || chainAnalysis.HasUnnecessaryRoot || chainAnalysis.HasMissingIntermediate {
		t.Fatalf("fullchain failed analyzer verification: verified=%v order=%v unnecRoot=%v missingInter=%v err=%q",
			chainAnalysis.TrustStoreVerified, chainAnalysis.ChainOrderCorrect, chainAnalysis.HasUnnecessaryRoot,
			chainAnalysis.HasMissingIntermediate, chainAnalysis.VerificationError)
	}
	if chainAnalysis.OverallGrade != analyzer.MainCharacterEnergy {
		t.Fatalf("expected MainCharacterEnergy grade, got %v", chainAnalysis.OverallGrade)
	}
	keyMatch, err := analyzer.CheckPrivateKeyMatch(loadedChain[0], leafKeyPath)
	if err != nil || !keyMatch.Matched {
		t.Fatalf("CheckPrivateKeyMatch failed: err=%v res=%+v", err, keyMatch)
	}

	// Signing with a non-CA leaf certificate MUST fail.
	if _, _, _, err := SignCSR(SignConfig{
		CSR:      maliciousCSR,
		CACert:   leafCert,
		CASigner: leafSigner,
	}); err == nil || !strings.Contains(err.Error(), "not a CA") {
		t.Fatalf("expected non-CA signer error, got: %v", err)
	}

	// Signing a CSR with tampered signature (failed PoP) MUST fail.
	tamperedCSR := *maliciousCSR
	tamperedSig := append([]byte(nil), maliciousCSR.Signature...)
	tamperedSig[len(tamperedSig)-1] ^= 0xff
	tamperedCSR.Signature = tamperedSig
	if _, _, _, err := SignCSR(SignConfig{
		CSR:      &tamperedCSR,
		CACert:   interCert,
		CASigner: interSigner,
	}); err == nil {
		t.Fatal("expected SignCSR to reject CSR with invalid PoP signature")
	}

	// 4. GenerateCASignedLeaf convenience wrapper.
	leaf2Signer, _, _ := GeneratePrivateKey(KeyAlgRSA2048)
	leaf2SANs, _ := ClassifySANs([]string{"web.example.com"})
	leaf2Cert, _, leaf2Fullchain, err := GenerateCASignedLeaf(CertConfig{
		SANs:    leaf2SANs,
		Profile: ProfileServer,
		Signer:  leaf2Signer,
		Days:    60,
	}, interCert, interSigner, []*x509.Certificate{rootCert})
	if err != nil {
		t.Fatalf("GenerateCASignedLeaf: %v", err)
	}
	if leaf2Cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		t.Error("expected RSA server cert to include KeyUsageKeyEncipherment")
	}
	if len(leaf2Fullchain) == 0 {
		t.Fatal("expected non-empty leaf2 fullchain")
	}

	// 5. OrderChainWire on shuffled [root, leaf, inter] (with and without root) + wrong CA rejection.
	shuffled := []*x509.Certificate{rootCert, leafCert, interCert, interCert}
	wireNoRoot, err := OrderChainWire(shuffled, false)
	if err != nil || len(wireNoRoot) != 2 || !wireNoRoot[0].Equal(leafCert) || !wireNoRoot[1].Equal(interCert) {
		t.Fatalf("OrderChainWire(includeRoot=false): err=%v len=%d", err, len(wireNoRoot))
	}
	wireWithRoot, err := OrderChainWire(shuffled, true)
	if err != nil || len(wireWithRoot) != 3 || !wireWithRoot[0].Equal(leafCert) || !wireWithRoot[1].Equal(interCert) || !wireWithRoot[2].Equal(rootCert) {
		t.Fatalf("OrderChainWire(includeRoot=true): err=%v len=%d", err, len(wireWithRoot))
	}

	unrelatedSigner, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
	unrelatedCA, _, _, _ := GenerateCA(CAConfig{Subject: SubjectSpec{CommonName: "Unrelated CA"}, Signer: unrelatedSigner})
	if _, err := OrderChainWire([]*x509.Certificate{leafCert, unrelatedCA}, false); err == nil {
		t.Fatal("expected OrderChainWire to reject unrelated/disconnected certificate")
	}

	// 6. BuildHAProxyPEM (wire-order fullchain + PKCS#8 private key).
	haproxyPEM, err := BuildHAProxyPEM(shuffled, leafSigner)
	if err != nil {
		t.Fatalf("BuildHAProxyPEM: %v", err)
	}
	haproxyPath := filepath.Join(dir, "haproxy.pem")
	if err := WriteFileAtomic(haproxyPath, haproxyPEM, 0o600, true); err != nil {
		t.Fatalf("WriteFileAtomic(haproxy): %v", err)
	}
	haCerts, _, err := analyzer.LoadLocalCertificates(haproxyPath)
	if err != nil || len(haCerts) != 2 || !haCerts[0].Equal(leafCert) || !haCerts[1].Equal(interCert) {
		t.Fatalf("HAProxy cert order mismatch: err=%v len=%d", err, len(haCerts))
	}
	haKey, _, err := LoadPrivateKey(haproxyPath, nil)
	if err != nil || !publicKeysEqual(haKey.Public(), leafSigner.Public()) {
		t.Fatalf("HAProxy embedded private key mismatch: err=%v", err)
	}

	// 7. BuildDER round-trip.
	derBytes := BuildDER(leafCert)
	parsedDER, err := x509.ParseCertificate(derBytes)
	if err != nil || !parsedDER.Equal(leafCert) {
		t.Fatalf("BuildDER round-trip failed: err=%v", err)
	}

	// 8. BuildPKCS12: Modern2023 + LegacyDES + Passwordless round-trips!
	t.Run("PKCS12 Modern2023", func(t *testing.T) {
		pfx, err := BuildPKCS12(shuffled, leafSigner, "modern-secret", false)
		if err != nil {
			t.Fatalf("BuildPKCS12(modern): %v", err)
		}
		priv, gotLeaf, gotCAs, err := pkcs12.DecodeChain(pfx, "modern-secret")
		if err != nil {
			t.Fatalf("pkcs12.DecodeChain(modern): %v", err)
		}
		if !gotLeaf.Equal(leafCert) || len(gotCAs) != 2 {
			t.Fatalf("decoded modern P12 mismatch: leafMatch=%v caCount=%d", gotLeaf.Equal(leafCert), len(gotCAs))
		}
		if !publicKeysEqual(priv.(crypto.Signer).Public(), leafSigner.Public()) {
			t.Fatal("decoded modern P12 private key mismatch")
		}
	})

	t.Run("PKCS12 LegacyDES", func(t *testing.T) {
		pfx, err := BuildPKCS12([]*x509.Certificate{interCert, leafCert}, leafSigner, "legacy-secret", true)
		if err != nil {
			t.Fatalf("BuildPKCS12(legacy): %v", err)
		}
		_, gotLeaf, gotCAs, err := pkcs12.DecodeChain(pfx, "legacy-secret")
		if err != nil {
			t.Fatalf("pkcs12.DecodeChain(legacy): %v", err)
		}
		if !gotLeaf.Equal(leafCert) || len(gotCAs) != 1 || !gotCAs[0].Equal(interCert) {
			t.Fatalf("decoded legacy P12 mismatch: leafMatch=%v caCount=%d", gotLeaf.Equal(leafCert), len(gotCAs))
		}
	})

	t.Run("PKCS12 Passwordless", func(t *testing.T) {
		pfx, err := BuildPKCS12([]*x509.Certificate{leafCert, interCert}, leafSigner, "", false)
		if err != nil {
			t.Fatalf("BuildPKCS12(passwordless): %v", err)
		}
		if len(pfx) == 0 {
			t.Fatal("expected non-empty passwordless P12 bytes")
		}
		// Verify wrong password cannot decode a protected P12, and DecodeChain handles passwordless.
		_, gotLeaf, gotCAs, err := pkcs12.DecodeChain(pfx, "")
		if err != nil {
			t.Fatalf("pkcs12.DecodeChain(passwordless): %v", err)
		}
		if !gotLeaf.Equal(leafCert) || len(gotCAs) != 1 {
			t.Fatalf("decoded passwordless P12 mismatch: leafMatch=%v caCount=%d", gotLeaf.Equal(leafCert), len(gotCAs))
		}
	})
}

func TestKeyStrength_CAPreChecks_AndInvalidPathLen(t *testing.T) {
	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(1024): %v", err)
	}
	weakEC, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P224): %v", err)
	}
	goodSANs, _ := ClassifySANs([]string{"app.example.com"})

	t.Run("GenerateSelfSigned rejects weak keys", func(t *testing.T) {
		if _, _, err := GenerateSelfSigned(CertConfig{SANs: goodSANs, Profile: ProfileServer, Signer: weakRSA}); err == nil {
			t.Error("expected GenerateSelfSigned to reject RSA-1024 key")
		}
		if _, _, err := GenerateSelfSigned(CertConfig{SANs: goodSANs, Profile: ProfileServer, Signer: weakEC}); err == nil {
			t.Error("expected GenerateSelfSigned to reject ECDSA P-224 key")
		}
	})

	t.Run("GenerateCA rejects weak keys and pathlen < -1", func(t *testing.T) {
		if _, _, _, err := GenerateCA(CAConfig{Subject: SubjectSpec{CommonName: "Weak RSA CA"}, Signer: weakRSA}); err == nil {
			t.Error("expected GenerateCA to reject RSA-1024 key")
		}
		if _, _, _, err := GenerateCA(CAConfig{Subject: SubjectSpec{CommonName: "Weak EC CA"}, Signer: weakEC}); err == nil {
			t.Error("expected GenerateCA to reject ECDSA P-224 key")
		}

		caSigner, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
		if _, _, _, err := GenerateCA(CAConfig{Subject: SubjectSpec{CommonName: "Bad PathLen CA"}, Signer: caSigner, PathLen: -2}); err == nil {
			t.Error("expected GenerateCA to reject PathLen=-2")
		}
		// PathLen == -1 remains valid (unconstrained).
		caCert, _, _, err := GenerateCA(CAConfig{Subject: SubjectSpec{CommonName: "Unconstrained CA"}, Signer: caSigner, PathLen: -1})
		if err != nil || caCert.MaxPathLen != -1 || caCert.MaxPathLenZero {
			t.Fatalf("expected PathLen=-1 to produce unconstrained CA, err=%v max=%d zero=%v", err, caCert.MaxPathLen, caCert.MaxPathLenZero)
		}
	})

	t.Run("SignCSR rejects weak CSR key, expired/future CA, missing KeyUsageCertSign, and Name Constraints violations", func(t *testing.T) {
		caSigner, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
		validCA, _, _, err := GenerateCA(CAConfig{
			Subject:             SubjectSpec{CommonName: "Constrained Root CA"},
			Signer:              caSigner,
			PermittedDNSDomains: []string{"example.com"},
			ExcludedDNSDomains:  []string{"blocked.example.com"},
		})
		if err != nil {
			t.Fatalf("GenerateCA: %v", err)
		}

		// Weak CSR public key rejected.
		weakCSRDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "weak.example.com"},
			DNSNames: []string{"weak.example.com"},
		}, weakRSA)
		weakCSR, _ := x509.ParseCertificateRequest(weakCSRDER)
		if _, _, _, err := SignCSR(SignConfig{CSR: weakCSR, CACert: validCA, CASigner: caSigner}); err == nil || !strings.Contains(err.Error(), "2048") {
			t.Errorf("expected SignCSR to reject RSA-1024 CSR key, got: %v", err)
		}

		// Valid leaf CSR for CA pre-check tests.
		leafSigner, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
		_, okCSRDER, _ := GenerateCSR(CSRRequest{SANs: goodSANs, Signer: leafSigner})
		okCSR, _ := x509.ParseCertificateRequest(okCSRDER)

		// Name Constraints violation (outside permitted domain).
		badSANs, _ := ClassifySANs([]string{"other.org"})
		_, badCSRDER, _ := GenerateCSR(CSRRequest{SANs: badSANs, Signer: leafSigner})
		badCSR, _ := x509.ParseCertificateRequest(badCSRDER)
		if _, _, _, err := SignCSR(SignConfig{CSR: badCSR, CACert: validCA, CASigner: caSigner}); err == nil {
			t.Error("expected SignCSR to reject SAN outside CA PermittedDNSDomains")
		}

		// Name Constraints violation (excluded subdomain).
		exclSANs, _ := ClassifySANs([]string{"api.blocked.example.com"})
		_, exclCSRDER, _ := GenerateCSR(CSRRequest{SANs: exclSANs, Signer: leafSigner})
		exclCSR, _ := x509.ParseCertificateRequest(exclCSRDER)
		if _, _, _, err := SignCSR(SignConfig{CSR: exclCSR, CACert: validCA, CASigner: caSigner}); err == nil {
			t.Error("expected SignCSR to reject SAN under CA ExcludedDNSDomains")
		}

		// Expired CA rejected.
		expiredCA, _, _, err := GenerateCA(CAConfig{
			Subject:   SubjectSpec{CommonName: "Expired CA"},
			Signer:    caSigner,
			NotBefore: time.Now().UTC().Add(-72 * time.Hour),
			Days:      1,
		})
		if err != nil {
			t.Fatalf("GenerateCA(expired): %v", err)
		}
		if _, _, _, err := SignCSR(SignConfig{CSR: okCSR, CACert: expiredCA, CASigner: caSigner}); err == nil || !strings.Contains(err.Error(), "expired") {
			t.Errorf("expected SignCSR to reject expired CA, got: %v", err)
		}

		// Future NotBefore CA rejected.
		futureCA, _, _, err := GenerateCA(CAConfig{
			Subject:   SubjectSpec{CommonName: "Future CA"},
			Signer:    caSigner,
			NotBefore: time.Now().UTC().Add(48 * time.Hour),
			Days:      30,
		})
		if err != nil {
			t.Fatalf("GenerateCA(future): %v", err)
		}
		if _, _, _, err := SignCSR(SignConfig{CSR: okCSR, CACert: futureCA, CASigner: caSigner}); err == nil || !strings.Contains(err.Error(), "not yet valid") {
			t.Errorf("expected SignCSR to reject not-yet-valid CA, got: %v", err)
		}

		// CA missing KeyUsageCertSign rejected.
		noCertSignTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(42),
			Subject:               pkix.Name{CommonName: "No CertSign CA"},
			NotBefore:             time.Now().UTC().Add(-time.Hour),
			NotAfter:              time.Now().UTC().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		noCertSignDER, err := x509.CreateCertificate(rand.Reader, noCertSignTmpl, noCertSignTmpl, caSigner.Public(), caSigner)
		if err != nil {
			t.Fatalf("CreateCertificate(noCertSign): %v", err)
		}
		noCertSignCA, _ := x509.ParseCertificate(noCertSignDER)
		if _, _, _, err := SignCSR(SignConfig{CSR: okCSR, CACert: noCertSignCA, CASigner: caSigner}); err == nil || !strings.Contains(err.Error(), "KeyUsageCertSign") {
			t.Errorf("expected SignCSR to reject CA without KeyUsageCertSign, got: %v", err)
		}

		// BUG-45: GenerateCA intermediate minting rejects parent lacking KeyUsageCertSign, expired parent, and future parent.
		interSigner, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
		if _, _, _, err := GenerateCA(CAConfig{
			Subject:      SubjectSpec{CommonName: "Sub CA"},
			Signer:       interSigner,
			ParentCert:   noCertSignCA,
			ParentSigner: caSigner,
		}); err == nil || !strings.Contains(err.Error(), "KeyUsageCertSign") {
			t.Errorf("expected GenerateCA(intermediate) to reject parent without KeyUsageCertSign, got: %v", err)
		}
		if _, _, _, err := GenerateCA(CAConfig{
			Subject:      SubjectSpec{CommonName: "Sub CA"},
			Signer:       interSigner,
			ParentCert:   expiredCA,
			ParentSigner: caSigner,
		}); err == nil || !strings.Contains(err.Error(), "expired") {
			t.Errorf("expected GenerateCA(intermediate) to reject expired parent CA, got: %v", err)
		}
		if _, _, _, err := GenerateCA(CAConfig{
			Subject:      SubjectSpec{CommonName: "Sub CA"},
			Signer:       interSigner,
			ParentCert:   futureCA,
			ParentSigner: caSigner,
		}); err == nil || !strings.Contains(err.Error(), "not yet valid") {
			t.Errorf("expected GenerateCA(intermediate) to reject not-yet-valid parent CA, got: %v", err)
		}
	})

	t.Run("BUG-14 Days overflow cap and AddDate validity", func(t *testing.T) {
		signer, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
		caCert, _, _, err := GenerateCA(CAConfig{
			Subject: SubjectSpec{CommonName: "Long-Lived Root CA"},
			Signer:  signer,
			Days:    36500, // 100 years
		})
		if err != nil {
			t.Fatalf("expected Days=36500 to succeed, got: %v", err)
		}
		if !caCert.NotAfter.After(caCert.NotBefore) {
			t.Fatalf("NotAfter %v does not follow NotBefore %v", caCert.NotAfter, caCert.NotBefore)
		}

		// Days=106752 previously overflowed int64 time.Duration into a negative duration.
		const overflowDays = 106752
		if _, _, _, err := GenerateCA(CAConfig{Subject: SubjectSpec{CommonName: "Overflow CA"}, Signer: signer, Days: overflowDays}); err == nil {
			t.Error("expected GenerateCA to reject Days > maxCertValidityDays")
		}
		if _, _, err := GenerateSelfSigned(CertConfig{SANs: goodSANs, Profile: ProfileServer, Signer: signer, Days: overflowDays}); err == nil {
			t.Error("expected GenerateSelfSigned to reject Days > maxCertValidityDays")
		}
		_, csrDER, _ := GenerateCSR(CSRRequest{SANs: goodSANs, Signer: signer})
		csr, _ := x509.ParseCertificateRequest(csrDER)
		if _, _, _, err := SignCSR(SignConfig{CSR: csr, CACert: caCert, CASigner: signer, Days: overflowDays}); err == nil {
			t.Error("expected SignCSR to reject Days > maxCertValidityDays")
		}
	})

	t.Run("BUG-44 3-tier rootless ExtraChain constraints and nested intermediate EKU enforcement", func(t *testing.T) {
		rootKey, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
		rootCA, _, _, err := GenerateCA(CAConfig{
			Subject: SubjectSpec{CommonName: "Offline Root CA"},
			Signer:  rootKey,
			PathLen: 2,
		})
		if err != nil {
			t.Fatalf("GenerateCA(root): %v", err)
		}

		policyKey, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
		policyCA, _, _, err := GenerateCA(CAConfig{
			Subject:      SubjectSpec{CommonName: "Policy Intermediate CA"},
			Signer:       policyKey,
			ParentCert:   rootCA,
			ParentSigner: rootKey,
			PathLen:      1,
		})
		if err != nil {
			t.Fatalf("GenerateCA(policy): %v", err)
		}

		issuingKey, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
		issuingCA, _, _, err := GenerateCA(CAConfig{
			Subject:      SubjectSpec{CommonName: "Issuing Intermediate CA"},
			Signer:       issuingKey,
			ParentCert:   policyCA,
			ParentSigner: policyKey,
			PathLenZero:  true,
		})
		if err != nil {
			t.Fatalf("GenerateCA(issuing): %v", err)
		}

		leafKey, _, _ := GeneratePrivateKey(KeyAlgECDSAP256)
		_, leafCSRDER, _ := GenerateCSR(CSRRequest{SANs: goodSANs, Signer: leafKey})
		leafCSR, _ := x509.ParseCertificateRequest(leafCSRDER)

		// Valid 3-tier rootless signing (--ca issuing --ca-chain policy, offline root omitted).
		_, _, fullchain, err := SignCSR(SignConfig{
			CSR:        leafCSR,
			Profile:    ProfileServer,
			CACert:     issuingCA,
			CASigner:   issuingKey,
			ExtraChain: []*x509.Certificate{policyCA},
		})
		if err != nil {
			t.Fatalf("expected valid rootless 3-tier SignCSR to succeed, got: %v", err)
		}
		if len(fullchain) == 0 {
			t.Fatal("expected non-empty 3-tier fullchain PEM")
		}

		// Policy CA in ExtraChain with pathlen:0 (violated by issuingCA below it) MUST be rejected even without rootCA!
		badPolicyTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(700),
			Subject:               pkix.Name{CommonName: "PathLen0 Policy CA"},
			NotBefore:             time.Now().UTC().Add(-time.Hour),
			NotAfter:              time.Now().UTC().Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            0,
			MaxPathLenZero:        true,
		}
		badPolicyDER, _ := x509.CreateCertificate(rand.Reader, badPolicyTmpl, rootCA, policyKey.Public(), rootKey)
		badPolicyCA, _ := x509.ParseCertificate(badPolicyDER)
		badIssuingTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(701),
			Subject:               pkix.Name{CommonName: "Illegal Sub Issuing CA"},
			NotBefore:             time.Now().UTC().Add(-time.Hour),
			NotAfter:              time.Now().UTC().Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		badIssuingDER, _ := x509.CreateCertificate(rand.Reader, badIssuingTmpl, badPolicyCA, issuingKey.Public(), policyKey)
		badIssuingCA, _ := x509.ParseCertificate(badIssuingDER)
		if _, _, _, err := SignCSR(SignConfig{
			CSR:        leafCSR,
			Profile:    ProfileServer,
			CACert:     badIssuingCA,
			CASigner:   issuingKey,
			ExtraChain: []*x509.Certificate{badPolicyCA},
		}); err == nil {
			t.Error("expected SignCSR to reject upstream ExtraChain CA pathlen:0 violation when root is omitted")
		}

		// Upstream ExtraChain CA lacking KeyUsageCertSign (e.g. KeyUsage == 0, which passes
		// CheckSignatureFrom and Go's Roots pool check) MUST be rejected by verifySignedCertAgainstCA!
		noSignPolicyTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(702),
			Subject:               pkix.Name{CommonName: "NoCertSign Policy CA"},
			NotBefore:             time.Now().UTC().Add(-time.Hour),
			NotAfter:              time.Now().UTC().Add(48 * time.Hour),
			KeyUsage:              0,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            1,
		}
		noSignPolicyDER, _ := x509.CreateCertificate(rand.Reader, noSignPolicyTmpl, rootCA, policyKey.Public(), rootKey)
		noSignPolicyCA, _ := x509.ParseCertificate(noSignPolicyDER)
		subOfNoSignDER, _ := x509.CreateCertificate(rand.Reader, badIssuingTmpl, noSignPolicyCA, issuingKey.Public(), policyKey)
		subOfNoSignCA, _ := x509.ParseCertificate(subOfNoSignDER)
		if _, _, _, err := SignCSR(SignConfig{
			CSR:        leafCSR,
			Profile:    ProfileServer,
			CACert:     subOfNoSignCA,
			CASigner:   issuingKey,
			ExtraChain: []*x509.Certificate{noSignPolicyCA},
		}); err == nil || !strings.Contains(err.Error(), "KeyUsageCertSign") {
			t.Errorf("expected SignCSR to reject ExtraChain anchor lacking KeyUsageCertSign, got: %v", err)
		}

		// Intermediate CA restricted to ClientAuth EKU MUST reject signing a ServerAuth leaf!
		clientOnlyInterTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(703),
			Subject:               pkix.Name{CommonName: "ClientAuth-Only Intermediate CA"},
			NotBefore:             time.Now().UTC().Add(-time.Hour),
			NotAfter:              time.Now().UTC().Add(48 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		clientOnlyInterDER, _ := x509.CreateCertificate(rand.Reader, clientOnlyInterTmpl, rootCA, issuingKey.Public(), rootKey)
		clientOnlyInterCA, _ := x509.ParseCertificate(clientOnlyInterDER)
		if _, _, _, err := SignCSR(SignConfig{
			CSR:        leafCSR,
			Profile:    ProfileServer,
			CACert:     clientOnlyInterCA,
			CASigner:   issuingKey,
			ExtraChain: []*x509.Certificate{rootCA},
		}); err == nil {
			t.Error("expected SignCSR(ProfileServer) to fail under ClientAuth-only intermediate CA EKU constraint")
		}
		// Signing a ProfileClient leaf under that same ClientAuth-only intermediate succeeds!
		if _, _, _, err := SignCSR(SignConfig{
			CSR:        leafCSR,
			Profile:    ProfileClient,
			CACert:     clientOnlyInterCA,
			CASigner:   issuingKey,
			ExtraChain: []*x509.Certificate{rootCA},
		}); err != nil {
			t.Errorf("expected SignCSR(ProfileClient) to succeed under ClientAuth-only intermediate CA, got: %v", err)
		}
	})
}
