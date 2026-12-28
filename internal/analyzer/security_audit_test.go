package analyzer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

func TestOCSP_CertIDSerialBinding_Staleness_AndGETToPOSTFallback(t *testing.T) {
	root, rootKey := makeParityTestCA(t, "OCSP Test Root CA", nil, nil)
	inter, interKey := makeParityTestCA(t, "OCSP Test Issuing CA", root, rootKey)
	leafA, _ := makeParityTestLeaf(t, "a.example.com", []string{"a.example.com"}, inter, interKey)
	leafB, _ := makeParityTestLeaf(t, "b.example.com", []string{"b.example.com"}, inter, interKey)

	now := time.Now().UTC()

	// Signed Good OCSP response for leafB (different serial number than leafA!)
	respForB, err := ocsp.CreateResponse(inter, inter, ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: leafB.SerialNumber,
		ThisUpdate:   now.Add(-time.Hour),
		NextUpdate:   now.Add(time.Hour),
	}, interKey)
	if err != nil {
		t.Fatalf("ocsp.CreateResponse(leafB): %v", err)
	}

	// Signed Good (but STALE) OCSP response for leafA
	staleRespForA, err := ocsp.CreateResponse(inter, inter, ocsp.Response{
		Status:       ocsp.Good,
		SerialNumber: leafA.SerialNumber,
		ThisUpdate:   now.Add(-48 * time.Hour),
		NextUpdate:   now.Add(-2 * time.Hour),
	}, interKey)
	if err != nil {
		t.Fatalf("ocsp.CreateResponse(leafA): %v", err)
	}

	t.Run("stapled OCSP for wrong serial is rejected", func(t *testing.T) {
		state := &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{leafA, inter},
			OCSPResponse:     respForB,
		}
		res := CheckOCSPStaple(state, inter, leafA)
		if res.Status != OCSPError {
			t.Fatalf("expected OCSPError for wrong-serial stapled response, got status=%v (%s)", res.Status, res.StatusText)
		}
	})

	t.Run("stapled OCSP for matching serial succeeds and detects staleness", func(t *testing.T) {
		state := &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{leafA, inter},
			OCSPResponse:     staleRespForA,
		}
		res := CheckOCSPStaple(state, inter, leafA)
		if res.Status != OCSPGood || !res.IsStale {
			t.Fatalf("expected OCSPGood + IsStale=true, got status=%v stale=%v err=%q", res.Status, res.IsStale, res.Error)
		}
		if !strings.Contains(res.StatusText, "STALE") {
			t.Errorf("expected stale stapled OCSP StatusText to mention STALE, got %q", res.StatusText)
		}
	})

	t.Run("live OCSP URL-escapes GET, falls back once to POST on 405, and checks serial + staleness", func(t *testing.T) {
		allowLoopbackRevocation.Store(true)
		t.Cleanup(func() { allowLoopbackRevocation.Store(false) })
		var getHits, postHits int32
		serveWrongSerial := false

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				atomic.AddInt32(&getHits, 1)
				http.Error(w, "POST required", http.StatusMethodNotAllowed)
				return
			}
			atomic.AddInt32(&postHits, 1)
			w.Header().Set("Content-Type", "application/ocsp-response")
			if serveWrongSerial {
				_, _ = w.Write(respForB)
				return
			}
			_, _ = w.Write(staleRespForA)
		}))
		defer srv.Close()

		leafCopy := *leafA
		leafCopy.OCSPServer = []string{srv.URL}

		res := CheckOCSP(&leafCopy, inter, 2*time.Second)
		if res.Status != OCSPGood || !res.IsStale {
			t.Fatalf("expected OCSPGood + IsStale=true via POST fallback, got status=%v stale=%v err=%q", res.Status, res.IsStale, res.Error)
		}
		if atomic.LoadInt32(&getHits) != 1 || atomic.LoadInt32(&postHits) != 1 {
			t.Fatalf("expected 1 GET + 1 POST fallback, got GET=%d POST=%d", getHits, postHits)
		}

		// Now return leafB's valid OCSP response when querying leafA -> must fail closed!
		serveWrongSerial = true
		badRes := CheckOCSP(&leafCopy, inter, 2*time.Second)
		if badRes.Status != OCSPError {
			t.Fatalf("expected CheckOCSP to reject wrong-serial response, got status=%v", badRes.Status)
		}
	})

	t.Run("nil issuer handled gracefully without panic in CheckOCSP and CheckCRL", func(t *testing.T) {
		if res := CheckOCSP(leafA, nil, time.Second); res.Status != OCSPError {
			t.Errorf("CheckOCSP(nil issuer) status = %v, want OCSPError", res.Status)
		}
		leafWithCDP := *leafA
		leafWithCDP.CRLDistributionPoints = []string{"http://crl.example.com/ca.crl"}
		if crlRes := CheckCRL(&leafWithCDP, nil, time.Second); crlRes.Fetched || crlRes.FetchError == "" {
			t.Errorf("CheckCRL(nil issuer) expected FetchError, got %+v", crlRes)
		}
	})
}

func TestCRLAndRevocationSSRFAndLDAPSanitization(t *testing.T) {
	t.Run("LDAP command helpers neutralize shell and ANSI injection", func(t *testing.T) {
		malicious := "ldap://evil.test/cn=ca\"'`$(id)&|;\r\n\x1b]52;c;abc\x07"
		unixCmd := LDAPSearchCommand(malicious)
		winCmd := WindowsCRLCommand(malicious)

		for _, bad := range []string{"`", "$(", "\n", "\r", "\x1b"} {
			if strings.Contains(unixCmd, bad) {
				t.Errorf("LDAPSearchCommand leaked %q in %q", bad, unixCmd)
			}
			if strings.Contains(winCmd, bad) {
				t.Errorf("WindowsCRLCommand leaked %q in %q", bad, winCmd)
			}
		}
		// Single-quoted argument in LDAPSearchCommand must have zero inner single quotes
		if strings.Count(unixCmd, "'") != 2 {
			t.Errorf("LDAPSearchCommand should have exactly 2 wrapping single quotes, got %q", unixCmd)
		}
		// Double-quoted argument in WindowsCRLCommand must have zero inner double quotes
		if strings.Count(winCmd, `"`) != 2 {
			t.Errorf("WindowsCRLCommand should have exactly 2 wrapping double quotes, got %q", winCmd)
		}
	})

	t.Run("validateRevocationEndpointURL blocks non-HTTP schemes, loopback by default, and link-local metadata", func(t *testing.T) {
		blocked := []string{
			"http://169.254.169.254/latest/meta-data/",
			"http://[fe80::1]/ca.crl",
			"http://0.0.0.0/ca.crl",
			"http://127.0.0.1:8080/ca.crl",
			"http://[::1]/ca.crl",
			"http://localhost/ca.crl",
			"http://sub.localhost/ca.crl",
			"file:///etc/passwd",
			"gopher://example.com:70/_",
		}
		for _, raw := range blocked {
			if err := validateRevocationEndpointURL(raw); err == nil {
				t.Errorf("expected validateRevocationEndpointURL(%q) to fail", raw)
			}
		}
		if err := validateRevocationEndpointURL("http://crl.example.com/sha2.crl"); err != nil {
			t.Errorf("unexpected rejection of valid HTTP CDP: %v", err)
		}
	})

	t.Run("newRevocationHTTPClient blocks open redirect to loopback", func(t *testing.T) {
		client := newRevocationHTTPClient(time.Second, false, "http://crl.public.example/ca.crl")
		defer client.CloseIdleConnections()
		prevReq, _ := http.NewRequest("GET", "http://crl.public.example/ca.crl", nil)
		loopbackURL, _ := url.Parse("http://127.0.0.1:8080/internal")
		nextReq := &http.Request{URL: loopbackURL}

		if err := client.CheckRedirect(nextReq, []*http.Request{prevReq}); err == nil {
			t.Fatal("expected CheckRedirect to block redirect from external host to 127.0.0.1")
		}
	})

	t.Run("DialContext blocks DNS rebinding to link-local and loopback", func(t *testing.T) {
		blockedIPs := []struct {
			name          string
			resolved      string
			allowLoopback bool
		}{
			{"ipv4-metadata", "169.254.169.254", false},
			{"ipv4-metadata-even-from-loopback", "169.254.169.254", true},
			{"ipv6-link-local", "fe80::1", false},
			{"ipv4-mapped-metadata", "::ffff:169.254.169.254", false},
			{"unspecified", "0.0.0.0", false},
			{"dns-rebind-to-loopback-v4", "127.0.0.1", false},
			{"dns-rebind-to-loopback-v6", "::1", false},
		}

		for _, tc := range blockedIPs {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("HTTP_PROXY", "")
				t.Setenv("HTTPS_PROXY", "")
				t.Setenv("http_proxy", "")
				t.Setenv("https_proxy", "")

				initURL := "http://crl.public.example/ca.crl"
				if tc.allowLoopback {
					initURL = "http://127.0.0.1:8080/ca.crl"
					allowLoopbackRevocation.Store(true)
					t.Cleanup(func() { allowLoopbackRevocation.Store(false) })
				}
				lookupCalled := false
				fakeLookup := func(ctx context.Context, host string) ([]net.IPAddr, error) {
					lookupCalled = true
					return []net.IPAddr{{IP: net.ParseIP(tc.resolved)}}, nil
				}
				client := newRevocationHTTPClientWithLookup(time.Second, false, initURL, fakeLookup)
				defer client.CloseIdleConnections()
				if tr, ok := client.Transport.(*http.Transport); ok {
					tr.Proxy = nil
				}

				_, err := client.Get("http://rebind.attacker.example/ca.crl")
				if !lookupCalled {
					t.Fatalf("expected DialContext custom lookup to be invoked for %s", tc.resolved)
				}
				if err == nil {
					t.Fatalf("expected DialContext to block resolved IP %s (allowLoopback=%v)", tc.resolved, tc.allowLoopback)
				}
				if !strings.Contains(err.Error(), "refusing revocation connection") {
					t.Errorf("expected SSRF refusal error, got: %v", err)
				}
			})
		}
	})

	t.Run("CRL HTTPS retry triggers only on TLS verification errors and not on non-TLS errors", func(t *testing.T) {
		allowLoopbackRevocation.Store(true)
		t.Cleanup(func() { allowLoopbackRevocation.Store(false) })
		root, rootKey := makeParityTestCA(t, "CRL TLS Retry Root", nil, nil)
		leaf, _ := makeParityTestLeaf(t, "crl.example.com", []string{"crl.example.com"}, root, rootKey)

		now := time.Now().UTC()
		crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number:     big.NewInt(1),
			ThisUpdate: now.Add(-time.Hour),
			NextUpdate: now.Add(24 * time.Hour),
		}, root, rootKey)
		if err != nil {
			t.Fatalf("CreateRevocationList: %v", err)
		}

		// Self-signed HTTPS CRL server triggers x509.UnknownAuthorityError -> retries once insecurely.
		var tlsHits int32
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&tlsHits, 1)
			w.Header().Set("Content-Type", "application/pkix-crl")
			_, _ = w.Write(crlDER)
		}))
		defer tlsSrv.Close()

		leafTLS := *leaf
		leafTLS.CRLDistributionPoints = []string{tlsSrv.URL + "/ca.crl"}
		res := CheckCRL(&leafTLS, root, 2*time.Second)
		if !res.Fetched || res.IsRevoked || res.TLSWarning == "" {
			t.Fatalf("expected HTTPS CRL with self-signed TLS to succeed via retry with TLSWarning, got %+v", res)
		}
		if atomic.LoadInt32(&tlsHits) != 1 {
			t.Errorf("expected 1 successful HTTP request after TLS retry, got %d", tlsHits)
		}

		// Non-TLS error (e.g., SSRF-blocked or connection refused) must NOT be misclassified as TLS error or retried.
		if isTLSVerifyError(&net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded}) {
			t.Error("timeout/dial error must not be classified as TLS verify error")
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		closedAddr := ln.Addr().String()
		ln.Close()
		leafRefused := *leaf
		leafRefused.CRLDistributionPoints = []string{"https://" + closedAddr + "/ca.crl"}
		refusedRes := CheckCRL(&leafRefused, root, 2*time.Second)
		if refusedRes.Fetched || strings.Contains(refusedRes.FetchError, "CRL endpoint TLS error") {
			t.Errorf("expected non-TLS connection refused error without TLS label, got %+v", refusedRes)
		}
	})
}

func TestMustStapleASN1_NotYetValid_ZonedIPv6_UnhandledSANs_AndChainTopology(t *testing.T) {
	t.Run("hasMustStaple decodes ASN.1 SEQUENCE OF INTEGER accurately", func(t *testing.T) {
		// ASN.1 SEQUENCE { INTEGER 17 } encodes to 5 bytes total: 0x30 0x03 0x02 0x01 0x11.
		// A buggy byte-5 check (ext.Value[1] == 0x03 || len == 5) could misread non-5 features.
		falseBytes, err := asn1.Marshal([]int{17}) // status_request_v2 (17), NOT status_request (5)
		if err != nil {
			t.Fatalf("asn1.Marshal: %v", err)
		}
		certNo := &x509.Certificate{
			Extensions: []pkix.Extension{{
				Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24},
				Value: falseBytes,
			}},
		}
		if hasMustStaple(certNo) {
			t.Fatal("hasMustStaple falsely matched TLS feature 17 (status_request_v2)")
		}

		trueBytes, _ := asn1.Marshal([]int{17, 5})
		certYes := &x509.Certificate{
			Extensions: []pkix.Extension{{
				Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24},
				Value: trueBytes,
			}},
		}
		if !hasMustStaple(certYes) {
			t.Fatal("hasMustStaple failed to detect TLS feature 5 (status_request)")
		}
	})

	t.Run("NotBefore in future sets IsNotYetValid and WrittenInCrayon", func(t *testing.T) {
		root, rootKey := makeParityTestCA(t, "Future Root", nil, nil)
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		now := time.Now()
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(77),
			Subject:      pkix.Name{CommonName: "future.example.com"},
			DNSNames:     []string{"future.example.com"},
			NotBefore:    now.Add(48 * time.Hour),
			NotAfter:     now.Add(90 * 24 * time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, root, &key.PublicKey, rootKey)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		cert, _ := x509.ParseCertificate(der)

		ca := AnalyzeCert(cert, 0, 2, "future.example.com")
		if !ca.IsNotYetValid || ca.IsExpired {
			t.Fatalf("expected IsNotYetValid=true IsExpired=false, got IsNotYetValid=%v IsExpired=%v", ca.IsNotYetValid, ca.IsExpired)
		}
		if ca.ExpiryGrade != WrittenInCrayon || ca.OverallGrade != WrittenInCrayon {
			t.Fatalf("expected WrittenInCrayon grade for future NotBefore cert, got expiry=%v overall=%v", ca.ExpiryGrade, ca.OverallGrade)
		}
	})

	t.Run("Zoned IPv6 target matches IPv6 SAN cleanly", func(t *testing.T) {
		root, rootKey := makeParityTestCA(t, "IPv6 Root", nil, nil)
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(88),
			Subject:      pkix.Name{CommonName: "ipv6-node"},
			IPAddresses:  []net.IP{net.ParseIP("fe80::1")},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, root, &key.PublicKey, rootKey)
		cert, _ := x509.ParseCertificate(der)

		ca := AnalyzeCert(cert, 0, 2, "fe80::1%en0")
		if !ca.HostnameMatch {
			t.Fatalf("expected %q to match IP SAN fe80::1 after stripping zone ID", "fe80::1%en0")
		}
	})

	t.Run("URI and raw otherName SANs populate HasNonHostSANs and OtherSANTypes", func(t *testing.T) {
		spiffeURI, _ := url.Parse("spiffe://corp.internal/ns/prod/sa/payments")
		// Build a raw SubjectAltName SEQUENCE containing [6] IA5String URI and [0] otherName
		rawSANSeq, err := asn1.Marshal([]asn1.RawValue{
			{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(spiffeURI.String())},
			{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: []byte{0x06, 0x03, 0x55, 0x04, 0x03}},
		})
		if err != nil {
			t.Fatalf("asn1.Marshal SAN: %v", err)
		}

		root, rootKey := makeParityTestCA(t, "SPIFFE Root", nil, nil)
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(99),
			Subject:      pkix.Name{CommonName: "payments-workload"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(90 * 24 * time.Hour),
			ExtraExtensions: []pkix.Extension{{
				Id:    asn1.ObjectIdentifier{2, 5, 29, 17},
				Value: rawSANSeq,
			}},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, root, &key.PublicKey, rootKey)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}

		ca := AnalyzeCert(cert, 0, 2, "payments.corp.internal")
		if !ca.MissingSANs || !ca.HasNonHostSANs {
			t.Fatalf("expected MissingSANs=true and HasNonHostSANs=true, got MissingSANs=%v HasNonHostSANs=%v", ca.MissingSANs, ca.HasNonHostSANs)
		}
		if len(ca.URIs) != 1 || ca.URIs[0] != spiffeURI.String() {
			t.Fatalf("unexpected URIs: %+v", ca.URIs)
		}
		if len(ca.OtherSANTypes) != 1 || ca.OtherSANTypes[0] != "otherName" {
			t.Fatalf("unexpected OtherSANTypes: %+v", ca.OtherSANTypes)
		}
	})

	t.Run("Out-of-order [Leaf, Root, Intermediate] finds true issuer and does not false-flag missing intermediate", func(t *testing.T) {
		root, rootKey := makeParityTestCA(t, "Order Test Root CA", nil, nil)
		inter, interKey := makeParityTestCA(t, "Order Test Intermediate CA", root, rootKey)
		leaf, _ := makeParityTestLeaf(t, "order.example.com", []string{"order.example.com"}, inter, interKey)

		shuffled := []*x509.Certificate{leaf, root, inter}
		issuer := FindIssuerCert(leaf, shuffled)
		if issuer == nil || issuer.Subject.CommonName != "Order Test Intermediate CA" {
			t.Fatalf("FindIssuerCert on [leaf, root, inter] returned %v, want Order Test Intermediate CA", issuer)
		}

		state := &tls.ConnectionState{PeerCertificates: shuffled}
		chain := AnalyzeChain(state, "order.example.com", true, "")
		if chain.ChainOrderCorrect {
			t.Error("expected ChainOrderCorrect=false on [leaf, root, inter]")
		}
		if chain.HasMissingIntermediate {
			t.Error("expected HasMissingIntermediate=false when intermediate IS present in shuffled chain")
		}
		if !chain.HasUnnecessaryRoot {
			t.Error("expected HasUnnecessaryRoot=true when self-signed root is sent on wire")
		}
	})

	t.Run("Cross-signed top CA is not flagged as unnecessary self-signed root", func(t *testing.T) {
		anchorRoot, anchorKey := makeParityTestCA(t, "Legacy Trusted Root CA", nil, nil)
		crossSignedCA, crossKey := makeParityTestCA(t, "Modern Root Cross-Signed", anchorRoot, anchorKey)
		leaf, _ := makeParityTestLeaf(t, "cross.example.com", []string{"cross.example.com"}, crossSignedCA, crossKey)

		state := &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf, crossSignedCA}}
		chain := AnalyzeChain(state, "cross.example.com", true, "")
		if chain.HasUnnecessaryRoot {
			t.Error("expected cross-signed CA (not self-signed) NOT to be flagged as HasUnnecessaryRoot")
		}
	})
}

func TestCTLog_ParsesEmbeddedSCTOnUntrustedChain_AndValidatesRFC6962Bounds(t *testing.T) {
	// Construct a valid RFC 6962 v1 SCT:
	// version(1)=0 + log_id(32) + timestamp_ms(8) + ext_len(2)=0 + hash_alg(1)=4 + sig_alg(1)=3 + sig_len(2)=4 + sig(4)
	var sct []byte
	sct = append(sct, 0x00)                // v1
	sct = append(sct, make([]byte, 32)...) // 32-byte LogID
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(1735689600000)) // 2025-01-01T00:00:00Z
	sct = append(sct, ts[:]...)
	sct = append(sct, 0x00, 0x00)             // extensions length = 0
	sct = append(sct, 0x04, 0x03)             // SHA256 + ECDSA
	sct = append(sct, 0x00, 0x04, 1, 2, 3, 4) // 4-byte signature

	var sctList []byte
	var entryLen [2]byte
	binary.BigEndian.PutUint16(entryLen[:], uint16(len(sct)))
	entry := append(entryLen[:], sct...)
	var listLen [2]byte
	binary.BigEndian.PutUint16(listLen[:], uint16(len(entry)))
	sctList = append(listLen[:], entry...)

	octetWrapped, err := asn1.Marshal(sctList)
	if err != nil {
		t.Fatalf("asn1.Marshal: %v", err)
	}

	cert := &x509.Certificate{
		Extensions: []pkix.Extension{{
			Id:    sctExtensionOID,
			Value: octetWrapped,
		}},
	}

	// Even when trustStoreVerified == false (e.g. expired public cert or --insecure),
	// embedded SCTs MUST still be parsed and reported!
	res := CheckCTLogs(cert, false)
	if !res.Found || len(res.SCTs) != 1 || res.IsPrivateCA {
		t.Fatalf("expected embedded SCT to be parsed when trustStoreVerified=false, got %+v", res)
	}

	// Truncated 43-byte SCT (missing DigitallySigned header) must fail validation
	if _, err := parseSCT(make([]byte, 43)); err == nil {
		t.Fatal("expected 43-byte truncated SCT to be rejected (<47 bytes)")
	}
	// Unsupported SCT version (v2 = 1) must fail validation
	badVer := append([]byte(nil), sct...)
	badVer[0] = 1
	if _, err := parseSCT(badVer); err == nil {
		t.Fatal("expected non-v1 SCT to be rejected")
	}
}

func TestAnalyzerAuditRegressions(t *testing.T) {
	root, rootKey := makeParityTestCA(t, "Audit Root CA", nil, nil)
	inter, interKey := makeParityTestCA(t, "Audit Issuing CA", root, rootKey)
	leaf, _ := makeParityTestLeaf(t, "audit.example.com", []string{"audit.example.com"}, inter, interKey)
	otherRoot, otherRootKey := makeParityTestCA(t, "Unrelated Root CA", nil, nil)
	unrelated, _ := makeParityTestLeaf(t, "other.example.com", []string{"other.example.com"}, otherRoot, otherRootKey)

	t.Run("BUG-03 gradeChain allows dual-verdict divergence on [Leaf, Root, Intermediate] while failing [Intermediate, Leaf]", func(t *testing.T) {
		// Use 90+ day validity so ExpiryGrade is MainCharacterEnergy (> 30 days).
		pkiChain, rootPEM := buildTestPKI(t, "audit.example.com", []string{"audit.example.com"}, nil)
		rootCerts, _, err := LoadLocalCertificates(rootPEM)
		if err != nil || len(rootCerts) != 1 {
			t.Fatalf("LoadLocalCertificates(rootPEM): %v (len=%d)", err, len(rootCerts))
		}
		healthyLeaf, healthyInter, healthyRoot := pkiChain[0], pkiChain[1], rootCerts[0]

		shuffledLeafFirst := AnalyzeChain(&tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{healthyLeaf, healthyRoot, healthyInter},
		}, "audit.example.com", false, rootPEM)
		if shuffledLeafFirst.ChainOrderCorrect {
			t.Fatal("expected ChainOrderCorrect=false on [Leaf, Root, Intermediate]")
		}
		if !shuffledLeafFirst.TrustStoreVerified {
			t.Fatalf("expected TrustStoreVerified=true on shuffled-but-complete chain, got err=%q", shuffledLeafFirst.VerificationError)
		}
		if shuffledLeafFirst.OverallGrade != MainCharacterEnergy {
			t.Fatalf("expected gradeChain to return MainCharacterEnergy when leaf is at index 0, got %v", shuffledLeafFirst.OverallGrade)
		}

		reversedCAFirst := AnalyzeChain(&tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{healthyInter, healthyLeaf},
		}, "audit.example.com", true, "")
		if reversedCAFirst.ChainOrderCorrect {
			t.Fatal("expected ChainOrderCorrect=false on [Intermediate, Leaf]")
		}
		if reversedCAFirst.OverallGrade != WrittenInCrayon {
			t.Fatalf("expected gradeChain to return WrittenInCrayon when index 0 is a CA under -i, got %v", reversedCAFirst.OverallGrade)
		}
	})

	t.Run("BUG-04 FindIssuerCert handles nil chain[1], unrelated certs, and duplicate leaf safely", func(t *testing.T) {
		if got := FindIssuerCert(leaf, []*x509.Certificate{leaf, nil}); got != nil {
			t.Errorf("FindIssuerCert([leaf, nil]) = %v, want nil", got)
		}
		if got := FindIssuerCert(leaf, []*x509.Certificate{leaf, unrelated}); got != nil {
			t.Errorf("FindIssuerCert([leaf, unrelated]) = %v, want nil", got)
		}
		if got := FindIssuerCert(leaf, []*x509.Certificate{leaf, leaf}); got != nil {
			t.Errorf("FindIssuerCert([leaf, leaf]) = %v, want nil", got)
		}
	})

	t.Run("BUG-05 AnalyzeChain grades empty peer certificate chain as WrittenInCrayon", func(t *testing.T) {
		for _, skip := range []bool{false, true} {
			empty := AnalyzeChain(&tls.ConnectionState{}, "audit.example.com", skip, "")
			if empty.OverallGrade != WrittenInCrayon || empty.VerificationError == "" {
				t.Errorf("skipVerify=%v: empty chain got grade=%v err=%q, want WrittenInCrayon + error",
					skip, empty.OverallGrade, empty.VerificationError)
			}
		}
	})

	t.Run("BUG-09 BUG-34 BUG-35 DetectCAOrigin untrusted-root matching, ISRG/GTS brands, and URI parsing", func(t *testing.T) {
		pubLeaf := *leaf
		pubLeaf.PolicyIdentifiers = []asn1.ObjectIdentifier{{2, 23, 140, 1, 2, 1}} // DV
		pubLeaf.Issuer.Organization = []string{"Let's Encrypt"}

		for _, rootName := range []string{"ISRG Root X1", "GTS Root R1"} {
			res := DetectCAOrigin(ChainAnalysis{
				TrustStoreVerified: true,
				TrustedRootName:    rootName,
			}, &pubLeaf, true)
			if res.Assessment != "public_ca" || res.Score > -80 {
				t.Errorf("root %q: got assessment=%q score=%d, want public_ca and <= -80", rootName, res.Assessment, res.Score)
			}
		}

		// Non-trust errors (expired, hostname mismatch, wrong order) must NOT get +50 unknown root CA points.
		for _, nonRootErr := range []string{
			"x509: certificate has expired or is not yet valid",
			"x509: certificate is valid for a.example.com, not b.example.com",
			"invalid chain order: certificate at position 0 (CA) is a CA certificate",
		} {
			res := DetectCAOrigin(ChainAnalysis{
				TrustStoreVerified: false,
				VerificationError:  nonRootErr,
			}, &pubLeaf, true)
			for _, ev := range res.Evidence {
				if ev.Factor == "Trust Store" && ev.Points > 0 {
					t.Errorf("non-root error %q falsely awarded +%d Trust Store points", nonRootErr, ev.Points)
				}
			}
		}

		// Genuine untrusted-root errors across Linux/Go and macOS SecTrust MUST get +50 points.
		for _, rootErr := range []string{
			"x509: certificate signed by unknown authority",
			`x509: “Corp Root CA” certificate is not trusted`,
			`x509: “corp.internal” certificate is not standards compliant`,
		} {
			res := DetectCAOrigin(ChainAnalysis{
				TrustStoreVerified: false,
				VerificationError:  rootErr,
			}, leaf, false)
			got50 := false
			for _, ev := range res.Evidence {
				if ev.Factor == "Trust Store" && ev.Points == 50 {
					got50 = true
				}
			}
			if !got50 {
				t.Errorf("expected +50 Trust Store points for %q, got evidence=%+v", rootErr, res.Evidence)
			}
		}

		// URI host extraction & AIA/CDP scoring edge cases
		if got := extractHostFromURI("HTTP://PKI.CORP.LOCAL:8080/ca.crl"); !strings.EqualFold(got, "pki.corp.local") {
			t.Errorf("extractHostFromURI(uppercase+port) = %q, want pki.corp.local", got)
		}
		if got := extractHostFromURI("http://[fd00::1]/ca.crl"); got != "fd00::1" {
			t.Errorf("extractHostFromURI(portless IPv6) = %q, want fd00::1", got)
		}

		publicWithSubAdPath := &x509.Certificate{
			CRLDistributionPoints: []string{"http://crl.example.com/sub.ad/ca.crl"},
		}
		if pts, ev := scoreAIACDP(publicWithSubAdPath); pts != 0 {
			t.Errorf("expected 0 points for public URL with /sub.ad/ path segment, got %d (%+v)", pts, ev)
		}

		for _, internalURI := range []string{
			"LDAPS://ad.corp.example.com:636/CN=CA?certificateRevocationList",
			"HTTP://PKI.CORP.LOCAL:8080/ca.crl",
			"http://[fd00::1]/ca.crl",
			"http://intranet:8080/ca.crl",
		} {
			c := &x509.Certificate{CRLDistributionPoints: []string{internalURI}}
			if pts, _ := scoreAIACDP(c); pts != 40 {
				t.Errorf("expected 40 AIA/CDP points for %q, got %d", internalURI, pts)
			}
		}
	})

	t.Run("BUG-36 gradeSignatureAlg grades RSA-PSS as pass and DSAWithSHA1 as fail", func(t *testing.T) {
		for _, alg := range []x509.SignatureAlgorithm{
			x509.SHA256WithRSAPSS,
			x509.SHA384WithRSAPSS,
			x509.SHA512WithRSAPSS,
		} {
			if got := gradeSignatureAlg(alg); got != MainCharacterEnergy {
				t.Errorf("gradeSignatureAlg(%v) = %v, want MainCharacterEnergy", alg, got)
			}
		}
		if got := gradeSignatureAlg(x509.DSAWithSHA1); got != WrittenInCrayon {
			t.Errorf("gradeSignatureAlg(DSAWithSHA1) = %v, want WrittenInCrayon", got)
		}
	})

	t.Run("BUG-37 CheckOCSP fails over to secondary OCSPServer without POST retry on transport failure", func(t *testing.T) {
		// Default allowLoopbackRevocation=false blocks loopback without retrying POST;
		// now enable loopback and test transport failure on closed port #1 -> failover to server #2.
		blockedLeaf := *leaf
		blockedLeaf.OCSPServer = []string{"http://127.0.0.1:8080/ocsp"}
		blockedRes := CheckOCSP(&blockedLeaf, inter, time.Second)
		if blockedRes.Status != OCSPError || !strings.Contains(blockedRes.Error, "loopback") {
			t.Fatalf("expected default loopback SSRF block on CheckOCSP, got %+v", blockedRes)
		}

		allowLoopbackRevocation.Store(true)
		t.Cleanup(func() { allowLoopbackRevocation.Store(false) })

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}
		deadURL := "http://" + ln.Addr().String()
		ln.Close()

		goodOCSPBytes, err := ocsp.CreateResponse(inter, inter, ocsp.Response{
			Status:       ocsp.Good,
			SerialNumber: leaf.SerialNumber,
			ThisUpdate:   time.Now().Add(-time.Hour),
			NextUpdate:   time.Now().Add(time.Hour),
		}, interKey)
		if err != nil {
			t.Fatalf("ocsp.CreateResponse: %v", err)
		}

		srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/ocsp-response")
			_, _ = w.Write(goodOCSPBytes)
		}))
		defer srv2.Close()

		failoverLeaf := *leaf
		failoverLeaf.OCSPServer = []string{deadURL, srv2.URL}
		res := CheckOCSP(&failoverLeaf, inter, 2*time.Second)
		if res.Status != OCSPGood || res.ResponderURL != srv2.URL {
			t.Fatalf("expected OCSP failover to %s with OCSPGood, got %+v", srv2.URL, res)
		}
	})

	t.Run("BUG-53 DiagnosticReport MarshalJSON emits scan_duration_ms in milliseconds", func(t *testing.T) {
		rep := DiagnosticReport{
			ScanDuration: 175 * time.Millisecond,
			Timestamp:    time.Unix(1700000000, 0).UTC(),
		}
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("json.Marshal(DiagnosticReport): %v", err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		if got, ok := decoded["scan_duration_ms"].(float64); !ok || int64(got) != 175 {
			t.Fatalf("scan_duration_ms = %v, want 175 (json=%s)", decoded["scan_duration_ms"], string(raw))
		}
	})

	t.Run("BUG-67 CheckCRL trims endpoints, records trailing SkippedLDAP, and reports unsupported schemes", func(t *testing.T) {
		allowLoopbackRevocation.Store(true)
		t.Cleanup(func() { allowLoopbackRevocation.Store(false) })

		crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number:     big.NewInt(2),
			ThisUpdate: time.Now().Add(-time.Hour),
			NextUpdate: time.Now().Add(24 * time.Hour),
		}, inter, interKey)
		if err != nil {
			t.Fatalf("CreateRevocationList: %v", err)
		}
		crlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(crlDER)
		}))
		defer crlSrv.Close()

		ldapURI := "ldap://ad.corp.example.com/CN=CA?certificateRevocationList"
		leafMixed := *leaf
		leafMixed.CRLDistributionPoints = []string{"  " + crlSrv.URL + "/ca.crl  ", " " + ldapURI + " "}
		res := CheckCRL(&leafMixed, inter, 2*time.Second)
		if !res.Fetched || len(res.SkippedLDAP) != 1 || res.SkippedLDAP[0] != ldapURI {
			t.Fatalf("expected HTTP CRL success + trailing SkippedLDAP recorded, got %+v", res)
		}

		leafFTP := *leaf
		leafFTP.CRLDistributionPoints = []string{"ftp://files.example.com/ca.crl"}
		ftpRes := CheckCRL(&leafFTP, inter, time.Second)
		if ftpRes.StatusText == "" {
			t.Fatalf("expected non-empty StatusText for unsupported CDP scheme, got %+v", ftpRes)
		}
	})
}
