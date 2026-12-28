package probe

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func buildLegacyTestCertChain(t *testing.T, leafCN string) (leafDER, interDER []byte) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1001),
		Subject:               pkix.Name{CommonName: "Legacy Issuing CA", Organization: []string{"Peep Test PKI"}},
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	interDER, err = x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(CA): %v", err)
	}
	caCert, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatalf("ParseCertificate(CA): %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(Leaf): %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2002),
		Subject:      pkix.Name{CommonName: leafCN},
		DNSNames:     []string{leafCN, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err = x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CreateCertificate(Leaf): %v", err)
	}
	return leafDER, interDER
}

func startMultiAcceptServer(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				handler(c)
			}(conn)
		}
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	return port
}

func buildMockSSLv2ServerHelloFrame(ver uint16, certType byte, certDER []byte, cipherSpecs []uint32, connID []byte) []byte {
	cipherBytes := make([]byte, 0, len(cipherSpecs)*3)
	for _, spec := range cipherSpecs {
		cipherBytes = append(cipherBytes,
			byte((spec>>16)&0xFF),
			byte((spec>>8)&0xFF),
			byte(spec&0xFF),
		)
	}
	bodyLen := 11 + len(certDER) + len(cipherBytes) + len(connID)
	pkt := make([]byte, 2+bodyLen)
	pkt[0] = 0x80 | byte((bodyLen>>8)&0x7F)
	pkt[1] = byte(bodyLen & 0xFF)
	pkt[2] = ssl2MsgServerHello
	pkt[3] = 0x00 // session_id_hit = 0
	pkt[4] = certType
	binary.BigEndian.PutUint16(pkt[5:7], ver)
	binary.BigEndian.PutUint16(pkt[7:9], uint16(len(certDER)))
	binary.BigEndian.PutUint16(pkt[9:11], uint16(len(cipherBytes)))
	binary.BigEndian.PutUint16(pkt[11:13], uint16(len(connID)))
	off := 13
	off += copy(pkt[off:], certDER)
	off += copy(pkt[off:], cipherBytes)
	copy(pkt[off:], connID)
	return pkt
}

func wrapSSLv3HandshakeMsg(hsType byte, body []byte) []byte {
	out := make([]byte, 4+len(body))
	out[0] = hsType
	out[1] = byte((len(body) >> 16) & 0xFF)
	out[2] = byte((len(body) >> 8) & 0xFF)
	out[3] = byte(len(body) & 0xFF)
	copy(out[4:], body)
	return out
}

func wrapSSLv3Record(recType byte, ver uint16, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = recType
	binary.BigEndian.PutUint16(out[1:3], ver)
	binary.BigEndian.PutUint16(out[3:5], uint16(len(payload)))
	copy(out[5:], payload)
	return out
}

func buildMockSSLv3ServerHelloBody(ver uint16, sid []byte, cipherID uint16) []byte {
	body := make([]byte, 2+32+1+len(sid)+2+1)
	binary.BigEndian.PutUint16(body[0:2], ver)
	for i := 0; i < 32; i++ {
		body[2+i] = byte(0xA0 + i)
	}
	body[34] = byte(len(sid))
	copy(body[35:35+len(sid)], sid)
	off := 35 + len(sid)
	binary.BigEndian.PutUint16(body[off:off+2], cipherID)
	body[off+2] = 0x00
	return body
}

func buildMockSSLv3CertificateBody(ders ...[]byte) []byte {
	var list []byte
	for _, der := range ders {
		entry := make([]byte, 3+len(der))
		entry[0] = byte((len(der) >> 16) & 0xFF)
		entry[1] = byte((len(der) >> 8) & 0xFF)
		entry[2] = byte(len(der) & 0xFF)
		copy(entry[3:], der)
		list = append(list, entry...)
	}
	body := make([]byte, 3+len(list))
	body[0] = byte((len(list) >> 16) & 0xFF)
	body[1] = byte((len(list) >> 8) & 0xFF)
	body[2] = byte(len(list) & 0xFF)
	copy(body[3:], list)
	return body
}

func TestLegacySSL_SuiteCatalogsAndCipherNames(t *testing.T) {
	if VersionSSL20 != 0x0002 {
		t.Fatalf("VersionSSL20 = 0x%04X, want 0x0002", VersionSSL20)
	}

	v2 := LegacySSLv2CipherSuites()
	if len(v2) != 7 {
		t.Fatalf("len(LegacySSLv2CipherSuites()) = %d, want 7", len(v2))
	}
	for _, s := range v2 {
		if s.Version != "SSLv2" {
			t.Errorf("SSLv2 suite %s Version = %q, want SSLv2", s.Name, s.Version)
		}
		if got := SSLv2CipherName(s.ID); got != s.Name {
			t.Errorf("SSLv2CipherName(0x%06X) = %q, want %q", s.ID, got, s.Name)
		}
	}
	// Verify defensive copy
	v2[0].Name = "MUTATED"
	if LegacySSLv2CipherSuites()[0].Name == "MUTATED" {
		t.Fatal("LegacySSLv2CipherSuites did not return a defensive copy")
	}
	if got := SSLv2CipherName(0xABCDEF); got != "SSL2_CK_0xABCDEF" {
		t.Errorf("SSLv2CipherName(0xABCDEF) = %q, want SSL2_CK_0xABCDEF", got)
	}

	v3 := LegacySSLv3CipherSuites()
	if len(v3) < 20 {
		t.Fatalf("expected comprehensive SSLv3 suite list, got %d suites", len(v3))
	}
	for _, s := range v3 {
		if s.Version != "SSLv3" {
			t.Errorf("SSLv3 suite %s Version = %q, want SSLv3", s.Name, s.Version)
		}
	}
	v3[0].Name = "MUTATED"
	if LegacySSLv3CipherSuites()[0].Name == "MUTATED" {
		t.Fatal("LegacySSLv3CipherSuites did not return a defensive copy")
	}
	if got := SSLv3CipherName(0x0004); got != "TLS_RSA_WITH_RC4_128_MD5" {
		t.Errorf("SSLv3CipherName(0x0004) = %q, want TLS_RSA_WITH_RC4_128_MD5", got)
	}
	if got := SSLv3CipherName(0x000A); got != "TLS_RSA_WITH_3DES_EDE_CBC_SHA" {
		t.Errorf("SSLv3CipherName(0x000A) = %q, want TLS_RSA_WITH_3DES_EDE_CBC_SHA", got)
	}
	if got := SSLv3CipherName(0xDEAD); got != "0xDEAD" {
		t.Errorf("SSLv3CipherName(0xDEAD) = %q, want 0xDEAD", got)
	}
}

func TestProbeSSLv2_And_ProbeFallback_DirectTLS_And_SMTPStartTLS(t *testing.T) {
	leafDER, _ := buildLegacyTestCertChain(t, "ssl2-appliance.example.test")

	serveSSLv2Engine := func(c net.Conn) {
		var prefix [2]byte
		if _, err := io.ReadFull(c, prefix[:]); err != nil {
			return
		}
		// Standard TLS 1.x / SSLv3 5-byte record header (0x16 0x03 ...):
		// An SSLv2-only appliance rejects TLS/SSLv3 ClientHello with an SSLv2 handshake/error
		// or TLS protocol_version alert, triggering Probe()'s legacy fallback.
		if (prefix[0] & 0x80) == 0 {
			var rem [3]byte
			if _, err := io.ReadFull(c, rem[:]); err != nil {
				return
			}
			recLen := int(binary.BigEndian.Uint16(rem[1:3]))
			if recLen > 0 && recLen <= 4096 {
				_, _ = io.CopyN(io.Discard, c, int64(recLen))
			}
			// Reply with SSLv2 SSL-MT-ERROR (0x80 0x03 0x00 0x00 0x01):
			// Go crypto/tls reports "tls: unsupported SSLv2 handshake received",
			// and ProbeSSLv3 cleanly reports Supported=false so Probe falls back to ProbeSSLv2.
			_, _ = c.Write([]byte{0x80, 0x03, ssl2MsgError, 0x00, 0x01})
			return
		}

		// SSLv2 2-byte header
		msgLen := ((int(prefix[0]) & 0x7F) << 8) | int(prefix[1])
		if msgLen < 9 || msgLen > 1024 {
			return
		}
		msg := make([]byte, msgLen)
		if _, err := io.ReadFull(c, msg); err != nil {
			return
		}
		if msg[0] != ssl2MsgClientHello || binary.BigEndian.Uint16(msg[1:3]) != VersionSSL20 {
			return
		}
		cLen := int(binary.BigEndian.Uint16(msg[3:5]))
		sLen := int(binary.BigEndian.Uint16(msg[5:7]))
		chLen := int(binary.BigEndian.Uint16(msg[7:9]))
		if cLen != 21 || sLen != 0 || chLen != 16 || 9+cLen+sLen+chLen != len(msg) {
			return
		}

		// Include duplicate 0x0700C0 to verify AdvertisedSuites deduplication.
		resp := buildMockSSLv2ServerHelloFrame(
			VersionSSL20,
			ssl2CertTypeX509,
			leafDER,
			[]uint32{0x0700C0, 0x010080, 0x0700C0},
			[]byte("0123456789abcdef"),
		)
		_, _ = c.Write(resp)
	}

	t.Run("Direct TLS ProbeSSLv2 and Probe cleartext cert fallback", func(t *testing.T) {
		port := startMultiAcceptServer(t, serveSSLv2Engine)

		v2Res, err := ProbeSSLv2(ProbeOptions{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second})
		if err != nil {
			t.Fatalf("ProbeSSLv2 error: %v", err)
		}
		if !v2Res.Supported || v2Res.NegotiatedVersion != VersionSSL20 {
			t.Fatalf("expected Supported=true Version=0x0002, got %+v", v2Res)
		}
		if len(v2Res.AdvertisedSuites) != 2 {
			t.Fatalf("expected 2 deduplicated AdvertisedSuites, got %d (%+v)", len(v2Res.AdvertisedSuites), v2Res.AdvertisedSuites)
		}
		if v2Res.NegotiatedSuite.ID != 0x0700C0 || v2Res.NegotiatedSuite.Name != "SSL_CK_DES_192_EDE3_CBC_WITH_MD5" {
			t.Errorf("unexpected NegotiatedSuite: %+v", v2Res.NegotiatedSuite)
		}
		if len(v2Res.PeerCertificates) != 1 || v2Res.PeerCertificates[0].Subject.CommonName != "ssl2-appliance.example.test" {
			t.Fatalf("unexpected PeerCertificates: %+v", v2Res.PeerCertificates)
		}

		fullRes, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second})
		if err != nil {
			t.Fatalf("Probe fallback to SSLv2 failed: %v", err)
		}
		if fullRes.ConnState == nil || fullRes.ConnState.Version != VersionSSL20 {
			t.Fatalf("expected ConnState.Version=0x0002, got %+v", fullRes.ConnState)
		}
		if fullRes.ConnState.CipherSuite != 0 {
			t.Errorf("expected ConnState.CipherSuite=0 for 24-bit SSLv2 cipher spec, got 0x%04X", fullRes.ConnState.CipherSuite)
		}
		if fullRes.LegacyCipherName != "SSL_CK_DES_192_EDE3_CBC_WITH_MD5" {
			t.Errorf("LegacyCipherName = %q, want SSL_CK_DES_192_EDE3_CBC_WITH_MD5", fullRes.LegacyCipherName)
		}
		if len(fullRes.ConnState.PeerCertificates) != 1 || fullRes.ConnState.PeerCertificates[0].Subject.CommonName != "ssl2-appliance.example.test" {
			t.Fatalf("expected SSLv2 fallback leaf cert, got %+v", fullRes.ConnState.PeerCertificates)
		}
	})

	t.Run("SMTP STARTTLS ProbeSSLv2 and Probe cleartext cert fallback", func(t *testing.T) {
		port := startMultiAcceptServer(t, func(c net.Conn) {
			_, _ = c.Write([]byte("220 legacy-mta.example.test ESMTP\r\n"))
			r := bufio.NewReader(c)
			if line, err := r.ReadString('\n'); err != nil || !strings.HasPrefix(strings.ToUpper(line), "EHLO ") {
				return
			}
			_, _ = c.Write([]byte("250-legacy-mta.example.test\r\n250 STARTTLS\r\n"))
			if line, err := r.ReadString('\n'); err != nil || strings.TrimSpace(strings.ToUpper(line)) != "STARTTLS" {
				return
			}
			_, _ = c.Write([]byte("220 Ready to start SSL\r\n"))
			serveSSLv2Engine(wrapBufferedConn(c, r))
		})

		v2Res, err := ProbeSSLv2(ProbeOptions{Host: "127.0.0.1", Port: port, Proto: "smtp", Timeout: 2 * time.Second})
		if err != nil || !v2Res.Supported {
			t.Fatalf("ProbeSSLv2(smtp) failed: res=%+v err=%v", v2Res, err)
		}

		fullRes, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, Proto: "smtp", Timeout: 2 * time.Second})
		if err != nil {
			t.Fatalf("Probe(smtp -> SSLv2 fallback) failed: %v", err)
		}
		if fullRes.ProbeType != "smtp" || fullRes.ConnState.Version != VersionSSL20 {
			t.Fatalf("unexpected ProbeResult: type=%q ver=0x%04X", fullRes.ProbeType, fullRes.ConnState.Version)
		}
		if fullRes.ConnState.PeerCertificates[0].Subject.CommonName != "ssl2-appliance.example.test" {
			t.Errorf("leaf CN = %q, want ssl2-appliance.example.test", fullRes.ConnState.PeerCertificates[0].Subject.CommonName)
		}
	})
}

func TestProbeSSLv3_FragmentedChain_Protocols_And_TLS10DowngradeGuard(t *testing.T) {
	leafDER, interDER := buildLegacyTestCertChain(t, "ssl3-appliance.example.test")
	supportedServerSuites := []uint16{0x000A, 0x0004} // 3DES and RC4-MD5

	serveSSLv3Engine := func(c io.ReadWriter, replyVersion uint16) {
		var hdr [5]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		if hdr[0] != ssl3RecordHandshake || hdr[1] != 0x03 {
			return
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen < 43 || recLen > 4096 {
			return
		}
		payload := make([]byte, recLen)
		if _, err := io.ReadFull(c, payload); err != nil {
			return
		}
		if payload[0] != ssl3HSClientHello {
			return
		}
		clientVer := binary.BigEndian.Uint16(payload[4:6])
		// Reject modern TLS 1.2+ ClientHellos with fatal protocol_version (70) alert.
		if clientVer != tls.VersionSSL30 {
			_, _ = c.Write(wrapSSLv3Record(ssl3RecordAlert, tls.VersionSSL30, []byte{0x02, 0x46}))
			return
		}

		sidLen := int(payload[38])
		off := 39 + sidLen
		if off+2 > len(payload) {
			return
		}
		csLen := int(binary.BigEndian.Uint16(payload[off : off+2]))
		off += 2
		if off+csLen > len(payload) || csLen%2 != 0 {
			return
		}
		offered := make(map[uint16]bool, csLen/2)
		for i := 0; i < csLen; i += 2 {
			id := binary.BigEndian.Uint16(payload[off+i : off+i+2])
			offered[id] = true
		}

		var chosen uint16
		for _, srvID := range supportedServerSuites {
			if offered[srvID] {
				chosen = srvID
				break
			}
		}
		if chosen == 0 {
			// Fatal handshake_failure (40)
			_, _ = c.Write(wrapSSLv3Record(ssl3RecordAlert, tls.VersionSSL30, []byte{0x02, 0x28}))
			return
		}

		// Preceding benign warning alert (level=1, desc=41) to exercise warning handling.
		_, _ = c.Write(wrapSSLv3Record(ssl3RecordAlert, tls.VersionSSL30, []byte{0x01, 0x29}))

		shMsg := wrapSSLv3HandshakeMsg(ssl3HSServerHello, buildMockSSLv3ServerHelloBody(replyVersion, []byte{1, 2, 3, 4}, chosen))
		certMsg := wrapSSLv3HandshakeMsg(ssl3HSCertificate, buildMockSSLv3CertificateBody(leafDER, interDER))
		shdMsg := wrapSSLv3HandshakeMsg(ssl3HSServerHelloDone, nil)

		var fullStream []byte
		fullStream = append(fullStream, shMsg...)
		fullStream = append(fullStream, certMsg...)
		fullStream = append(fullStream, shdMsg...)

		// Fragment handshake stream across multiple small SSLv3 records (including mid-ServerHello and mid-Certificate!)
		splits := []int{20, 90, 450}
		prev := 0
		for _, sp := range splits {
			if sp < len(fullStream) {
				_, _ = c.Write(wrapSSLv3Record(ssl3RecordHandshake, tls.VersionSSL30, fullStream[prev:sp]))
				prev = sp
			}
		}
		_, _ = c.Write(wrapSSLv3Record(ssl3RecordHandshake, tls.VersionSSL30, fullStream[prev:]))
	}

	t.Run("Direct TLS fragmented [Leaf, Intermediate] chain, suite enumeration, and Probe fallback", func(t *testing.T) {
		port := startMultiAcceptServer(t, func(c net.Conn) {
			serveSSLv3Engine(c, tls.VersionSSL30)
		})

		// Fast version probe without certs
		fastRes, err := ProbeSSLv3(ProbeOptions{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second}, nil, false)
		if err != nil || !fastRes.Supported {
			t.Fatalf("ProbeSSLv3(wantCerts=false) failed: res=%+v err=%v", fastRes, err)
		}
		if fastRes.NegotiatedVersion != tls.VersionSSL30 || fastRes.NegotiatedSuite.ID != 0x000A {
			t.Fatalf("unexpected NegotiatedSuite: %+v", fastRes)
		}
		if len(fastRes.PeerCertificates) != 0 {
			t.Errorf("expected 0 certs when wantCerts=false, got %d", len(fastRes.PeerCertificates))
		}

		// Single-suite probe: supported (0x0004 RC4-MD5) vs unsupported (0x002F AES-128)
		rc4Res, err := ProbeSSLv3(ProbeOptions{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second}, []uint16{0x0004}, false)
		if err != nil || !rc4Res.Supported || rc4Res.NegotiatedSuite.Name != "TLS_RSA_WITH_RC4_128_MD5" {
			t.Fatalf("expected 0x0004 supported, got res=%+v err=%v", rc4Res, err)
		}
		aesRes, err := ProbeSSLv3(ProbeOptions{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second}, []uint16{0x002F}, false)
		if err != nil || aesRes.Supported {
			t.Fatalf("expected 0x002F unsupported with nil err, got res=%+v err=%v", aesRes, err)
		}

		// Full Probe(opts) fallback extracting fragmented [Leaf, Intermediate] chain
		fullRes, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second})
		if err != nil {
			t.Fatalf("Probe fallback to SSLv3 failed: %v", err)
		}
		if fullRes.ConnState == nil || fullRes.ConnState.Version != tls.VersionSSL30 {
			t.Fatalf("expected ConnState.Version=0x0300, got %+v", fullRes.ConnState)
		}
		if fullRes.ConnState.CipherSuite != 0x000A {
			t.Errorf("ConnState.CipherSuite = 0x%04X, want 0x000A", fullRes.ConnState.CipherSuite)
		}
		if fullRes.LegacyCipherName != "TLS_RSA_WITH_3DES_EDE_CBC_SHA" {
			t.Errorf("LegacyCipherName = %q, want TLS_RSA_WITH_3DES_EDE_CBC_SHA", fullRes.LegacyCipherName)
		}
		if len(fullRes.ConnState.PeerCertificates) != 2 {
			t.Fatalf("expected 2 fragmented PeerCertificates [Leaf, Intermediate], got %d", len(fullRes.ConnState.PeerCertificates))
		}
		if fullRes.ConnState.PeerCertificates[0].Subject.CommonName != "ssl3-appliance.example.test" {
			t.Errorf("leaf CN = %q", fullRes.ConnState.PeerCertificates[0].Subject.CommonName)
		}
		if fullRes.ConnState.PeerCertificates[1].Subject.CommonName != "Legacy Issuing CA" {
			t.Errorf("intermediate CN = %q", fullRes.ConnState.PeerCertificates[1].Subject.CommonName)
		}

		// Custom TLSConfig (e.g. TestHandshake / version scan) MUST NOT trigger legacy fallback
		customCfg := &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
		if _, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, TLSConfig: customCfg, Timeout: 2 * time.Second}); err == nil {
			t.Fatal("expected Probe with explicit TLS 1.2 TLSConfig not to fall back to SSLv3")
		}
	})

	t.Run("SMTP STARTTLS and MSSQL TDS 0x12 framed SSLv3 support", func(t *testing.T) {
		smtpPort := startMultiAcceptServer(t, func(c net.Conn) {
			_, _ = c.Write([]byte("220 ssl3-mta.example.test ESMTP\r\n"))
			r := bufio.NewReader(c)
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			_, _ = c.Write([]byte("250-ssl3-mta.example.test\r\n250 STARTTLS\r\n"))
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			_, _ = c.Write([]byte("220 Ready for SSLv3\r\n"))
			serveSSLv3Engine(wrapBufferedConn(c, r), tls.VersionSSL30)
		})

		smtpRes, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: smtpPort, Proto: "smtp", Timeout: 2 * time.Second})
		if err != nil {
			t.Fatalf("Probe(smtp -> SSLv3 fallback) failed: %v", err)
		}
		if smtpRes.ConnState.Version != tls.VersionSSL30 || len(smtpRes.ConnState.PeerCertificates) != 2 {
			t.Fatalf("unexpected SMTP SSLv3 fallback result: %+v", smtpRes.ConnState)
		}

		mssqlPort := startMultiAcceptServer(t, func(c net.Conn) {
			var hdr [8]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			pktLen := int(binary.BigEndian.Uint16(hdr[2:4]))
			if pktLen > 8 {
				_, _ = io.CopyN(io.Discard, c, int64(pktLen-8))
			}
			respPayload := []byte{
				0x00, 0x00, 0x0B, 0x00, 0x06,
				0x01, 0x00, 0x11, 0x00, 0x01,
				0xFF,
				0x10, 0x00, 0x07, 0xD0, 0x00, 0x00,
				0x01,
			}
			respHdr := make([]byte, 8)
			respHdr[0] = tdsPacketTabularResult
			respHdr[1] = tdsStatusEOM
			binary.BigEndian.PutUint16(respHdr[2:4], uint16(8+len(respPayload)))
			_, _ = c.Write(append(respHdr, respPayload...))

			tdsSrv := &tdsHandshakeConn{Conn: c, packetID: 1}
			serveSSLv3Engine(tdsSrv, tls.VersionSSL30)
		})

		mssqlRes, err := ProbeSSLv3(ProbeOptions{Host: "127.0.0.1", Port: mssqlPort, Proto: "mssql", Timeout: 2 * time.Second}, nil, true)
		if err != nil || !mssqlRes.Supported || len(mssqlRes.PeerCertificates) != 2 {
			t.Fatalf("ProbeSSLv3(mssql TDS 0x12) failed: res=%+v err=%v", mssqlRes, err)
		}
	})

	t.Run("Server replying with TLS 1.0 (0x0301) ServerHello MUST NOT false-positive as SSLv3", func(t *testing.T) {
		port := startMultiAcceptServer(t, func(c net.Conn) {
			serveSSLv3Engine(c, tls.VersionTLS10)
		})

		res, err := ProbeSSLv3(ProbeOptions{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second}, nil, true)
		if err != nil {
			t.Fatalf("expected nil error on TLS 1.0 ServerHello upgrade rejection, got: %v", err)
		}
		if res.Supported {
			t.Fatal("FALSE POSITIVE: TLS 1.0 (0x0301) ServerHello was misclassified as SSLv3!")
		}
	})
}

func TestIsLegacySSLVersionFallbackTrigger(t *testing.T) {
	shouldTrigger := []error{
		errors.New("remote error: tls: protocol version not supported"),
		errors.New("tls: server selected unsupported protocol version 300"),
		errors.New("tls: unsupported SSLv2 handshake received"),
		errors.New("tls: no mutually supported protocol versions"),
		errors.New("remote error: tls: handshake failure"),
		errors.New("remote error: tls: insufficient security"),
	}
	for _, err := range shouldTrigger {
		if !isLegacySSLVersionFallbackTrigger(err) {
			t.Errorf("expected trigger=true for %q", err)
		}
	}

	shouldNotTrigger := []error{
		nil,
		io.EOF,
		errors.New("dial tcp 127.0.0.1:443: connect: connection refused"),
		errors.New("dial tcp: lookup invalid.test: no such host"),
		errors.New("read tcp 127.0.0.1:443: i/o timeout"),
		errors.New("tls: first record does not look like a TLS handshake"),
		errors.New("STARTTLS not advertised by server — connection is plaintext only"),
	}
	for _, err := range shouldNotTrigger {
		if isLegacySSLVersionFallbackTrigger(err) {
			t.Errorf("expected trigger=false for %v", err)
		}
	}
}

func TestLegacySSL_AdversarialBoundsAndTruncation(t *testing.T) {
	leafDER, interDER := buildLegacyTestCertChain(t, "bounds.example.test")

	t.Run("SSLv2 oversized, out-of-bounds, unaligned cipherLen, malformed DER, and byte-by-byte truncation 0..80", func(t *testing.T) {
		// 1. Oversized 0x7FFF header claiming 32767 bytes with short stream
		oversized := []byte{0xFF, 0xFF, ssl2MsgServerHello, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00}
		if res, err := readSSLv2ServerHello(bytes.NewReader(oversized)); err == nil || res.Supported {
			t.Fatalf("expected truncated 0x7FFF SSLv2 record to fail safely, got res=%+v err=%v", res, err)
		}

		// 2. Zero / tiny 1-2 byte record lengths
		for _, recLen := range []byte{0x00, 0x01, 0x02} {
			if res, err := readSSLv2ServerHello(bytes.NewReader([]byte{0x80, recLen, 0x00, 0x00})); err == nil || res.Supported {
				t.Fatalf("expected SSLv2 recLen=%d to fail safely, got res=%+v err=%v", recLen, res, err)
			}
		}

		// 3. certLen + cipherLen + connIDLen > recLen
		oob := make([]byte, 2+14)
		oob[0], oob[1] = 0x80, 14
		oob[2] = ssl2MsgServerHello
		oob[4] = ssl2CertTypeX509
		binary.BigEndian.PutUint16(oob[5:7], VersionSSL20)
		binary.BigEndian.PutUint16(oob[7:9], 0x7FFF) // certLen = 32767 in 14-byte record
		binary.BigEndian.PutUint16(oob[9:11], 3)
		binary.BigEndian.PutUint16(oob[11:13], 16)
		if res, err := readSSLv2ServerHello(bytes.NewReader(oob)); err == nil || res.Supported {
			t.Fatalf("expected certLen+cipherLen>recLen to fail safely, got res=%+v err=%v", res, err)
		}

		// 4. cipherLen == 0, cipherLen % 3 != 0, and cipherLen > 384
		for _, badCipherLen := range []uint16{0, 1, 2, 4, 5, 387, 0xFFFF} {
			bufLen := 11 + int(badCipherLen)
			if bufLen > 1024 {
				bufLen = 512
			}
			bad := make([]byte, 2+bufLen)
			bad[0] = 0x80 | byte((bufLen>>8)&0x7F)
			bad[1] = byte(bufLen & 0xFF)
			bad[2] = ssl2MsgServerHello
			bad[4] = ssl2CertTypeX509
			binary.BigEndian.PutUint16(bad[5:7], VersionSSL20)
			binary.BigEndian.PutUint16(bad[9:11], badCipherLen)
			if res, err := readSSLv2ServerHello(bytes.NewReader(bad)); err == nil || res.Supported {
				t.Fatalf("expected badCipherLen=%d to fail safely, got res=%+v err=%v", badCipherLen, res, err)
			}
		}

		// 5. Malformed ASN.1 DER inside valid SSLv2 ServerHello framing
		badDER := []byte{0x30, 0x84, 0x7F, 0xFF, 0xFF, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF}
		malformedCertFrame := buildMockSSLv2ServerHelloFrame(VersionSSL20, ssl2CertTypeX509, badDER, []uint32{0x010080}, []byte("0123456789abcdef"))
		res, err := readSSLv2ServerHello(bytes.NewReader(malformedCertFrame))
		if err != nil || !res.Supported || len(res.PeerCertificates) != 0 {
			t.Fatalf("expected malformed DER in SSLv2 to succeed without certs or panic, got res=%+v err=%v", res, err)
		}

		// 6. Byte-by-byte truncation across offsets 0..80
		validV2 := buildMockSSLv2ServerHelloFrame(VersionSSL20, ssl2CertTypeX509, leafDER[:64], []uint32{0x010080, 0x0700C0}, []byte("0123456789abcdef"))
		maxCut := len(validV2) - 1
		if maxCut < 60 {
			t.Fatalf("expected validV2 > 60 bytes, got %d", len(validV2))
		}
		for cut := 0; cut <= maxCut; cut++ {
			r, _ := readSSLv2ServerHello(bytes.NewReader(validV2[:cut]))
			if r != nil && r.Supported {
				t.Fatalf("truncated SSLv2 frame at offset %d unexpectedly reported Supported=true", cut)
			}
		}
	})

	t.Run("SSLv3 oversized records/messages, 50 empty/warning records, OOB sidLen/certLen, malformed DER, and truncation 0..100", func(t *testing.T) {
		offered := []uint16{0x000A, 0x0004}

		// 1. Oversized SSLv3 record length (18433, 0x7FFF, 0xFFFF) rejected BEFORE allocation
		for _, badRecLen := range []uint16{maxSSLv3RecordLen + 1, 0x7FFF, 0xFFFF} {
			hdr := []byte{ssl3RecordHandshake, 0x03, 0x00, byte(badRecLen >> 8), byte(badRecLen)}
			if res, err := readSSLv3ServerHandshake(bytes.NewReader(hdr), offered, true); err == nil || res.Supported {
				t.Fatalf("expected SSLv3 recLen=%d rejection before allocation, got res=%+v err=%v", badRecLen, res, err)
			}
		}

		// 2. Oversized 24-bit handshake length 0xFFFFFF inside small record
		hugeHS := wrapSSLv3Record(ssl3RecordHandshake, tls.VersionSSL30, []byte{ssl3HSServerHello, 0xFF, 0xFF, 0xFF, 0x03, 0x00})
		if res, err := readSSLv3ServerHandshake(bytes.NewReader(hugeHS), offered, true); err == nil || res.Supported {
			t.Fatalf("expected 0xFFFFFF handshake length rejection, got res=%+v err=%v", res, err)
		}

		// 3. 50 empty handshake records
		var emptyFlood bytes.Buffer
		for i := 0; i < 50; i++ {
			emptyFlood.Write([]byte{ssl3RecordHandshake, 0x03, 0x00, 0x00, 0x00})
		}
		if res, err := readSSLv3ServerHandshake(&emptyFlood, offered, true); err == nil || res.Supported {
			t.Fatalf("expected 50 empty SSLv3 records to fail immediately, got res=%+v err=%v", res, err)
		}

		// 4. 50 warning alert records -> stops after maxSSLv3WarningAlerts (4) with Supported=false, err=nil
		var warnFlood bytes.Buffer
		for i := 0; i < 50; i++ {
			warnFlood.Write(wrapSSLv3Record(ssl3RecordAlert, tls.VersionSSL30, []byte{0x01, 0x29}))
		}
		if res, err := readSSLv3ServerHandshake(&warnFlood, offered, true); err != nil || res.Supported {
			t.Fatalf("expected 50 warning alerts to stop cleanly at cap, got res=%+v err=%v", res, err)
		}

		// 5. 50 1-byte drip-feed handshake records -> capped at maxSSLv3Records (16)
		var dripFlood bytes.Buffer
		validSH := wrapSSLv3HandshakeMsg(ssl3HSServerHello, buildMockSSLv3ServerHelloBody(tls.VersionSSL30, nil, 0x000A))
		for i := 0; i < 50; i++ {
			b := byte(0)
			if i < len(validSH) {
				b = validSH[i]
			}
			dripFlood.Write(wrapSSLv3Record(ssl3RecordHandshake, tls.VersionSSL30, []byte{b}))
		}
		if res, err := readSSLv3ServerHandshake(&dripFlood, offered, false); err == nil || res.Supported {
			t.Fatalf("expected 50 1-byte drip records to fail at 16-record cap, got res=%+v err=%v", res, err)
		}

		// 6. Out-of-bounds ServerHello sidLen (sidLen = 33 and sidLen = 32 inside 38-byte body)
		for _, badSIDLen := range []byte{32, 33, 255} {
			body := make([]byte, 38)
			binary.BigEndian.PutUint16(body[0:2], tls.VersionSSL30)
			body[34] = badSIDLen
			pkt := wrapSSLv3Record(ssl3RecordHandshake, tls.VersionSSL30, wrapSSLv3HandshakeMsg(ssl3HSServerHello, body))
			if res, err := readSSLv3ServerHandshake(bytes.NewReader(pkt), offered, false); err == nil || res.Supported {
				t.Fatalf("expected OOB sidLen=%d to fail safely, got res=%+v err=%v", badSIDLen, res, err)
			}
		}

		// 7. Unoffered cipher suite (0x002F) and SCSV (0x00FF) selected by buggy server
		for _, badChosen := range []uint16{0x002F, tlsEmptyRenegotiationInfoSCSV} {
			pkt := wrapSSLv3Record(ssl3RecordHandshake, tls.VersionSSL30,
				wrapSSLv3HandshakeMsg(ssl3HSServerHello, buildMockSSLv3ServerHelloBody(tls.VersionSSL30, nil, badChosen)))
			if res, err := readSSLv3ServerHandshake(bytes.NewReader(pkt), offered, false); err != nil || res.Supported {
				t.Fatalf("expected unoffered cipher 0x%04X to return Supported=false, got res=%+v err=%v", badChosen, res, err)
			}
		}

		// 8. Out-of-bounds Certificate listLen/certLen and malformed ASN.1 DER
		shRec := wrapSSLv3Record(ssl3RecordHandshake, tls.VersionSSL30,
			wrapSSLv3HandshakeMsg(ssl3HSServerHello, buildMockSSLv3ServerHelloBody(tls.VersionSSL30, nil, 0x000A)))

		badListCert := append([]byte(nil), shRec...)
		badListCert = append(badListCert, wrapSSLv3Record(ssl3RecordHandshake, tls.VersionSSL30,
			wrapSSLv3HandshakeMsg(ssl3HSCertificate, []byte{0xFF, 0xFF, 0xFF, 0x30, 0x00}))...)
		if res, err := readSSLv3ServerHandshake(bytes.NewReader(badListCert), offered, true); err == nil || res.Supported {
			t.Fatalf("expected OOB Certificate listLen=0xFFFFFF to fail safely, got res=%+v err=%v", res, err)
		}

		badEntryCert := append([]byte(nil), shRec...)
		badEntryCert = append(badEntryCert, wrapSSLv3Record(ssl3RecordHandshake, tls.VersionSSL30,
			wrapSSLv3HandshakeMsg(ssl3HSCertificate, []byte{0x00, 0x00, 0x05, 0x00, 0x80, 0x01, 0x30, 0x00}))...)
		if res, err := readSSLv3ServerHandshake(bytes.NewReader(badEntryCert), offered, true); err == nil || res.Supported {
			t.Fatalf("expected OOB Certificate certLen=32769 to fail safely, got res=%+v err=%v", res, err)
		}

		malformedASN1Stream := append([]byte(nil), shRec...)
		malformedASN1Stream = append(malformedASN1Stream, wrapSSLv3Record(ssl3RecordHandshake, tls.VersionSSL30,
			wrapSSLv3HandshakeMsg(ssl3HSCertificate, buildMockSSLv3CertificateBody([]byte{0x30, 0x82, 0xFF, 0xFF, 0x01, 0x02})))...)
		res, err := readSSLv3ServerHandshake(bytes.NewReader(malformedASN1Stream), offered, true)
		if err != nil || !res.Supported || len(res.PeerCertificates) != 0 {
			t.Fatalf("expected malformed ASN.1 DER in SSLv3 Certificate to return 0 certs without panic, got res=%+v err=%v", res, err)
		}

		// Verify malformed entry flood (20 bad 1-byte entries followed by valid leafDER) stops after maxSSLv3Certs (16) entries
		manyEntries := make([][]byte, 0, 21)
		for i := 0; i < 20; i++ {
			manyEntries = append(manyEntries, []byte{0xFF})
		}
		manyEntries = append(manyEntries, leafDER)
		cappedEntryStream := append([]byte(nil), shRec...)
		cappedEntryStream = append(cappedEntryStream, wrapSSLv3Record(ssl3RecordHandshake, tls.VersionSSL30,
			wrapSSLv3HandshakeMsg(ssl3HSCertificate, buildMockSSLv3CertificateBody(manyEntries...)))...)
		cappedRes, err := readSSLv3ServerHandshake(bytes.NewReader(cappedEntryStream), offered, true)
		if err != nil || !cappedRes.Supported || len(cappedRes.PeerCertificates) != 0 {
			t.Fatalf("expected SSLv3 Certificate parser to stop after %d entries, got certs=%d err=%v", maxSSLv3Certs, len(cappedRes.PeerCertificates), err)
		}

		// 9. Byte-by-byte truncation across every offset 0..100+
		var fullValid []byte
		fullValid = append(fullValid, shRec...)
		fullValid = append(fullValid, wrapSSLv3Record(ssl3RecordHandshake, tls.VersionSSL30,
			wrapSSLv3HandshakeMsg(ssl3HSCertificate, buildMockSSLv3CertificateBody(leafDER, interDER)))...)
		for cut := 0; cut < len(fullValid); cut++ {
			r, _ := readSSLv3ServerHandshake(bytes.NewReader(fullValid[:cut]), offered, true)
			if r != nil && r.Supported {
				t.Fatalf("truncated SSLv3 ServerHello+Certificate stream at offset %d/%d unexpectedly reported Supported=true", cut, len(fullValid))
			}
		}
	})
}
