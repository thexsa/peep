package probe

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func buildProbeTestServerTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "probe.example.test"},
		DNSNames:     []string{"probe.example.test", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
		MinVersion: tls.VersionTLS12,
	}
}

func startSingleAcceptServer(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		handler(conn)
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	return port
}

func TestCleanHostForSNI(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"example.com", "example.com"},
		{"example.com.", "example.com"},
		{"  sub.example.com.  ", "sub.example.com"},
		{"192.0.2.10", ""},
		{"127.0.0.1", ""},
		{"2001:db8::1", ""},
		{"[2001:db8::1]", ""},
		{"fe80::1%en0", ""},
		{"[fe80::1%en0]", ""},
		{"", ""},
	}
	for _, tc := range cases {
		if got := CleanHostForSNI(tc.in); got != tc.want {
			t.Errorf("CleanHostForSNI(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestReadBoundedLineAndMultiLineNumericResponse(t *testing.T) {
	t.Run("oversized line without newline fails safely", func(t *testing.T) {
		huge := strings.Repeat("A", maxControlLineBytes+512)
		r := bufio.NewReader(strings.NewReader(huge))
		if _, err := readBoundedLine(r, maxControlLineBytes); err == nil {
			t.Fatal("expected readBoundedLine to fail on line exceeding safety limit")
		}
	})

	t.Run("RFC 959 FTP multi-line banner with blank and space-indented lines", func(t *testing.T) {
		banner := "220-Welcome to Example FTP\r\n\r\n    Authorized users only!\r\n220-Second continuation\r\n220 Ready for AUTH TLS\r\nEXTRA"
		r := bufio.NewReader(strings.NewReader(banner))
		got, err := readMultiLineNumericResponse(r)
		if err != nil {
			t.Fatalf("readMultiLineNumericResponse error: %v", err)
		}
		if !strings.HasSuffix(got, "220 Ready for AUTH TLS\r\n") {
			t.Fatalf("multi-line banner terminated early or over-read: %q", got)
		}
		rem, _ := io.ReadAll(r)
		if string(rem) != "EXTRA" {
			t.Fatalf("expected remaining buffered bytes %q, got %q", "EXTRA", string(rem))
		}
	})

	t.Run("unterminated continuation flood rejected at line cap", func(t *testing.T) {
		flood := strings.Repeat("250-KEEPGOING\r\n", maxControlLines+10)
		r := bufio.NewReader(strings.NewReader(flood))
		if _, err := readMultiLineNumericResponse(r); err == nil {
			t.Fatal("expected readMultiLineNumericResponse to reject >maxControlLines continuations")
		}
	})
}

func TestProtocolProbes_LoopbackEndToEnd(t *testing.T) {
	serverTLS := buildProbeTestServerTLS(t)

	t.Run("MSSQL TDS 0x12 framed TLS handshake", func(t *testing.T) {
		port := startSingleAcceptServer(t, func(c net.Conn) {
			// Read 8-byte PreLogin header + payload
			var hdr [8]byte
			if _, err := io.ReadFull(c, hdr[:]); err != nil {
				return
			}
			pktLen := int(binary.BigEndian.Uint16(hdr[2:4]))
			if pktLen > 8 {
				_, _ = io.CopyN(io.Discard, c, int64(pktLen-8))
			}

			// Reply with TabularResult (0x04) PreLogin response advertising ENCRYPT_ON (0x01)
			respPayload := []byte{
				0x00, 0x00, 0x0B, 0x00, 0x06, // VERSION at offset 11
				0x01, 0x00, 0x11, 0x00, 0x01, // ENCRYPTION at offset 17
				0xFF,                               // Terminator
				0x10, 0x00, 0x07, 0xD0, 0x00, 0x00, // VERSION bytes
				0x01, // ENCRYPT_ON
			}
			respHdr := make([]byte, 8)
			respHdr[0] = tdsPacketTabularResult
			respHdr[1] = tdsStatusEOM
			binary.BigEndian.PutUint16(respHdr[2:4], uint16(8+len(respPayload)))
			_, _ = c.Write(append(respHdr, respPayload...))

			// Server side ALSO frames TLS handshake inside 0x12 PreLogin packets!
			tdsSrv := &tdsHandshakeConn{Conn: c, packetID: 1}
			tlsSrv := tls.Server(tdsSrv, serverTLS)
			_ = tlsSrv.Handshake()
		})

		res, err := Probe(ProbeOptions{
			Host:    "127.0.0.1",
			Port:    port,
			Proto:   "mssql",
			Timeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatalf("Probe(mssql) failed: %v", err)
		}
		if res.ConnState == nil || len(res.ConnState.PeerCertificates) == 0 {
			t.Fatal("expected peer certificate from MSSQL TDS-framed TLS handshake")
		}
		if res.IP != "127.0.0.1" {
			t.Errorf("res.IP = %q, want 127.0.0.1", res.IP)
		}
	})

	t.Run("IMAP sequential tags a001 and a002", func(t *testing.T) {
		port := startSingleAcceptServer(t, func(c net.Conn) {
			_, _ = c.Write([]byte("* OK Dovecot ready.\r\n"))
			r := bufio.NewReader(c)
			cmd1, err := r.ReadString('\n')
			if err != nil || !strings.HasPrefix(cmd1, "a001 CAPABILITY") {
				return
			}
			_, _ = c.Write([]byte("* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK Capability completed.\r\n"))

			cmd2, err := r.ReadString('\n')
			if err != nil || !strings.HasPrefix(cmd2, "a002 STARTTLS") {
				_, _ = c.Write([]byte("a001 BAD Duplicate command tag\r\n"))
				return
			}
			_, _ = c.Write([]byte("a002 OK Begin TLS negotiation now.\r\n"))
			tlsSrv := tls.Server(c, serverTLS)
			_ = tlsSrv.Handshake()
		})

		res, err := Probe(ProbeOptions{
			Host:    "127.0.0.1",
			Port:    port,
			Proto:   "imap",
			Timeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatalf("Probe(imap) failed: %v", err)
		}
		if len(res.ConnState.PeerCertificates) == 0 {
			t.Fatal("expected peer certificate from IMAP STARTTLS")
		}
	})

	t.Run("FTP multi-line banner + AUTH TLS", func(t *testing.T) {
		port := startSingleAcceptServer(t, func(c net.Conn) {
			_, _ = c.Write([]byte("220-FTP Banner Line 1\r\n\r\n    Indented welcome note\r\n220 FTP Ready\r\n"))
			r := bufio.NewReader(c)
			cmd, err := r.ReadString('\n')
			if err != nil || strings.TrimSpace(cmd) != "AUTH TLS" {
				return
			}
			_, _ = c.Write([]byte("234 AUTH TLS successful\r\n"))
			tlsSrv := tls.Server(c, serverTLS)
			_ = tlsSrv.Handshake()
		})

		if _, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, Proto: "ftp", Timeout: 2 * time.Second}); err != nil {
			t.Fatalf("Probe(ftp) failed: %v", err)
		}
	})

	t.Run("POP3 STLS upgrade", func(t *testing.T) {
		port := startSingleAcceptServer(t, func(c net.Conn) {
			_, _ = c.Write([]byte("+OK POP3 ready\r\n"))
			r := bufio.NewReader(c)
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				switch strings.ToUpper(strings.TrimSpace(line)) {
				case "CAPA":
					_, _ = c.Write([]byte("+OK Capability list follows\r\nSTLS\r\nUSER\r\n.\r\n"))
				case "STLS":
					_, _ = c.Write([]byte("+OK Begin TLS negotiation\r\n"))
					tlsSrv := tls.Server(c, serverTLS)
					_ = tlsSrv.Handshake()
					return
				}
			}
		})

		if _, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, Proto: "pop3", Timeout: 2 * time.Second}); err != nil {
			t.Fatalf("Probe(pop3) failed: %v", err)
		}
	})

	t.Run("LDAP Windows AD 4-byte 0x84 long-form BER ExtendedResponse", func(t *testing.T) {
		port := startSingleAcceptServer(t, func(c net.Conn) {
			_, _, err := readBERElement(c, 1024)
			if err != nil {
				return
			}
			// Windows AD style definite long-form 4-byte length (0x84):
			// SEQUENCE (0x30 0x84 00 00 00 11):
			//   INTEGER 1 (02 01 01)
			//   ExtendedResponse (0x78 0x84 00 00 00 07):
			//     ENUMERATED 0 (0a 01 00), matchedDN "" (04 00), diagnosticMessage "" (04 00)
			adResp := []byte{
				0x30, 0x84, 0x00, 0x00, 0x00, 0x10,
				0x02, 0x01, 0x01,
				0x78, 0x84, 0x00, 0x00, 0x00, 0x07,
				0x0a, 0x01, 0x00,
				0x04, 0x00,
				0x04, 0x00,
			}
			_, _ = c.Write(adResp)
			tlsSrv := tls.Server(c, serverTLS)
			_ = tlsSrv.Handshake()
		})

		if _, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, Proto: "ldap", Timeout: 2 * time.Second}); err != nil {
			t.Fatalf("Probe(ldap AD 0x84 BER) failed: %v", err)
		}
	})

	t.Run("LDAP rejection resultCode != 0 surfaces error", func(t *testing.T) {
		port := startSingleAcceptServer(t, func(c net.Conn) {
			_, _, _ = readBERElement(c, 1024)
			// resultCode = 52 (0x34 = unavailable)
			rejectResp := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x34, 0x04, 0x00, 0x04, 0x00}
			_, _ = c.Write(rejectResp)
		})

		_, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, Proto: "ldap", Timeout: 2 * time.Second})
		if err == nil || !strings.Contains(err.Error(), "result code: 52") {
			t.Fatalf("expected LDAP result code 52 error, got %v", err)
		}
	})

	t.Run("RDP X.224 PROTOCOL_HYBRID upgrade and RDP_NEG_FAILURE diagnostic", func(t *testing.T) {
		okPort := startSingleAcceptServer(t, func(c net.Conn) {
			buf := make([]byte, 256)
			_, _ = c.Read(buf)
			// TPKT (4 bytes, total 19) + X.224 CC (7 bytes: len=14, 0xD0, 0,0,0,0,0) + RDP_NEG_RSP (8 bytes: 0x02, 0x00, 0x08, 0x00, protocolHybrid=2)
			cc := []byte{
				0x03, 0x00, 0x00, 0x13,
				0x0E, 0xD0, 0x00, 0x00, 0x12, 0x34, 0x00,
				rdpNegResp, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00,
			}
			_, _ = c.Write(cc)
			tlsSrv := tls.Server(c, serverTLS)
			_ = tlsSrv.Handshake()
		})

		if _, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: okPort, Proto: "rdp", Timeout: 2 * time.Second}); err != nil {
			t.Fatalf("Probe(rdp) failed: %v", err)
		}

		failPort := startSingleAcceptServer(t, func(c net.Conn) {
			buf := make([]byte, 256)
			_, _ = c.Read(buf)
			// RDP_NEG_FAILURE (0x03) with code 0x00000003 (SSL_CERT_NOT_ON_SERVER)
			ccFail := []byte{
				0x03, 0x00, 0x00, 0x13,
				0x0E, 0xD0, 0x00, 0x00, 0x12, 0x34, 0x00,
				rdpNegFailure, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00,
			}
			_, _ = c.Write(ccFail)
		})

		_, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: failPort, Proto: "rdp", Timeout: 2 * time.Second})
		if err == nil || !strings.Contains(err.Error(), "SSL_CERT_NOT_ON_SERVER") {
			t.Fatalf("expected SSL_CERT_NOT_ON_SERVER diagnostic, got %v", err)
		}
	})

	t.Run("MySQL SSL upgrade and oversized handshake cap", func(t *testing.T) {
		okPort := startSingleAcceptServer(t, func(c net.Conn) {
			var payload []byte
			payload = append(payload, 10) // protocol v10
			payload = append(payload, []byte("8.0.36\x00")...)
			payload = append(payload, 1, 0, 0, 0)             // thread ID
			payload = append(payload, 1, 2, 3, 4, 5, 6, 7, 8) // salt
			payload = append(payload, 0x00)                   // filler
			payload = append(payload, 0x00, 0x08)             // lower caps: CLIENT_SSL (0x0800)
			payload = append(payload, 0x21)                   // charset
			payload = append(payload, 0x02, 0x00)             // status
			payload = append(payload, 0x00, 0x00)             // upper caps

			hdr := []byte{byte(len(payload)), 0x00, 0x00, 0x00}
			_, _ = c.Write(append(hdr, payload...))

			// Read client 36-byte SSLRequest packet
			sslReq := make([]byte, 36)
			if _, err := io.ReadFull(c, sslReq); err != nil {
				return
			}
			tlsSrv := tls.Server(c, serverTLS)
			_ = tlsSrv.Handshake()
		})

		if _, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: okPort, Proto: "mysql", Timeout: 2 * time.Second}); err != nil {
			t.Fatalf("Probe(mysql) failed: %v", err)
		}

		oversizedPort := startSingleAcceptServer(t, func(c net.Conn) {
			// Claim 16 MB handshake payload (0xFFFFFF)
			_, _ = c.Write([]byte{0xFF, 0xFF, 0xFF, 0x00})
		})

		_, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: oversizedPort, Proto: "mysql", Timeout: 2 * time.Second})
		if err == nil || !strings.Contains(err.Error(), "oversized MySQL handshake") {
			t.Fatalf("expected oversized MySQL handshake rejection, got %v", err)
		}
	})

	t.Run("PostgreSQL SSLRequest upgrade", func(t *testing.T) {
		port := startSingleAcceptServer(t, func(c net.Conn) {
			req := make([]byte, 8)
			if _, err := io.ReadFull(c, req); err != nil {
				return
			}
			_, _ = c.Write([]byte{'S'})
			tlsSrv := tls.Server(c, serverTLS)
			_ = tlsSrv.Handshake()
		})

		if _, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, Proto: "postgres", Timeout: 2 * time.Second}); err != nil {
			t.Fatalf("Probe(postgres) failed: %v", err)
		}
	})

	t.Run("XMPP XML attribute escaping and STARTTLS upgrade", func(t *testing.T) {
		var receivedOpen string
		port := startSingleAcceptServer(t, func(c net.Conn) {
			buf := make([]byte, 1024)
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			receivedOpen = string(buf[:n])
			_, _ = c.Write([]byte("<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>"))

			n, err = c.Read(buf)
			if err != nil || !strings.Contains(string(buf[:n]), "<starttls") {
				return
			}
			_, _ = c.Write([]byte("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"))
			tlsSrv := tls.Server(c, serverTLS)
			_ = tlsSrv.Handshake()
		})

		_, _, _, err := probeXMPPStartTLS(
			net.JoinHostPort("127.0.0.1", port),
			`xmpp.test'"><injected`,
			2*time.Second,
			nil,
			nil,
		)
		if err != nil {
			t.Fatalf("probeXMPPStartTLS failed: %v", err)
		}
		if strings.Contains(receivedOpen, `'"><injected`) || !strings.Contains(receivedOpen, "&apos;&quot;&gt;&lt;injected") {
			t.Fatalf("XMPP to='' attribute was not XML-escaped: %s", receivedOpen)
		}
	})

	t.Run("SMTP STARTTLS sends EHLO peep.localhost and rejects non-220 banner or non-250 EHLO", func(t *testing.T) {
		var seenEHLO string
		okPort := startSingleAcceptServer(t, func(c net.Conn) {
			_, _ = c.Write([]byte("220 mail.example.test ESMTP Postfix\r\n"))
			r := bufio.NewReader(c)
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			seenEHLO = strings.TrimSpace(line)
			_, _ = c.Write([]byte("250-mail.example.test\r\n250 STARTTLS\r\n"))
			cmd, err := r.ReadString('\n')
			if err != nil || strings.TrimSpace(cmd) != "STARTTLS" {
				return
			}
			_, _ = c.Write([]byte("220 2.0.0 Ready to start TLS\r\n"))
			tlsSrv := tls.Server(c, serverTLS)
			_ = tlsSrv.Handshake()
		})

		res, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: okPort, Proto: " SMTP ", Timeout: 2 * time.Second})
		if err != nil {
			t.Fatalf("Probe(smtp) failed: %v", err)
		}
		if seenEHLO != "EHLO peep.localhost" {
			t.Errorf("seenEHLO = %q, want %q", seenEHLO, "EHLO peep.localhost")
		}
		if res.ProbeType != "smtp" {
			t.Errorf("ProbeType = %q, want smtp", res.ProbeType)
		}

		rejectBannerPort := startSingleAcceptServer(t, func(c net.Conn) {
			_, _ = c.Write([]byte("421 4.7.0 Try again later\r\n"))
		})
		if _, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: rejectBannerPort, Proto: "smtp", Timeout: 2 * time.Second}); err == nil || !strings.Contains(err.Error(), "SMTP server rejected connection") {
			t.Fatalf("expected SMTP greeting rejection error, got %v", err)
		}

		rejectEHLOPort := startSingleAcceptServer(t, func(c net.Conn) {
			_, _ = c.Write([]byte("220 mail.example.test ESMTP\r\n"))
			r := bufio.NewReader(c)
			_, _ = r.ReadString('\n')
			_, _ = c.Write([]byte("501 Syntax: EHLO hostname\r\n"))
		})
		if _, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: rejectEHLOPort, Proto: "smtp", Timeout: 2 * time.Second}); err == nil || !strings.Contains(err.Error(), "SMTP EHLO rejected by server") {
			t.Fatalf("expected SMTP EHLO rejection error, got %v", err)
		}
	})

	t.Run("FTP non-220 greeting banner rejected immediately", func(t *testing.T) {
		rejectPort := startSingleAcceptServer(t, func(c net.Conn) {
			_, _ = c.Write([]byte("421 Too many users connected.\r\n"))
		})
		if _, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: rejectPort, Proto: "ftp", Timeout: 2 * time.Second}); err == nil || !strings.Contains(err.Error(), "FTP server rejected connection") {
			t.Fatalf("expected FTP greeting rejection error, got %v", err)
		}
	})

	t.Run("MySQL ERR_Packet greeting surfaces error code and message", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			code     uint16
			body     string
			wantCode string
			wantMsg  string
		}{
			{"pre-4.1 plain error", 1130, "Host '127.0.0.1' is not allowed to connect", "error 1130", "Host '127.0.0.1' is not allowed"},
			{"4.1 SQLSTATE error", 1040, "#08004Too many connections", "error 1040", "Too many connections"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				port := startSingleAcceptServer(t, func(c net.Conn) {
					var payload []byte
					payload = append(payload, 0xFF, byte(tc.code&0xFF), byte(tc.code>>8))
					payload = append(payload, []byte(tc.body)...)
					hdr := []byte{byte(len(payload)), 0x00, 0x00, 0x00}
					_, _ = c.Write(append(hdr, payload...))
				})
				_, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, Proto: "mysql", Timeout: 2 * time.Second})
				if err == nil || !strings.Contains(err.Error(), tc.wantCode) || !strings.Contains(err.Error(), tc.wantMsg) {
					t.Fatalf("expected MySQL error (%s / %s), got: %v", tc.wantCode, tc.wantMsg, err)
				}
				if strings.Contains(err.Error(), "#08004") {
					t.Errorf("expected SQLSTATE prefix #08004 to be stripped, got: %v", err)
				}
			})
		}
	})

	t.Run("XMPP self-closing features and trailing whitespace after proceed", func(t *testing.T) {
		for _, featXML := range []string{
			"<stream:features />",
			"<features xmlns='http://etherx.jabber.org/streams'/>",
		} {
			port := startSingleAcceptServer(t, func(c net.Conn) {
				buf := make([]byte, 1024)
				if _, err := c.Read(buf); err != nil {
					return
				}
				_, _ = c.Write([]byte("<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>" + featXML))
				// Keep socket open briefly to prove client does not hang waiting for </stream:features>.
				time.Sleep(300 * time.Millisecond)
			})
			start := time.Now()
			_, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, Proto: "xmpp", Timeout: 2 * time.Second})
			if err == nil || !strings.Contains(err.Error(), "does not support STARTTLS") {
				t.Fatalf("expected clean no-STARTTLS error for %s, got: %v", featXML, err)
			}
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Errorf("self-closing %s hung for %v", featXML, elapsed)
			}
		}

		wsPort := startSingleAcceptServer(t, func(c net.Conn) {
			buf := make([]byte, 1024)
			if _, err := c.Read(buf); err != nil {
				return
			}
			_, _ = c.Write([]byte("<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>"))
			if _, err := c.Read(buf); err != nil {
				return
			}
			// Send trailing CRLF after <proceed .../> in the same write before starting TLS.
			_, _ = c.Write([]byte("<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>\r\n"))
			tlsSrv := tls.Server(c, serverTLS)
			_ = tlsSrv.Handshake()
		})
		if _, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: wsPort, Proto: "xmpp", Timeout: 2 * time.Second}); err != nil {
			t.Fatalf("Probe(xmpp with trailing CRLF after proceed) failed: %v", err)
		}
	})
}

func TestProbeOptionsNormalization_IPv6_ProtoValidation_AndImplicitTLSALPN(t *testing.T) {
	if _, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: "443", Proto: "smtpp", Timeout: time.Second}); err == nil || !strings.Contains(err.Error(), "unsupported protocol") {
		t.Fatalf("expected Probe to reject unknown Proto 'smtpp', got: %v", err)
	}
	if err := TestHandshake(ProbeOptions{Host: "127.0.0.1", Port: "443", Proto: "invalid-proto", Timeout: time.Second}); err == nil || !strings.Contains(err.Error(), "unsupported protocol") {
		t.Fatalf("expected TestHandshake to reject unknown Proto, got: %v", err)
	}

	if got := resolveIPWithTimeout("[::1]", time.Second); got != "::1" {
		t.Errorf("resolveIPWithTimeout([::1]) = %q, want ::1", got)
	}
	if got := cleanDialHost(" [2001:db8::1] "); got != "2001:db8::1" {
		t.Errorf("cleanDialHost([2001:db8::1]) = %q, want 2001:db8::1", got)
	}

	for _, nonHTTPPort := range []string{"465", "636", "853", "990", "993", "995"} {
		if !isNonHTTPImplicitTLSPort(nonHTTPPort) {
			t.Errorf("expected port %s to suppress HTTP ALPN", nonHTTPPort)
		}
	}
	for _, httpPort := range []string{"443", "8443", "5986", "6443"} {
		if isNonHTTPImplicitTLSPort(httpPort) {
			t.Errorf("expected port %s to allow HTTP ALPN", httpPort)
		}
	}

	// End-to-end bracketed IPv6 Probe if IPv6 loopback is enabled on the host.
	ln6, err := net.Listen("tcp", "[::1]:0")
	if err == nil {
		t.Cleanup(func() { _ = ln6.Close() })
		serverTLS := buildProbeTestServerTLS(t)
		go func() {
			c, aErr := ln6.Accept()
			if aErr != nil {
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			srv := tls.Server(c, serverTLS)
			_ = srv.Handshake()
		}()
		_, port6, _ := net.SplitHostPort(ln6.Addr().String())
		res, err := Probe(ProbeOptions{Host: "[::1]", Port: port6, Timeout: 2 * time.Second})
		if err != nil {
			t.Fatalf("Probe([::1]) failed: %v", err)
		}
		if res.SNI != "" {
			t.Errorf("expected empty SNI for bracketed IPv6 host, got %q", res.SNI)
		}
	}
}
