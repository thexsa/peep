package probe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func buildMTLSTestCAs(t *testing.T) (*x509.CertPool, []string) {
	t.Helper()
	pool := x509.NewCertPool()
	var dns []string
	for idx, cn := range []string{"Corp Client Issuing CA 1", "Corp Client Issuing CA 2"} {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(100 + idx)),
			Subject:               pkix.Name{CommonName: cn, Organization: []string{"Example Corp"}},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}
		pool.AddCert(cert)
		dns = append(dns, cn)
	}
	return pool, dns
}

func startTLSServerLoop(t *testing.T, baseCfg *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				srv := tls.Server(c, baseCfg)
				if err := srv.Handshake(); err != nil {
					return
				}
				// Keep connection open briefly for optional-mTLS post-handshake peek
				var buf [16]byte
				_, _ = srv.Read(buf[:])
			}(raw)
		}
	}()

	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	return port
}

func TestV090_SNIOverride_ALPN_AndFallback(t *testing.T) {
	baseTLS := buildProbeTestServerTLS(t)

	t.Run("SNI override sends custom ServerName while dialing IP and negotiates ALPN h2", func(t *testing.T) {
		var mu sync.Mutex
		var seenSNI string
		var seenALPN []string

		cfg := baseTLS.Clone()
		cfg.NextProtos = []string{"h2", "http/1.1"}
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			seenSNI = hello.ServerName
			seenALPN = append([]string(nil), hello.SupportedProtos...)
			mu.Unlock()
			return nil, nil
		}

		port := startTLSServerLoop(t, cfg)

		res, err := Probe(ProbeOptions{
			Host:    "127.0.0.1",
			Port:    port,
			SNI:     "api.example.test",
			Timeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatalf("Probe failed: %v", err)
		}

		mu.Lock()
		gotSNI := seenSNI
		gotALPN := seenALPN
		mu.Unlock()

		if gotSNI != "api.example.test" {
			t.Errorf("server saw SNI %q, want %q", gotSNI, "api.example.test")
		}
		if len(gotALPN) < 2 || gotALPN[0] != "h2" {
			t.Errorf("server saw SupportedProtos %v, want [h2 http/1.1]", gotALPN)
		}
		if res.ConnState.NegotiatedProtocol != "h2" {
			t.Errorf("NegotiatedProtocol = %q, want h2", res.ConnState.NegotiatedProtocol)
		}
	})

	t.Run("Non-HTTP Direct TLS appliance rejecting ALPN succeeds via automatic non-ALPN fallback", func(t *testing.T) {
		var mu sync.Mutex
		attempts := 0

		cfg := baseTLS.Clone()
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			attempts++
			mu.Unlock()
			if len(hello.SupportedProtos) > 0 {
				return nil, fmt.Errorf("appliance rejects HTTP ALPN extensions")
			}
			return nil, nil
		}

		port := startTLSServerLoop(t, cfg)

		res, err := Probe(ProbeOptions{
			Host:    "127.0.0.1",
			Port:    port,
			SNI:     "mqtt.example.test",
			Timeout: 2 * time.Second,
		})
		if err != nil {
			t.Fatalf("expected non-ALPN fallback to succeed, got error: %v", err)
		}

		mu.Lock()
		gotAttempts := attempts
		mu.Unlock()
		if gotAttempts != 2 {
			t.Errorf("expected 2 handshake attempts (ALPN then non-ALPN), got %d", gotAttempts)
		}
		if res.ConnState.NegotiatedProtocol != "" {
			t.Errorf("expected empty NegotiatedProtocol after fallback, got %q", res.ConnState.NegotiatedProtocol)
		}
	})
}

func TestV090_PassiveMTLS_OptionalAndMandatory_TLS12AndTLS13(t *testing.T) {
	baseTLS := buildProbeTestServerTLS(t)
	clientCAs, expectedCNs := buildMTLSTestCAs(t)

	t.Run("Optional mTLS completes handshake and captures AcceptableCAs", func(t *testing.T) {
		cfg := baseTLS.Clone()
		cfg.ClientAuth = tls.VerifyClientCertIfGiven
		cfg.ClientCAs = clientCAs

		port := startTLSServerLoop(t, cfg)
		res, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second})
		if err != nil {
			t.Fatalf("Probe(optional mTLS) failed: %v", err)
		}
		if !res.ClientCertRequested || res.ClientCertRequired {
			t.Fatalf("expected Requested=true Required=false, got Requested=%v Required=%v",
				res.ClientCertRequested, res.ClientCertRequired)
		}
		joined := strings.Join(res.AcceptableCAs, " | ")
		for _, cn := range expectedCNs {
			if !strings.Contains(joined, cn) {
				t.Errorf("AcceptableCAs %q missing %q", joined, cn)
			}
		}
	})

	for _, tc := range []struct {
		name   string
		minVer uint16
		maxVer uint16
	}{
		{"Mandatory mTLS TLS 1.2 recovers server cert chain", tls.VersionTLS12, tls.VersionTLS12},
		{"Mandatory mTLS TLS 1.3 recovers server cert chain", tls.VersionTLS13, tls.VersionTLS13},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseTLS.Clone()
			cfg.MinVersion = tc.minVer
			cfg.MaxVersion = tc.maxVer
			cfg.ClientAuth = tls.RequireAndVerifyClientCert
			cfg.ClientCAs = clientCAs

			port := startTLSServerLoop(t, cfg)
			res, err := Probe(ProbeOptions{Host: "127.0.0.1", Port: port, Timeout: 2 * time.Second})
			if err != nil {
				t.Fatalf("Probe(%s) should recover server certs instead of failing: %v", tc.name, err)
			}
			if !res.ClientCertRequested || !res.ClientCertRequired {
				t.Fatalf("expected Requested=true Required=true, got Requested=%v Required=%v",
					res.ClientCertRequested, res.ClientCertRequired)
			}
			if res.ConnState == nil || len(res.ConnState.PeerCertificates) == 0 {
				t.Fatal("expected server PeerCertificates to be recovered on mandatory mTLS endpoint")
			}
			if gotCN := res.ConnState.PeerCertificates[0].Subject.CommonName; gotCN != "probe.example.test" {
				t.Errorf("recovered leaf CN = %q, want probe.example.test", gotCN)
			}
			if len(res.AcceptableCAs) != 2 {
				t.Errorf("len(AcceptableCAs) = %d, want 2 (%v)", len(res.AcceptableCAs), res.AcceptableCAs)
			}
		})
	}
}
