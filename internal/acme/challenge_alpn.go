package acme

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	xacme "golang.org/x/crypto/acme"
)

const maxALPNConcurrentConns = 64

// TLSALPN01Solver fulfills RFC 8737 ACME TLS-ALPN-01 challenges by starting an ephemeral
// TLS listener that negotiates ALPN "acme-tls/1" and serves the self-signed challenge cert.
type TLSALPN01Solver struct {
	Addr     string            // Listen address (defaults to ":443")
	OnListen func(addr string) // Optional callback receiving actual bound host:port (useful for ":0")
}

// ChallengeType returns "tls-alpn-01".
func (s *TLSALPN01Solver) ChallengeType() string { return "tls-alpn-01" }

// Solve creates the RFC 8737 challenge certificate, binds the ephemeral TLS listener,
// and returns a cleanup callback that shuts it down cleanly.
func (s *TLSALPN01Solver) Solve(ctx context.Context, client *xacme.Client, authz *xacme.Authorization, chal *xacme.Challenge) (func(), error) {
	if err := ValidateChallengeToken(chal.Token); err != nil {
		return nil, err
	}
	domain := strings.TrimSpace(authz.Identifier.Value)
	if domain == "" {
		return nil, fmt.Errorf("TLS-ALPN-01 authorization missing identifier value")
	}

	challengeCert, err := client.TLSALPN01ChallengeCert(chal.Token, domain)
	if err != nil {
		return nil, fmt.Errorf("generate TLS-ALPN-01 challenge cert for %s: %w", domain, err)
	}

	expectedHost := strings.ToLower(strings.TrimSuffix(domain, "."))
	isIP := net.ParseIP(expectedHost) != nil

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{xacme.ALPNProto},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			hasALPN := false
			for _, proto := range hello.SupportedProtos {
				if proto == xacme.ALPNProto {
					hasALPN = true
					break
				}
			}
			if !hasALPN {
				return nil, fmt.Errorf("client did not negotiate %s ALPN protocol", xacme.ALPNProto)
			}
			sni := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hello.ServerName), "."))
			if !isIP && sni != expectedHost {
				return nil, fmt.Errorf("unexpected TLS-ALPN-01 SNI %q (expected %q)", hello.ServerName, expectedHost)
			}
			return &challengeCert, nil
		},
	}

	addr := strings.TrimSpace(s.Addr)
	if addr == "" {
		addr = ":443"
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen on %s for TLS-ALPN-01 challenge: %w", addr, err)
	}

	serveCtx, cancelServe := context.WithCancel(context.Background())
	sem := make(chan struct{}, maxALPNConcurrentConns)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var tempDelay time.Duration
		for {
			conn, err := ln.Accept()
			if err != nil {
				if serveCtx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				if tempDelay == 0 {
					tempDelay = 5 * time.Millisecond
				} else {
					tempDelay *= 2
					if tempDelay > 200*time.Millisecond {
						tempDelay = 200 * time.Millisecond
					}
				}
				timer := time.NewTimer(tempDelay)
				select {
				case <-serveCtx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				continue
			}
			tempDelay = 0

			select {
			case sem <- struct{}{}:
			default:
				_ = conn.Close()
				continue
			}

			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { <-sem }()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				tlsConn := tls.Server(c, tlsCfg)
				hCtx, cancel := context.WithTimeout(serveCtx, 10*time.Second)
				defer cancel()
				_ = tlsConn.HandshakeContext(hCtx)
			}(conn)
		}
	}()

	if s.OnListen != nil {
		s.OnListen(ln.Addr().String())
	}

	cleanup := func() {
		cancelServe()
		_ = ln.Close()
		wg.Wait()
	}
	return cleanup, nil
}
