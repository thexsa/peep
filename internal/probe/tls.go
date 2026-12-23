package probe

import (
	"crypto/tls"
	"net"
	"time"
)

// probeDirectTLS performs a direct TLS connection and returns the connection state.
func probeDirectTLS(target, hostname string, timeout time.Duration, customTLS *tls.Config) (*tls.ConnectionState, string, []string, error) {
	var notes []string

	conf := buildTLSConfig(customTLS, hostname)

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", target, conf)
	if err != nil {
		return nil, "", notes, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	remoteIP := peerIPFromConn(conn)
	notes = append(notes, "Direct TLS handshake completed successfully")

	return &state, remoteIP, notes, nil
}
