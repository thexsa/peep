package probe

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"time"
)

func openPostgresSSLStream(target string, timeout time.Duration) (net.Conn, net.Conn, string, []string, error) {
	var notes []string

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.Dial("tcp", target)
	if err != nil {
		return nil, nil, "", notes, fmt.Errorf("TCP connection failed: %w", err)
	}
	remoteIP := peerIPFromConn(conn)

	if err := conn.SetDeadline(time.Now().Add(timeout * 2)); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to set deadline: %w", err)
	}

	// 4 bytes length (8), 4 bytes code (80877103 = 0x04D2162F)
	sslReq := []byte{
		0x00, 0x00, 0x00, 0x08,
		0x04, 0xD2, 0x16, 0x2F,
	}

	if _, err := conn.Write(sslReq); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to send PostgreSQL SSLRequest: %w", err)
	}

	resp := make([]byte, 1)
	if _, err := io.ReadFull(conn, resp); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to read PostgreSQL SSLRequest response: %w", err)
	}

	if resp[0] == 'N' {
		notes = append(notes, "[WARN] PostgreSQL server refused SSLRequest ('N' response)")
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("PostgreSQL server does not support SSL")
	} else if resp[0] != 'S' {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("unexpected PostgreSQL SSLRequest response: 0x%02X", resp[0])
	}

	notes = append(notes, "PostgreSQL server accepted SSLRequest ('S' response), upgrading to TLS")
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, conn, remoteIP, notes, nil
}

// probePostgresSSL performs a PostgreSQL SSLRequest to extract TLS state.
func probePostgresSSL(target, hostname string, timeout time.Duration, customTLS *tls.Config, cap *tlsCapture) (*tls.ConnectionState, string, []string, error) {
	rawConn, streamConn, remoteIP, notes, err := openPostgresSSLStream(target, timeout)
	if err != nil {
		return nil, remoteIP, notes, err
	}
	defer rawConn.Close()

	tlsConf := buildTLSConfig(customTLS, hostname)
	tlsConn := tls.Client(streamConn, tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		cap.recordPartialState(tlsConn.ConnectionState())
		return nil, remoteIP, notes, fmt.Errorf("TLS handshake failed after PostgreSQL SSLRequest: %w", err)
	}
	peekMTLSAlert(rawConn, tlsConn, timeout, cap)

	state := tlsConn.ConnectionState()
	notes = append(notes, "PostgreSQL TLS upgrade successful — connection is now encrypted")

	return &state, remoteIP, notes, nil
}
