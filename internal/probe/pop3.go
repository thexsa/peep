package probe

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

func openPOP3StartTLSStream(target string, timeout time.Duration) (net.Conn, net.Conn, string, []string, error) {
	var notes []string

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.Dial("tcp", target)
	if err != nil {
		return nil, nil, "", notes, fmt.Errorf("TCP connection failed: %w", err)
	}
	remoteIP := peerIPFromConn(conn)

	if err := conn.SetDeadline(time.Now().Add(timeout * 3)); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to set deadline: %w", err)
	}

	reader := bufio.NewReader(conn)

	banner, err := readBoundedLine(reader, maxControlLineBytes)
	if err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to read POP3 greeting: %w", err)
	}
	notes = append(notes, fmt.Sprintf("POP3 Banner: %s", strings.TrimSpace(banner)))

	if !strings.HasPrefix(banner, "+OK") {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("invalid POP3 greeting: %s", strings.TrimSpace(banner))
	}

	if _, err := fmt.Fprintf(conn, "STLS\r\n"); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to send STLS: %w", err)
	}

	stlsResp, err := readBoundedLine(reader, maxControlLineBytes)
	if err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to read STLS response: %w", err)
	}

	if !strings.HasPrefix(stlsResp, "+OK") {
		notes = append(notes, "[WARN] STLS command rejected — this POP3 server might not support encryption.")
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("POP3 server rejected STLS: %s", strings.TrimSpace(stlsResp))
	}
	notes = append(notes, "STLS accepted — upgrading to TLS")

	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, wrapBufferedConn(conn, reader), remoteIP, notes, nil
}

// probePOP3StartTLS performs a POP3 STLS upgrade to extract TLS state.
func probePOP3StartTLS(target, hostname string, timeout time.Duration, customTLS *tls.Config, cap *tlsCapture) (*tls.ConnectionState, string, []string, error) {
	rawConn, streamConn, remoteIP, notes, err := openPOP3StartTLSStream(target, timeout)
	if err != nil {
		return nil, remoteIP, notes, err
	}
	defer rawConn.Close()

	tlsConf := buildTLSConfig(customTLS, hostname)
	tlsConn := tls.Client(streamConn, tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		cap.recordPartialState(tlsConn.ConnectionState())
		return nil, remoteIP, notes, fmt.Errorf("TLS handshake failed after STLS: %w", err)
	}

	peekMTLSAlertWithQuit(rawConn, tlsConn, timeout, cap, "QUIT\r\n")

	state := tlsConn.ConnectionState()
	notes = append(notes, "POP3 TLS upgrade successful — connection is now encrypted")

	return &state, remoteIP, notes, nil
}
