package probe

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

// probeFTPStartTLS performs an FTP AUTH TLS upgrade to extract TLS state.
// This handles port 21 (standard FTP control channel).
func probeFTPStartTLS(target, hostname string, timeout time.Duration, customTLS *tls.Config, cap *tlsCapture) (*tls.ConnectionState, string, []string, error) {
	var notes []string

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.Dial("tcp", target)
	if err != nil {
		return nil, "", notes, fmt.Errorf("TCP connection failed: %w", err)
	}
	defer conn.Close()
	remoteIP := peerIPFromConn(conn)

	if err := conn.SetDeadline(time.Now().Add(timeout * 3)); err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to set deadline: %w", err)
	}

	reader := bufio.NewReader(conn)

	banner, err := readFTPResponse(reader)
	if err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to read FTP greeting: %w", err)
	}
	notes = append(notes, fmt.Sprintf("FTP Banner: %s", strings.TrimSpace(banner)))
	if !strings.HasPrefix(banner, "220") {
		return nil, remoteIP, notes, fmt.Errorf("FTP server rejected connection: %s", strings.TrimSpace(banner))
	}

	if _, err := fmt.Fprintf(conn, "AUTH TLS\r\n"); err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to send AUTH TLS: %w", err)
	}

	authResp, err := readFTPResponse(reader)
	if err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to read AUTH TLS response: %w", err)
	}

	// 234 = AUTH TLS accepted
	if !strings.HasPrefix(authResp, "234") {
		if _, err := fmt.Fprintf(conn, "AUTH SSL\r\n"); err != nil {
			return nil, remoteIP, notes, fmt.Errorf("failed to send AUTH SSL: %w", err)
		}

		authResp, err = readFTPResponse(reader)
		if err != nil {
			return nil, remoteIP, notes, fmt.Errorf("failed to read AUTH SSL response: %w", err)
		}

		if !strings.HasPrefix(authResp, "234") {
			notes = append(notes, "[WARN] Neither AUTH TLS nor AUTH SSL accepted — this FTP server doesn't support encryption.")
			return nil, remoteIP, notes, fmt.Errorf("FTP server rejected AUTH TLS/SSL: %s", strings.TrimSpace(authResp))
		}
		notes = append(notes, "AUTH SSL accepted (legacy — AUTH TLS is preferred)")
	} else {
		notes = append(notes, "AUTH TLS accepted — upgrading to TLS")
	}

	tlsConf := buildTLSConfig(customTLS, hostname)
	_ = conn.SetDeadline(time.Now().Add(timeout))

	tlsConn := tls.Client(wrapBufferedConn(conn, reader), tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		cap.recordPartialState(tlsConn.ConnectionState())
		return nil, remoteIP, notes, fmt.Errorf("TLS handshake failed after AUTH TLS: %w", err)
	}

	_, _ = fmt.Fprintf(tlsConn, "QUIT\r\n")
	peekMTLSAlert(conn, tlsConn, timeout, cap)

	state := tlsConn.ConnectionState()
	notes = append(notes, "FTP TLS upgrade successful — connection is now encrypted")

	return &state, remoteIP, notes, nil
}

// readFTPResponse reads a bounded single- or multi-line RFC 959 FTP response.
func readFTPResponse(reader *bufio.Reader) (string, error) {
	return readMultiLineNumericResponse(reader)
}
