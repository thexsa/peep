package probe

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

// probeSTARTTLS performs an SMTP STARTTLS upgrade to extract TLS state.
// This handles both port 587 (submission) and port 25 (relay).
func probeSTARTTLS(target, hostname string, timeout time.Duration, customTLS *tls.Config, cap *tlsCapture) (*tls.ConnectionState, string, []string, error) {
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

	banner, err := readSMTPResponse(reader)
	if err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to read SMTP greeting: %w", err)
	}
	notes = append(notes, fmt.Sprintf("SMTP Banner: %s", strings.TrimSpace(banner)))
	if !strings.HasPrefix(banner, "220") {
		return nil, remoteIP, notes, fmt.Errorf("SMTP server rejected connection: %s", strings.TrimSpace(banner))
	}

	if _, err := fmt.Fprintf(conn, "EHLO peep.localhost\r\n"); err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to send EHLO: %w", err)
	}

	ehloResp, err := readSMTPResponse(reader)
	if err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to read EHLO response: %w", err)
	}
	if !strings.HasPrefix(ehloResp, "250") {
		return nil, remoteIP, notes, fmt.Errorf("SMTP EHLO rejected by server: %s", strings.TrimSpace(ehloResp))
	}

	if !strings.Contains(strings.ToUpper(ehloResp), "STARTTLS") {
		notes = append(notes, "[WARN] STARTTLS not supported — this mail server is sending your emails on postcards. Everyone on the route can read them.")
		return nil, remoteIP, notes, fmt.Errorf("STARTTLS not advertised by server — connection is plaintext only")
	}

	notes = append(notes, "STARTTLS capability detected")

	if _, err := fmt.Fprintf(conn, "STARTTLS\r\n"); err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to send STARTTLS: %w", err)
	}

	starttlsResp, err := readSMTPResponse(reader)
	if err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to read STARTTLS response: %w", err)
	}

	if !strings.HasPrefix(starttlsResp, "220") {
		return nil, remoteIP, notes, fmt.Errorf("STARTTLS rejected by server: %s", strings.TrimSpace(starttlsResp))
	}

	notes = append(notes, "STARTTLS upgrade initiated")

	tlsConf := buildTLSConfig(customTLS, hostname)
	_ = conn.SetDeadline(time.Now().Add(timeout))

	tlsConn := tls.Client(wrapBufferedConn(conn, reader), tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		cap.recordPartialState(tlsConn.ConnectionState())
		return nil, remoteIP, notes, fmt.Errorf("TLS handshake failed after STARTTLS: %w", err)
	}

	_, _ = fmt.Fprintf(tlsConn, "QUIT\r\n")
	peekMTLSAlert(conn, tlsConn, timeout, cap)

	state := tlsConn.ConnectionState()
	notes = append(notes, "SMTP STARTTLS upgrade successful — connection is now encrypted")

	return &state, remoteIP, notes, nil
}

// readSMTPResponse reads a bounded single- or multi-line RFC 5321 SMTP response.
func readSMTPResponse(reader *bufio.Reader) (string, error) {
	return readMultiLineNumericResponse(reader)
}
