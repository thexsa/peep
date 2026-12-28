package probe

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

func openIMAPStartTLSStream(target string, timeout time.Duration) (net.Conn, net.Conn, string, []string, error) {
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
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to read IMAP greeting: %w", err)
	}
	notes = append(notes, fmt.Sprintf("IMAP Banner: %s", strings.TrimSpace(banner)))

	if !strings.HasPrefix(banner, "* OK") && !strings.HasPrefix(banner, "* PREAUTH") {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("invalid IMAP greeting: %s", strings.TrimSpace(banner))
	}

	if _, err := fmt.Fprintf(conn, "a001 CAPABILITY\r\n"); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to send CAPABILITY: %w", err)
	}

	var hasStartTLS bool
	totalBytes := len(banner)
	completedCap := false
	for lineNum := 0; lineNum < maxControlLines; lineNum++ {
		line, err := readBoundedLine(reader, maxControlLineBytes)
		if err != nil {
			_ = conn.Close()
			return nil, nil, remoteIP, notes, fmt.Errorf("failed to read CAPABILITY response: %w", err)
		}
		totalBytes += len(line)
		if totalBytes > maxControlResponseBytes {
			_ = conn.Close()
			return nil, nil, remoteIP, notes, fmt.Errorf("IMAP CAPABILITY response exceeded %d-byte safety limit", maxControlResponseBytes)
		}
		if strings.Contains(strings.ToUpper(line), "STARTTLS") {
			hasStartTLS = true
		}
		if strings.HasPrefix(line, "a001 ") {
			completedCap = true
			break
		}
	}
	if !completedCap {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("IMAP CAPABILITY response exceeded %d lines without tagged completion", maxControlLines)
	}

	if hasStartTLS {
		notes = append(notes, "IMAP CAPABILITY lists STARTTLS")
	} else {
		notes = append(notes, "IMAP CAPABILITY does not list STARTTLS, attempting anyway...")
	}

	// Send STARTTLS command with distinct sequential tag a002 per RFC 3501 Section 2.2.1
	if _, err := fmt.Fprintf(conn, "a002 STARTTLS\r\n"); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to send STARTTLS: %w", err)
	}

	completedStartTLS := false
	for lineNum := 0; lineNum < maxControlLines; lineNum++ {
		line, err := readBoundedLine(reader, maxControlLineBytes)
		if err != nil {
			_ = conn.Close()
			return nil, nil, remoteIP, notes, fmt.Errorf("failed to read STARTTLS response: %w", err)
		}
		totalBytes += len(line)
		if totalBytes > maxControlResponseBytes {
			_ = conn.Close()
			return nil, nil, remoteIP, notes, fmt.Errorf("IMAP STARTTLS response exceeded %d-byte safety limit", maxControlResponseBytes)
		}
		if strings.HasPrefix(line, "a002 ") {
			if !strings.HasPrefix(line, "a002 OK") {
				notes = append(notes, "[WARN] STARTTLS command rejected — this IMAP server might not support encryption.")
				_ = conn.Close()
				return nil, nil, remoteIP, notes, fmt.Errorf("IMAP server rejected STARTTLS: %s", strings.TrimSpace(line))
			}
			completedStartTLS = true
			break
		}
	}
	if !completedStartTLS {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("IMAP STARTTLS response exceeded %d lines without tagged completion", maxControlLines)
	}

	notes = append(notes, "STARTTLS accepted — upgrading to TLS")
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, wrapBufferedConn(conn, reader), remoteIP, notes, nil
}

// probeIMAPStartTLS performs an IMAP STARTTLS upgrade to extract TLS state.
func probeIMAPStartTLS(target, hostname string, timeout time.Duration, customTLS *tls.Config, cap *tlsCapture) (*tls.ConnectionState, string, []string, error) {
	rawConn, streamConn, remoteIP, notes, err := openIMAPStartTLSStream(target, timeout)
	if err != nil {
		return nil, remoteIP, notes, err
	}
	defer rawConn.Close()

	tlsConf := buildTLSConfig(customTLS, hostname)
	tlsConn := tls.Client(streamConn, tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		cap.recordPartialState(tlsConn.ConnectionState())
		return nil, remoteIP, notes, fmt.Errorf("TLS handshake failed after STARTTLS: %w", err)
	}

	peekMTLSAlertWithQuit(rawConn, tlsConn, timeout, cap, "a003 LOGOUT\r\n")

	state := tlsConn.ConnectionState()
	notes = append(notes, "IMAP TLS upgrade successful — connection is now encrypted")

	return &state, remoteIP, notes, nil
}
