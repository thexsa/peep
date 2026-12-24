package probe

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

// probeIMAPStartTLS performs an IMAP STARTTLS upgrade to extract TLS state.
func probeIMAPStartTLS(target, hostname string, timeout time.Duration, customTLS *tls.Config) (*tls.ConnectionState, string, []string, error) {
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

	// Read the IMAP greeting (* OK)
	banner, err := readBoundedLine(reader, maxControlLineBytes)
	if err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to read IMAP greeting: %w", err)
	}
	notes = append(notes, fmt.Sprintf("IMAP Banner: %s", strings.TrimSpace(banner)))

	if !strings.HasPrefix(banner, "* OK") && !strings.HasPrefix(banner, "* PREAUTH") {
		return nil, remoteIP, notes, fmt.Errorf("invalid IMAP greeting: %s", strings.TrimSpace(banner))
	}

	// Send CAPABILITY command (tag a001)
	if _, err := fmt.Fprintf(conn, "a001 CAPABILITY\r\n"); err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to send CAPABILITY: %w", err)
	}

	var hasStartTLS bool
	totalBytes := len(banner)
	completedCap := false
	for lineNum := 0; lineNum < maxControlLines; lineNum++ {
		line, err := readBoundedLine(reader, maxControlLineBytes)
		if err != nil {
			return nil, remoteIP, notes, fmt.Errorf("failed to read CAPABILITY response: %w", err)
		}
		totalBytes += len(line)
		if totalBytes > maxControlResponseBytes {
			return nil, remoteIP, notes, fmt.Errorf("IMAP CAPABILITY response exceeded %d-byte safety limit", maxControlResponseBytes)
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
		return nil, remoteIP, notes, fmt.Errorf("IMAP CAPABILITY response exceeded %d lines without tagged completion", maxControlLines)
	}

	if hasStartTLS {
		notes = append(notes, "IMAP CAPABILITY lists STARTTLS")
	} else {
		notes = append(notes, "IMAP CAPABILITY does not list STARTTLS, attempting anyway...")
	}

	// Send STARTTLS command with distinct sequential tag a002 per RFC 3501 Section 2.2.1
	if _, err := fmt.Fprintf(conn, "a002 STARTTLS\r\n"); err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to send STARTTLS: %w", err)
	}

	completedStartTLS := false
	for lineNum := 0; lineNum < maxControlLines; lineNum++ {
		line, err := readBoundedLine(reader, maxControlLineBytes)
		if err != nil {
			return nil, remoteIP, notes, fmt.Errorf("failed to read STARTTLS response: %w", err)
		}
		totalBytes += len(line)
		if totalBytes > maxControlResponseBytes {
			return nil, remoteIP, notes, fmt.Errorf("IMAP STARTTLS response exceeded %d-byte safety limit", maxControlResponseBytes)
		}
		if strings.HasPrefix(line, "a002 ") {
			if !strings.HasPrefix(line, "a002 OK") {
				notes = append(notes, "[WARN] STARTTLS command rejected — this IMAP server might not support encryption.")
				return nil, remoteIP, notes, fmt.Errorf("IMAP server rejected STARTTLS: %s", strings.TrimSpace(line))
			}
			completedStartTLS = true
			break
		}
	}
	if !completedStartTLS {
		return nil, remoteIP, notes, fmt.Errorf("IMAP STARTTLS response exceeded %d lines without tagged completion", maxControlLines)
	}

	notes = append(notes, "STARTTLS accepted — upgrading to TLS")

	// Upgrade to TLS
	tlsConf := buildTLSConfig(customTLS, hostname)
	_ = conn.SetDeadline(time.Now().Add(timeout))

	tlsConn := tls.Client(wrapBufferedConn(conn, reader), tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		return nil, remoteIP, notes, fmt.Errorf("TLS handshake failed after STARTTLS: %w", err)
	}

	state := tlsConn.ConnectionState()
	notes = append(notes, "IMAP TLS upgrade successful — connection is now encrypted")

	// Clean up: send LOGOUT via TLS with sequential tag a003
	_, _ = fmt.Fprintf(tlsConn, "a003 LOGOUT\r\n")

	return &state, remoteIP, notes, nil
}
