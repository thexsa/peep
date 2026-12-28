package probe

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

var xmppAttrEscaper = strings.NewReplacer(
	"&", "&amp;",
	"<", "&lt;",
	">", "&gt;",
	"'", "&apos;",
	`"`, "&quot;",
)

func openXMPPStartTLSStream(target, hostname string, timeout time.Duration) (net.Conn, net.Conn, string, []string, error) {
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

	safeHost := xmppAttrEscaper.Replace(hostname)
	streamOpen := fmt.Sprintf("<?xml version='1.0'?><stream:stream to='%s' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>", safeHost)
	if _, err := ioWriteString(conn, streamOpen); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to send XMPP stream opening: %w", err)
	}

	buf := make([]byte, 4096)
	var respBuf bytes.Buffer

	// Read until complete </stream:features> element (or <stream:error>) arrives so no
	// trailing XML bytes remain unread on the socket when we send <starttls/>.
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if respBuf.Len()+n > maxControlResponseBytes {
				_ = conn.Close()
				return nil, nil, remoteIP, notes, fmt.Errorf("XMPP stream features exceeded %d-byte safety limit", maxControlResponseBytes)
			}
			respBuf.Write(buf[:n])
		}
		cur := respBuf.String()
		if hasCompleteXMPPStreamError(cur) {
			_ = conn.Close()
			return nil, nil, remoteIP, notes, fmt.Errorf("XMPP server returned stream error: %s", strings.TrimSpace(cur))
		}
		if hasCompleteXMPPFeatures(cur) {
			break
		}
		if err != nil {
			_ = conn.Close()
			if strings.Contains(cur, "<stream:error") {
				return nil, nil, remoteIP, notes, fmt.Errorf("XMPP server returned stream error: %s", strings.TrimSpace(cur))
			}
			return nil, nil, remoteIP, notes, fmt.Errorf("failed to read XMPP features: %w", err)
		}
	}

	featuresXML := respBuf.String()
	if strings.Contains(featuresXML, "<stream:error") {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("XMPP server returned stream error: %s", strings.TrimSpace(featuresXML))
	}
	if !strings.Contains(featuresXML, "<starttls") {
		notes = append(notes, "[WARN] XMPP server features do not include <starttls>")
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("XMPP server does not support STARTTLS")
	}

	notes = append(notes, "XMPP server features include STARTTLS")

	startTLSReq := "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"
	if _, err := ioWriteString(conn, startTLSReq); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to send XMPP STARTTLS request: %w", err)
	}

	respBuf.Reset()
	var leftover []byte
	gotProceed := false
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if respBuf.Len()+n > maxControlResponseBytes {
				_ = conn.Close()
				return nil, nil, remoteIP, notes, fmt.Errorf("XMPP STARTTLS response exceeded %d-byte safety limit", maxControlResponseBytes)
			}
			respBuf.Write(buf[:n])
		}
		cur := respBuf.String()
		if endPos, ok := findXMPPProceedEnd(cur); ok {
			gotProceed = true
			if endPos < respBuf.Len() {
				if trimmed := bytes.TrimLeft(respBuf.Bytes()[endPos:], " \t\r\n"); len(trimmed) > 0 {
					leftover = append([]byte(nil), trimmed...)
				}
			}
			break
		}
		if hasCompleteXMPPStreamError(cur) {
			_ = conn.Close()
			return nil, nil, remoteIP, notes, fmt.Errorf("XMPP server returned stream error during STARTTLS: %s", strings.TrimSpace(cur))
		}
		if strings.Contains(cur, "<failure") {
			break
		}
		if err != nil {
			_ = conn.Close()
			if strings.Contains(cur, "<stream:error") {
				return nil, nil, remoteIP, notes, fmt.Errorf("XMPP server returned stream error during STARTTLS: %s", strings.TrimSpace(cur))
			}
			return nil, nil, remoteIP, notes, fmt.Errorf("failed to read XMPP STARTTLS response: %w", err)
		}
	}

	proceedXML := respBuf.String()
	if !gotProceed {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("XMPP server rejected STARTTLS: %s", strings.TrimSpace(proceedXML))
	}

	notes = append(notes, "STARTTLS <proceed> received, upgrading to TLS")
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, wrapPrefixedConn(conn, leftover), remoteIP, notes, nil
}

// probeXMPPStartTLS performs an XMPP STARTTLS upgrade to extract TLS state.
func probeXMPPStartTLS(target, hostname string, timeout time.Duration, customTLS *tls.Config, cap *tlsCapture) (*tls.ConnectionState, string, []string, error) {
	rawConn, streamConn, remoteIP, notes, err := openXMPPStartTLSStream(target, hostname, timeout)
	if err != nil {
		return nil, remoteIP, notes, err
	}
	defer rawConn.Close()

	tlsConf := buildTLSConfig(customTLS, hostname)
	tlsConn := tls.Client(streamConn, tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		cap.recordPartialState(tlsConn.ConnectionState())
		return nil, remoteIP, notes, fmt.Errorf("TLS handshake failed after XMPP STARTTLS: %w", err)
	}
	peekMTLSAlert(rawConn, tlsConn, timeout, cap)

	state := tlsConn.ConnectionState()
	notes = append(notes, "XMPP TLS upgrade successful — connection is now encrypted")

	return &state, remoteIP, notes, nil
}

// findXMPPProceedEnd locates the byte index immediately following a complete
// XMPP STARTTLS <proceed .../> or <proceed ...>...</proceed> element.
func findXMPPProceedEnd(s string) (int, bool) {
	const openTag = "<proceed"
	searchFrom := 0
	for {
		rel := strings.Index(s[searchFrom:], openTag)
		if rel == -1 {
			return 0, false
		}
		pIdx := searchFrom + rel
		afterName := pIdx + len(openTag)
		if afterName >= len(s) {
			return 0, false
		}
		next := s[afterName]
		if next != ' ' && next != '\t' && next != '\r' && next != '\n' && next != '/' && next != '>' {
			searchFrom = afterName
			continue
		}

		gtRel := strings.IndexByte(s[afterName:], '>')
		if gtRel == -1 {
			return 0, false
		}
		openEnd := afterName + gtRel + 1
		if s[openEnd-2] == '/' {
			return openEnd, true
		}

		// Non-self-closing <proceed ...>...</proceed>: wait for explicit closing tag.
		const closeTag = "</proceed"
		closeRel := strings.Index(s[openEnd:], closeTag)
		if closeRel == -1 {
			return 0, false
		}
		closeStart := openEnd + closeRel + len(closeTag)
		closeGt := strings.IndexByte(s[closeStart:], '>')
		if closeGt == -1 {
			return 0, false
		}
		return closeStart + closeGt + 1, true
	}
}

func hasCompleteXMPPFeatures(s string) bool {
	if strings.Contains(s, "</stream:features>") || strings.Contains(s, "</features>") {
		return true
	}
	for _, prefix := range []string{"<stream:features", "<features"} {
		searchFrom := 0
		for {
			rel := strings.Index(s[searchFrom:], prefix)
			if rel == -1 {
				break
			}
			after := searchFrom + rel + len(prefix)
			if after < len(s) && (s[after] == ' ' || s[after] == '\t' || s[after] == '\r' || s[after] == '\n' || s[after] == '/') {
				if gt := strings.IndexByte(s[after:], '>'); gt != -1 && s[after+gt-1] == '/' {
					return true
				}
			}
			searchFrom = after
		}
	}
	return false
}

func hasCompleteXMPPStreamError(s string) bool {
	if !strings.Contains(s, "<stream:error") {
		return false
	}
	return strings.Contains(s, "</stream:error>") ||
		strings.Contains(s, "<stream:error/>") ||
		strings.Contains(s, "</stream:stream>")
}

func ioWriteString(conn net.Conn, s string) (int, error) {
	return conn.Write([]byte(s))
}
