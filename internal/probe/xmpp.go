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

// probeXMPPStartTLS performs an XMPP STARTTLS upgrade to extract TLS state.
func probeXMPPStartTLS(target, hostname string, timeout time.Duration, customTLS *tls.Config) (*tls.ConnectionState, string, []string, error) {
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

	safeHost := xmppAttrEscaper.Replace(hostname)
	streamOpen := fmt.Sprintf("<?xml version='1.0'?><stream:stream to='%s' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>", safeHost)
	if _, err := ioWriteString(conn, streamOpen); err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to send XMPP stream opening: %w", err)
	}

	buf := make([]byte, 4096)
	var respBuf bytes.Buffer

	// Read until complete </stream:features> element arrives so no trailing XML bytes
	// remain unread on the socket when we send <starttls/>.
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if respBuf.Len()+n > maxControlResponseBytes {
				return nil, remoteIP, notes, fmt.Errorf("XMPP stream features exceeded %d-byte safety limit", maxControlResponseBytes)
			}
			respBuf.Write(buf[:n])
		}
		if strings.Contains(respBuf.String(), "</stream:features>") || strings.Contains(respBuf.String(), "</features>") {
			break
		}
		if err != nil {
			return nil, remoteIP, notes, fmt.Errorf("failed to read XMPP features: %w", err)
		}
	}

	featuresXML := respBuf.String()
	if !strings.Contains(featuresXML, "<starttls") {
		notes = append(notes, "[WARN] XMPP server features do not include <starttls>")
		return nil, remoteIP, notes, fmt.Errorf("XMPP server does not support STARTTLS")
	}

	notes = append(notes, "XMPP server features include STARTTLS")

	startTLSReq := "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"
	if _, err := ioWriteString(conn, startTLSReq); err != nil {
		return nil, remoteIP, notes, fmt.Errorf("failed to send XMPP STARTTLS request: %w", err)
	}

	respBuf.Reset()
	var leftover []byte
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if respBuf.Len()+n > maxControlResponseBytes {
				return nil, remoteIP, notes, fmt.Errorf("XMPP STARTTLS response exceeded %d-byte safety limit", maxControlResponseBytes)
			}
			respBuf.Write(buf[:n])
		}
		cur := respBuf.String()
		if pIdx := strings.Index(cur, "<proceed"); pIdx != -1 {
			if gtIdx := strings.IndexByte(cur[pIdx:], '>'); gtIdx != -1 {
				endPos := pIdx + gtIdx + 1
				if endPos < respBuf.Len() {
					leftover = append([]byte(nil), respBuf.Bytes()[endPos:]...)
				}
				break
			}
		}
		if strings.Contains(cur, "<failure") {
			break
		}
		if err != nil {
			return nil, remoteIP, notes, fmt.Errorf("failed to read XMPP STARTTLS response: %w", err)
		}
	}

	proceedXML := respBuf.String()
	if !strings.Contains(proceedXML, "<proceed") {
		return nil, remoteIP, notes, fmt.Errorf("XMPP server rejected STARTTLS: %s", strings.TrimSpace(proceedXML))
	}

	notes = append(notes, "STARTTLS <proceed> received, upgrading to TLS")

	_ = conn.SetDeadline(time.Now().Add(timeout))
	tlsConf := buildTLSConfig(customTLS, hostname)

	tlsConn := tls.Client(wrapPrefixedConn(conn, leftover), tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		return nil, remoteIP, notes, fmt.Errorf("TLS handshake failed after XMPP STARTTLS: %w", err)
	}

	state := tlsConn.ConnectionState()
	notes = append(notes, "XMPP TLS upgrade successful — connection is now encrypted")

	return &state, remoteIP, notes, nil
}

func ioWriteString(conn net.Conn, s string) (int, error) {
	return conn.Write([]byte(s))
}
