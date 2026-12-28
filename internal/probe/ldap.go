package probe

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"time"
)

const maxLDAPResponseBytes = 8 * 1024

// LDAP STARTTLS OID: 1.3.6.1.4.1.1466.20037

func openLDAPStartTLSStream(target string, timeout time.Duration) (net.Conn, net.Conn, string, []string, error) {
	var notes []string

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.Dial("tcp", target)
	if err != nil {
		return nil, nil, "", notes, fmt.Errorf("TCP connection to LDAP service failed: %w", err)
	}
	remoteIP := peerIPFromConn(conn)

	if err := conn.SetDeadline(time.Now().Add(timeout * 2)); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to set deadline: %w", err)
	}

	notes = append(notes, "Connected to LDAP service — sending STARTTLS Extended Request")

	startTLSReq := buildLDAPStartTLSRequest()
	if _, err := conn.Write(startTLSReq); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to send LDAP STARTTLS request: %w", err)
	}

	if err := readLDAPStartTLSResponse(conn); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("LDAP STARTTLS failed: %w", err)
	}

	notes = append(notes, "LDAP server accepted STARTTLS — upgrading connection")
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, conn, remoteIP, notes, nil
}

// probeLDAPStartTLS performs an LDAP Extended Operation for STARTTLS,
// then upgrades the connection to TLS.
func probeLDAPStartTLS(target, hostname string, timeout time.Duration, customTLS *tls.Config, cap *tlsCapture) (*tls.ConnectionState, string, []string, error) {
	rawConn, streamConn, remoteIP, notes, err := openLDAPStartTLSStream(target, timeout)
	if err != nil {
		return nil, remoteIP, notes, err
	}
	defer rawConn.Close()

	tlsConf := buildTLSConfig(customTLS, hostname)
	tlsConn := tls.Client(streamConn, tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		cap.recordPartialState(tlsConn.ConnectionState())
		return nil, remoteIP, notes, fmt.Errorf("TLS handshake failed after LDAP STARTTLS: %w", err)
	}
	peekMTLSAlert(rawConn, tlsConn, timeout, cap)

	state := tlsConn.ConnectionState()
	notes = append(notes, "LDAP STARTTLS upgrade successful — connection is now encrypted")

	return &state, remoteIP, notes, nil
}

// buildLDAPStartTLSRequest constructs a BER-encoded LDAP ExtendedRequest
// for the StartTLS OID (1.3.6.1.4.1.1466.20037).
func buildLDAPStartTLSRequest() []byte {
	oid := []byte("1.3.6.1.4.1.1466.20037")
	requestName := append([]byte{0x80, byte(len(oid))}, oid...)
	extReq := append([]byte{0x77, byte(len(requestName))}, requestName...)
	messageID := []byte{0x02, 0x01, 0x01} // INTEGER 1
	seqContent := append(messageID, extReq...)
	return append([]byte{0x30, byte(len(seqContent))}, seqContent...)
}

// readBERElement reads a single BER TLV header + value from r (supporting both
// short-form and definite long-form lengths such as Windows AD 0x84 4-byte lengths).
func readBERElement(r io.Reader, maxLen int) (tag byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	tag = hdr[0]
	lengthByte := hdr[1]

	var contentLen int
	if lengthByte&0x80 == 0 {
		contentLen = int(lengthByte)
	} else {
		numOctets := int(lengthByte & 0x7F)
		if numOctets == 0 || numOctets > 4 {
			return 0, nil, fmt.Errorf("unsupported BER length encoding (0x%02X)", lengthByte)
		}
		lenBytes := make([]byte, numOctets)
		if _, err := io.ReadFull(r, lenBytes); err != nil {
			return 0, nil, err
		}
		for _, b := range lenBytes {
			contentLen = (contentLen << 8) | int(b)
		}
	}

	if contentLen < 0 || contentLen > maxLen {
		return 0, nil, fmt.Errorf("BER element length %d exceeds %d-byte limit", contentLen, maxLen)
	}
	payload = make([]byte, contentLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return tag, payload, nil
}

// parseBERTLV parses one BER TLV from an in-memory byte slice and returns (tag, value, rest, err).
func parseBERTLV(data []byte) (byte, []byte, []byte, error) {
	if len(data) < 2 {
		return 0, nil, nil, fmt.Errorf("truncated BER TLV")
	}
	tag := data[0]
	lb := data[1]
	idx := 2
	var length int
	if lb&0x80 == 0 {
		length = int(lb)
	} else {
		n := int(lb & 0x7F)
		if n == 0 || n > 4 || idx+n > len(data) {
			return 0, nil, nil, fmt.Errorf("invalid BER length octets")
		}
		for i := 0; i < n; i++ {
			length = (length << 8) | int(data[idx+i])
		}
		idx += n
	}
	if length < 0 || idx+length > len(data) {
		return 0, nil, nil, fmt.Errorf("BER value length %d exceeds buffer (%d)", length, len(data)-idx)
	}
	return tag, data[idx : idx+length], data[idx+length:], nil
}

// readLDAPStartTLSResponse reads the complete BER LDAPMessage ExtendedResponse
// and verifies that resultCode == 0 (success).
func readLDAPStartTLSResponse(conn net.Conn) error {
	seqTag, seqBody, err := readBERElement(conn, maxLDAPResponseBytes)
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}
	if seqTag != 0x30 {
		return fmt.Errorf("unexpected outer LDAP BER tag 0x%02X (expected SEQUENCE 0x30)", seqTag)
	}

	// 1. MessageID (INTEGER 0x02)
	msgIDTag, _, rest, err := parseBERTLV(seqBody)
	if err != nil || msgIDTag != 0x02 {
		return fmt.Errorf("malformed LDAP MessageID in ExtendedResponse")
	}

	// 2. ExtendedResponse ([APPLICATION 24] constructed = 0x78)
	extTag, extBody, _, err := parseBERTLV(rest)
	if err != nil || extTag != 0x78 {
		return fmt.Errorf("unexpected LDAP response op tag 0x%02X (expected ExtendedResponse 0x78)", extTag)
	}

	// 3. LDAPResult.resultCode (ENUMERATED = 0x0A)
	enumTag, enumVal, _, err := parseBERTLV(extBody)
	if err != nil || enumTag != 0x0A || len(enumVal) == 0 {
		return fmt.Errorf("malformed LDAP ExtendedResponse resultCode")
	}

	resultCode := 0
	for _, b := range enumVal {
		resultCode = (resultCode << 8) | int(b)
	}
	if resultCode != 0 {
		return fmt.Errorf("server rejected STARTTLS with result code: %d", resultCode)
	}
	return nil
}
