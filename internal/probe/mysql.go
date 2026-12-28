package probe

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

func openMySQLSSLStream(target string, timeout time.Duration) (net.Conn, net.Conn, string, []string, error) {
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

	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to read MySQL handshake header: %w", err)
	}

	payloadLen := int(header[0]) | (int(header[1]) << 8) | (int(header[2]) << 16)
	if payloadLen == 0 || payloadLen > maxMySQLHandshakeBytes {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("invalid or oversized MySQL handshake payload length: %d", payloadLen)
	}

	payload := make([]byte, payloadLen)
	if _, err := io.ReadFull(conn, payload); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to read MySQL handshake payload: %w", err)
	}

	if len(payload) > 0 && payload[0] == 0xFF {
		_ = conn.Close()
		if len(payload) < 3 {
			return nil, nil, remoteIP, notes, fmt.Errorf("MySQL server rejected connection (malformed ERR_Packet)")
		}
		errCode := uint16(payload[1]) | (uint16(payload[2]) << 8)
		rawMsg := string(payload[3:])
		if len(rawMsg) >= 6 && rawMsg[0] == '#' {
			rawMsg = rawMsg[6:]
		}
		errMsg := strings.TrimSpace(rawMsg)
		if errMsg == "" {
			return nil, nil, remoteIP, notes, fmt.Errorf("MySQL server rejected connection (error %d)", errCode)
		}
		return nil, nil, remoteIP, notes, fmt.Errorf("MySQL server rejected connection (error %d): %s", errCode, errMsg)
	}
	if len(payload) < 1 || payload[0] != 10 {
		var ver byte
		if len(payload) > 0 {
			ver = payload[0]
		}
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("unsupported MySQL protocol version %d (expected 10)", ver)
	}

	nullIdx := bytes.IndexByte(payload[1:], 0x00)
	if nullIdx == -1 {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("malformed MySQL handshake: missing server version terminator")
	}
	serverVersion := string(payload[1 : 1+nullIdx])
	notes = append(notes, fmt.Sprintf("MySQL Server Version: %s", serverVersion))

	idx := 1 + nullIdx + 1 // Start of thread ID
	idx += 4               // Skip thread ID
	idx += 8               // Skip auth plugin data part 1
	idx += 1               // Skip filler

	if idx+2 > len(payload) {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("malformed MySQL handshake: missing capability flags")
	}

	capsLower := uint32(payload[idx]) | (uint32(payload[idx+1]) << 8)
	idx += 2 // Skip lower caps
	idx += 1 // Skip charset
	idx += 2 // Skip status flags

	var capsUpper uint32
	if idx+2 <= len(payload) {
		capsUpper = uint32(payload[idx]) | (uint32(payload[idx+1]) << 8)
	}

	capabilities := capsLower | (capsUpper << 16)

	// CLIENT_SSL is bit 11 (0x00000800)
	if (capabilities & 0x0800) == 0 {
		notes = append(notes, "[WARN] MySQL server does not support SSL (CLIENT_SSL capability flag not set)")
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("MySQL server does not support SSL")
	}

	notes = append(notes, "MySQL server supports SSL, sending SSL Request packet")

	sslReqPayload := make([]byte, 32)
	sslReqPayload[0] = 0x05 // Capabilities lower
	sslReqPayload[1] = 0x8A
	sslReqPayload[2] = 0x00 // Capabilities upper
	sslReqPayload[3] = 0x00
	sslReqPayload[4] = 0x00 // Max packet size (16MB)
	sslReqPayload[5] = 0x00
	sslReqPayload[6] = 0x00
	sslReqPayload[7] = 0x01
	sslReqPayload[8] = 0x21 // Charset (utf8_general_ci)

	sslReqHeader := []byte{0x20, 0x00, 0x00, 0x01} // length 32, seq 1
	sslReqPacket := append(sslReqHeader, sslReqPayload...)

	if _, err := conn.Write(sslReqPacket); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to send MySQL SSL Request: %w", err)
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, conn, remoteIP, notes, nil
}

// probeMySQLSSL performs a MySQL SSL negotiation to extract TLS state.
func probeMySQLSSL(target, hostname string, timeout time.Duration, customTLS *tls.Config, cap *tlsCapture) (*tls.ConnectionState, string, []string, error) {
	rawConn, streamConn, remoteIP, notes, err := openMySQLSSLStream(target, timeout)
	if err != nil {
		return nil, remoteIP, notes, err
	}
	defer rawConn.Close()

	tlsConf := buildTLSConfig(customTLS, hostname)
	tlsConn := tls.Client(streamConn, tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		cap.recordPartialState(tlsConn.ConnectionState())
		return nil, remoteIP, notes, fmt.Errorf("TLS handshake failed after MySQL SSL Request: %w", err)
	}
	peekMTLSAlert(rawConn, tlsConn, timeout, cap)

	state := tlsConn.ConnectionState()
	notes = append(notes, "MySQL TLS upgrade successful — connection is now encrypted")

	return &state, remoteIP, notes, nil
}
