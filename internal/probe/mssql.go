package probe

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	tdsPacketPreLogin      = 0x12
	tdsPacketTabularResult = 0x04
	tdsStatusNormal        = 0x00
	tdsStatusEOM           = 0x01
	maxTDSPacketLen        = 32 * 1024
	tdsMaxWriteChunk       = 4088 // 4096 default TDS packet size minus 8-byte header
	maxEmptyTDSPackets     = 16
)

// tdsHandshakeConn implements [MS-TDS] Section 2.2.6.5 TLS handshake framing.
// During TDS 7.x TLS negotiation after PreLogin, SQL Server encapsulates all TLS
// handshake records inside 8-byte TDS PreLogin (0x12) packets. Once Handshake()
// completes, passthrough is enabled so post-handshake TLS records flow raw.
type tdsHandshakeConn struct {
	net.Conn
	readBuf     bytes.Buffer
	packetID    uint8
	passthrough bool
	rawStream   bool
}

func (c *tdsHandshakeConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.readBuf.Len() > 0 {
		return c.readBuf.Read(p)
	}
	if c.rawStream {
		return c.Conn.Read(p)
	}

	for emptyCount := 0; ; {
		var prefix [2]byte
		if _, err := io.ReadFull(c.Conn, prefix[:]); err != nil {
			return 0, err
		}

		pktType := prefix[0]
		if pktType != tdsPacketPreLogin && pktType != tdsPacketTabularResult {
			// Peer switched directly to raw TLS records (post-handshake passthrough or TDS 8).
			if c.passthrough || ((pktType == 0x16 || pktType == 0x15 || pktType == 0x14 || pktType == 0x17) && prefix[1] == 0x03) {
				c.passthrough = true
				c.rawStream = true
				c.readBuf.Write(prefix[:])
				return c.readBuf.Read(p)
			}
			return 0, fmt.Errorf("unexpected TDS TLS handshake packet type: 0x%02X", pktType)
		}

		var rem [6]byte
		if _, err := io.ReadFull(c.Conn, rem[:]); err != nil {
			return 0, err
		}
		var hdr [8]byte
		copy(hdr[:2], prefix[:])
		copy(hdr[2:], rem[:])

		pktLen := int(binary.BigEndian.Uint16(hdr[2:4]))
		if pktLen < 8 || pktLen > maxTDSPacketLen {
			return 0, fmt.Errorf("invalid TDS TLS packet length: %d", pktLen)
		}

		if pktLen == 8 {
			emptyCount++
			if emptyCount > maxEmptyTDSPackets {
				return 0, fmt.Errorf("too many consecutive empty TDS TLS handshake packets")
			}
			continue
		}

		payload := make([]byte, pktLen-8)
		if _, err := io.ReadFull(c.Conn, payload); err != nil {
			return 0, err
		}
		c.readBuf.Write(payload)
		return c.readBuf.Read(p)
	}
}

func (c *tdsHandshakeConn) Write(p []byte) (int, error) {
	if c.passthrough {
		return c.Conn.Write(p)
	}
	total := len(p)
	remaining := p
	for len(remaining) > 0 {
		chunkLen := len(remaining)
		status := byte(tdsStatusEOM)
		if chunkLen > tdsMaxWriteChunk {
			chunkLen = tdsMaxWriteChunk
			status = tdsStatusNormal
		}
		pktLen := uint16(8 + chunkLen)
		frame := make([]byte, 8+chunkLen)
		frame[0] = tdsPacketPreLogin
		frame[1] = status
		binary.BigEndian.PutUint16(frame[2:4], pktLen)
		frame[4] = 0x00
		frame[5] = 0x00
		frame[6] = c.packetID
		c.packetID++
		frame[7] = 0x00
		copy(frame[8:], remaining[:chunkLen])

		if _, err := c.Conn.Write(frame); err != nil {
			return 0, err
		}
		remaining = remaining[chunkLen:]
	}
	return total, nil
}

func openMSSQLTLSStream(target string, timeout time.Duration) (net.Conn, *tdsHandshakeConn, string, []string, error) {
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

	payload := []byte{
		0x00, 0x00, 0x1A, 0x00, 0x06, // VERSION (token 0x00, offset 26, length 6)
		0x01, 0x00, 0x20, 0x00, 0x01, // ENCRYPTION (token 0x01, offset 32, length 1)
		0x02, 0x00, 0x21, 0x00, 0x01, // INSTOPT (token 0x02, offset 33, length 1)
		0x03, 0x00, 0x22, 0x00, 0x04, // THREADID (token 0x03, offset 34, length 4)
		0x04, 0x00, 0x26, 0x00, 0x01, // MARS (token 0x04, offset 38, length 1)
		0xFF,                               // Terminator
		0x0F, 0x00, 0x0F, 0xC8, 0x00, 0x00, // VERSION data
		0x01,                   // ENCRYPTION data (ENCRYPT_ON)
		0x00,                   // INSTOPT data
		0x00, 0x00, 0x00, 0x00, // THREADID data
		0x00, // MARS data
	}

	header := []byte{
		tdsPacketPreLogin, // type: PreLogin (0x12)
		tdsStatusEOM,      // status: EOM (0x01)
		0x00, 0x2F,        // length: 47 (big-endian)
		0x00, 0x00, // SPID
		0x01, // PacketID
		0x00, // Window
	}

	packet := append(header, payload...)
	if _, err := conn.Write(packet); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to send PreLogin packet: %w", err)
	}

	headerBuf := make([]byte, 8)
	if _, err := io.ReadFull(conn, headerBuf); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to read PreLogin response header: %w", err)
	}

	packetType := headerBuf[0]
	if packetType != tdsPacketTabularResult && packetType != tdsPacketPreLogin {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("unexpected PreLogin response type: 0x%02X", packetType)
	}

	length := int(binary.BigEndian.Uint16(headerBuf[2:4]))
	if length < 8 || length > maxTDSPacketLen {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("invalid PreLogin response length: %d", length)
	}

	payloadLen := length - 8
	respPayload := make([]byte, payloadLen)
	if _, err := io.ReadFull(conn, respPayload); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to read PreLogin response payload: %w", err)
	}

	offset := 0
	encryptVal := byte(0xFF)
	for offset+5 <= len(respPayload) {
		token := respPayload[offset]
		if token == 0xFF {
			break
		}
		optOffset := int(binary.BigEndian.Uint16(respPayload[offset+1 : offset+3]))
		optLen := int(binary.BigEndian.Uint16(respPayload[offset+3 : offset+5]))

		if token == 0x01 { // ENCRYPTION
			if optOffset < len(respPayload) && optOffset+optLen <= len(respPayload) && optLen > 0 {
				encryptVal = respPayload[optOffset]
			}
			break
		}
		offset += 5
	}

	if encryptVal == 0x00 {
		notes = append(notes, "MSSQL Server responded with ENCRYPT_OFF")
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("MSSQL Server does not support encryption (ENCRYPT_OFF)")
	} else if encryptVal == 0x02 {
		notes = append(notes, "MSSQL Server responded with ENCRYPT_NOT_SUP")
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("MSSQL Server does not support encryption (ENCRYPT_NOT_SUP)")
	}

	notes = append(notes, "MSSQL PreLogin successful, upgrading to TLS (TDS 0x12 framed handshake)")
	_ = conn.SetDeadline(time.Now().Add(timeout))

	tdsConn := &tdsHandshakeConn{
		Conn:     conn,
		packetID: 2,
	}
	return conn, tdsConn, remoteIP, notes, nil
}

// probeMSSQLTLS performs a TDS PreLogin and TDS-framed TLS handshake to extract TLS state.
func probeMSSQLTLS(target, hostname string, timeout time.Duration, customTLS *tls.Config, cap *tlsCapture) (*tls.ConnectionState, string, []string, error) {
	rawConn, tdsConn, remoteIP, notes, err := openMSSQLTLSStream(target, timeout)
	if err != nil {
		return nil, remoteIP, notes, err
	}
	defer rawConn.Close()

	tlsConf := buildTLSConfig(customTLS, hostname)
	tlsConn := tls.Client(tdsConn, tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		cap.recordPartialState(tlsConn.ConnectionState())
		return nil, remoteIP, notes, fmt.Errorf("TLS handshake failed after MSSQL PreLogin: %w", err)
	}
	tdsConn.passthrough = true
	peekMTLSAlert(rawConn, tlsConn, timeout, cap)

	state := tlsConn.ConnectionState()
	notes = append(notes, "MSSQL TLS upgrade successful — connection is now encrypted")

	return &state, remoteIP, notes, nil
}
