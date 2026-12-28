package probe

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// RDP Protocol Constants for X.224 / TPKT negotiation
const (
	tpktVersion    = 3
	tpktReserved   = 0
	maxTPKTPacket  = 16 * 1024
	x224TypeCR     = 0xE0
	x224TypeCC     = 0xD0
	rdpNegReq      = 0x01
	rdpNegResp     = 0x02
	rdpNegFailure  = 0x03
	protocolSSL    = 0x00000001
	protocolHybrid = 0x00000002
)

func openRDPTLSStream(target string, timeout time.Duration) (net.Conn, net.Conn, string, []string, error) {
	var notes []string

	notes = append(notes, "RDP is the diva of protocols — it won't just show you its cert if you knock on the door. You have to ask nicely in X.224 first. That's why openssl s_client doesn't work here.")

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.Dial("tcp", target)
	if err != nil {
		return nil, nil, "", notes, fmt.Errorf("TCP connection to RDP service failed: %w", err)
	}
	remoteIP := peerIPFromConn(conn)

	if err := conn.SetDeadline(time.Now().Add(timeout * 2)); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to set deadline: %w", err)
	}

	crPDU := buildRDPConnectionRequest()
	if _, err := conn.Write(crPDU); err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to send X.224 Connection Request: %w", err)
	}

	notes = append(notes, "X.224 Connection Request sent (requesting TLS security)")

	proto, err := readRDPConnectionConfirm(conn)
	if err != nil {
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("failed to read X.224 Connection Confirm: %w", err)
	}

	if proto != protocolSSL && proto != protocolHybrid {
		notes = append(notes, "[WARN] Server did not agree to TLS — it may be using RDP Security Layer (legacy, less secure)")
		_ = conn.Close()
		return nil, nil, remoteIP, notes, fmt.Errorf("RDP server does not support TLS security (selected protocol: 0x%08X)", proto)
	}

	protoName := "PROTOCOL_SSL"
	if proto == protocolHybrid {
		protoName = "PROTOCOL_HYBRID (CredSSP/NLA)"
	}
	notes = append(notes, fmt.Sprintf("Server agreed to %s — upgrading to TLS", protoName))

	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, conn, remoteIP, notes, nil
}

// probeRDP performs the RDP X.224 negotiation to upgrade to TLS and extract
// the connection state.
func probeRDP(target, hostname string, timeout time.Duration, customTLS *tls.Config, cap *tlsCapture) (*tls.ConnectionState, string, []string, error) {
	rawConn, streamConn, remoteIP, notes, err := openRDPTLSStream(target, timeout)
	if err != nil {
		return nil, remoteIP, notes, err
	}
	defer rawConn.Close()

	tlsConf := buildTLSConfig(customTLS, hostname)
	tlsConn := tls.Client(streamConn, tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		cap.recordPartialState(tlsConn.ConnectionState())
		return nil, remoteIP, notes, fmt.Errorf("TLS handshake failed after X.224 negotiation: %w", err)
	}
	peekMTLSAlert(rawConn, tlsConn, timeout, cap)

	state := tlsConn.ConnectionState()
	notes = append(notes, "RDP TLS handshake successful — certificate extracted")

	return &state, remoteIP, notes, nil
}

// buildRDPConnectionRequest constructs an X.224 Connection Request PDU
// with an embedded RDP Negotiation Request for TLS security.
func buildRDPConnectionRequest() []byte {
	negReq := []byte{
		rdpNegReq,  // type: RDP_NEG_REQ
		0x00,       // flags
		0x08, 0x00, // length: 8 (little-endian)
		0x03, 0x00, 0x00, 0x00, // requestedProtocols: PROTOCOL_SSL | PROTOCOL_HYBRID
	}

	x224Header := []byte{
		0x00,       // length indicator (filled below)
		x224TypeCR, // type: Connection Request
		0x00, 0x00, // destination reference
		0x00, 0x00, // source reference
		0x00, // class and options
	}

	cookie := []byte("Cookie: mstshash=peep\r\n")

	x224Payload := append(x224Header[1:], cookie...)
	x224Payload = append(x224Payload, negReq...)
	x224Header[0] = byte(len(x224Payload))

	x224Data := append([]byte{x224Header[0]}, x224Payload...)

	tpktLen := uint16(4 + len(x224Data))
	tpkt := []byte{
		tpktVersion,
		tpktReserved,
		byte(tpktLen >> 8),
		byte(tpktLen & 0xFF),
	}

	return append(tpkt, x224Data...)
}

// readRDPConnectionConfirm reads and parses the X.224 Connection Confirm PDU.
func readRDPConnectionConfirm(conn net.Conn) (uint32, error) {
	tpktHeader := make([]byte, 4)
	if _, err := io.ReadFull(conn, tpktHeader); err != nil {
		return 0, fmt.Errorf("failed to read TPKT header: %w", err)
	}

	if tpktHeader[0] != tpktVersion {
		return 0, fmt.Errorf("invalid TPKT version: %d (expected %d)", tpktHeader[0], tpktVersion)
	}

	tpktLen := int(binary.BigEndian.Uint16(tpktHeader[2:4]))
	if tpktLen < 4 || tpktLen > maxTPKTPacket {
		return 0, fmt.Errorf("invalid TPKT length: %d", tpktLen)
	}

	payload := make([]byte, tpktLen-4)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return 0, fmt.Errorf("failed to read X.224 payload: %w", err)
	}

	if len(payload) < 2 {
		return 0, fmt.Errorf("X.224 payload too short")
	}

	x224Type := payload[1] & 0xF0
	if x224Type != x224TypeCC {
		return 0, fmt.Errorf("unexpected X.224 PDU type: 0x%02X (expected Connection Confirm 0x%02X)", x224Type, x224TypeCC)
	}

	if len(payload) < 7+8 {
		return 0, fmt.Errorf("no RDP Negotiation Response in Connection Confirm — server may use legacy RDP security")
	}

	negResp := payload[len(payload)-8:]
	switch negResp[0] {
	case rdpNegResp:
		selectedProtocol := binary.LittleEndian.Uint32(negResp[4:8])
		return selectedProtocol, nil
	case rdpNegFailure:
		failureCode := binary.LittleEndian.Uint32(negResp[4:8])
		return 0, fmt.Errorf("RDP server rejected TLS negotiation (%s, code 0x%08X)", formatRDPFailureCode(failureCode), failureCode)
	default:
		return 0, fmt.Errorf("unexpected negotiation type: 0x%02X (expected 0x%02X)", negResp[0], rdpNegResp)
	}
}

func formatRDPFailureCode(code uint32) string {
	switch code {
	case 0x00000001:
		return "SSL_REQUIRED_BY_SERVER"
	case 0x00000002:
		return "SSL_NOT_ALLOWED_BY_SERVER"
	case 0x00000003:
		return "SSL_CERT_NOT_ON_SERVER"
	case 0x00000004:
		return "INCONSISTENT_FLAGS"
	case 0x00000005:
		return "HYBRID_REQUIRED_BY_SERVER"
	case 0x00000006:
		return "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER"
	default:
		return "UNKNOWN_RDP_FAILURE"
	}
}
