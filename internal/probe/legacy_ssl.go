package probe

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// VersionSSL20 represents the Netscape SSL 2.0 wire version identifier (0x0002).
const VersionSSL20 uint16 = 0x0002

const (
	ssl2MsgError       = 0x00
	ssl2MsgClientHello = 0x01
	ssl2MsgServerHello = 0x04
	ssl2CertTypeX509   = 0x01

	minSSLv2RecordLen      = 3
	minSSLv2ServerHelloLen = 11
	maxSSLv2RecordLen      = 32767
	maxSSLv2CipherSpecsLen = 384 // 128 3-byte cipher specs
	maxSSLv2CipherCount    = 128

	ssl3RecordAlert     = 0x15
	ssl3RecordHandshake = 0x16

	ssl3HSClientHello     = 0x01
	ssl3HSServerHello     = 0x02
	ssl3HSCertificate     = 0x0b
	ssl3HSServerHelloDone = 0x0e

	tlsEmptyRenegotiationInfoSCSV uint16 = 0x00FF

	maxSSLv3Records         = 16
	maxSSLv3RecordLen       = 18432
	maxSSLv3HandshakeBytes  = 65536
	maxSSLv3WarningAlerts   = 4
	maxSSLv3Certs           = 16
	maxSSLv3SingleCertBytes = 32768
	maxSSLv3OfferedSuites   = 256
)

// LegacySSLSuite describes an SSLv2 (24-bit) or SSLv3 (16-bit) cipher suite.
type LegacySSLSuite struct {
	ID      uint32
	Name    string
	Version string
}

// LegacySSLProbeResult holds the result of a pure-Go raw wire SSLv2 or SSLv3 probe.
// No deprecated SSLv2/SSLv3 encryption or MAC primitives are ever executed; probing
// stops cleanly after parsing the cleartext ServerHello (and Certificate chain).
type LegacySSLProbeResult struct {
	Supported         bool
	NegotiatedVersion uint16
	NegotiatedSuite   LegacySSLSuite
	AdvertisedSuites  []LegacySSLSuite
	PeerCertificates  []*x509.Certificate
}

var defaultSSLv2Suites = []LegacySSLSuite{
	{ID: 0x010080, Name: "SSL_CK_RC4_128_WITH_MD5", Version: "SSLv2"},
	{ID: 0x020080, Name: "SSL_CK_RC4_128_EXPORT40_WITH_MD5", Version: "SSLv2"},
	{ID: 0x030080, Name: "SSL_CK_RC2_128_CBC_WITH_MD5", Version: "SSLv2"},
	{ID: 0x040080, Name: "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5", Version: "SSLv2"},
	{ID: 0x050080, Name: "SSL_CK_IDEA_128_CBC_WITH_MD5", Version: "SSLv2"},
	{ID: 0x060040, Name: "SSL_CK_DES_64_CBC_WITH_MD5", Version: "SSLv2"},
	{ID: 0x0700C0, Name: "SSL_CK_DES_192_EDE3_CBC_WITH_MD5", Version: "SSLv2"},
}

var sslv2CipherNames = map[uint32]string{
	0x010080: "SSL_CK_RC4_128_WITH_MD5",
	0x020080: "SSL_CK_RC4_128_EXPORT40_WITH_MD5",
	0x030080: "SSL_CK_RC2_128_CBC_WITH_MD5",
	0x040080: "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5",
	0x050080: "SSL_CK_IDEA_128_CBC_WITH_MD5",
	0x060040: "SSL_CK_DES_64_CBC_WITH_MD5",
	0x0700C0: "SSL_CK_DES_192_EDE3_CBC_WITH_MD5",
	0x080080: "SSL_CK_RC4_64_WITH_MD5",
}

var defaultSSLv3SuiteIDs = []uint16{
	0xC00A, // TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
	0xC009, // TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA
	0xC008, // TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA
	0xC007, // TLS_ECDHE_ECDSA_WITH_RC4_128_SHA
	0xC014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
	0xC013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
	0xC012, // TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
	0xC011, // TLS_ECDHE_RSA_WITH_RC4_128_SHA
	0x0039, // TLS_DHE_RSA_WITH_AES_256_CBC_SHA
	0x0033, // TLS_DHE_RSA_WITH_AES_128_CBC_SHA
	0x0016, // TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA
	0x0015, // TLS_DHE_RSA_WITH_DES_CBC_SHA
	0x0014, // TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA
	0x0038, // TLS_DHE_DSS_WITH_AES_256_CBC_SHA
	0x0032, // TLS_DHE_DSS_WITH_AES_128_CBC_SHA
	0x0013, // TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA
	0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
	0x002F, // TLS_RSA_WITH_AES_128_CBC_SHA
	0x0084, // TLS_RSA_WITH_CAMELLIA_256_CBC_SHA
	0x0041, // TLS_RSA_WITH_CAMELLIA_128_CBC_SHA
	0x0096, // TLS_RSA_WITH_SEED_CBC_SHA
	0x000A, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
	0x0005, // TLS_RSA_WITH_RC4_128_SHA
	0x0004, // TLS_RSA_WITH_RC4_128_MD5
	0x0007, // TLS_RSA_WITH_IDEA_CBC_SHA
	0x0009, // TLS_RSA_WITH_DES_CBC_SHA
	0x0008, // TLS_RSA_EXPORT_WITH_DES40_CBC_SHA
	0x0006, // TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5
	0x0003, // TLS_RSA_EXPORT_WITH_RC4_40_MD5
	0x0002, // TLS_RSA_WITH_NULL_SHA
	0x0001, // TLS_RSA_WITH_NULL_MD5
}

var sslv3CipherNames = map[uint16]string{
	0x0001: "TLS_RSA_WITH_NULL_MD5",
	0x0002: "TLS_RSA_WITH_NULL_SHA",
	0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
	0x0004: "TLS_RSA_WITH_RC4_128_MD5",
	0x0005: "TLS_RSA_WITH_RC4_128_SHA",
	0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
	0x0007: "TLS_RSA_WITH_IDEA_CBC_SHA",
	0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
	0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
	0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
	0x000B: "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
	0x000C: "TLS_DH_DSS_WITH_DES_CBC_SHA",
	0x000D: "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA",
	0x000E: "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA",
	0x000F: "TLS_DH_RSA_WITH_DES_CBC_SHA",
	0x0010: "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA",
	0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
	0x0012: "TLS_DHE_DSS_WITH_DES_CBC_SHA",
	0x0013: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
	0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
	0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
	0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0x0017: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
	0x0018: "TLS_DH_anon_WITH_RC4_128_MD5",
	0x0019: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
	0x001A: "TLS_DH_anon_WITH_DES_CBC_SHA",
	0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
	0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
	0x0032: "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
	0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
	0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
	0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x0038: "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
	0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
	0x003A: "TLS_DH_anon_WITH_AES_256_CBC_SHA",
	0x0041: "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
	0x0044: "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA",
	0x0045: "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA",
	0x0084: "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
	0x0087: "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA",
	0x0088: "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA",
	0x0096: "TLS_RSA_WITH_SEED_CBC_SHA",
	0x0099: "TLS_DHE_DSS_WITH_SEED_CBC_SHA",
	0x009A: "TLS_DHE_RSA_WITH_SEED_CBC_SHA",
	0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
	0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
	0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
	0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
	0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
	0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
	0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
}

// LegacySSLv2CipherSuites returns a copy of the 7 standard Netscape SSL 2.0 cipher specs.
func LegacySSLv2CipherSuites() []LegacySSLSuite {
	out := make([]LegacySSLSuite, len(defaultSSLv2Suites))
	copy(out, defaultSSLv2Suites)
	return out
}

// LegacySSLv3CipherSuites returns a copy of the standard SSL 3.0 cipher suites probed by peep.
func LegacySSLv3CipherSuites() []LegacySSLSuite {
	out := make([]LegacySSLSuite, len(defaultSSLv3SuiteIDs))
	for i, id := range defaultSSLv3SuiteIDs {
		out[i] = LegacySSLSuite{
			ID:      uint32(id),
			Name:    SSLv3CipherName(id),
			Version: "SSLv3",
		}
	}
	return out
}

// SSLv2CipherName formats a 24-bit SSL 2.0 cipher spec ID into its canonical SSL_CK_* name.
func SSLv2CipherName(id uint32) string {
	masked := id & 0xFFFFFF
	if name, ok := sslv2CipherNames[masked]; ok {
		return name
	}
	return fmt.Sprintf("SSL2_CK_0x%06X", masked)
}

// SSLv3CipherName formats a 16-bit SSL 3.0 / IANA cipher suite ID into its canonical name.
func SSLv3CipherName(id uint16) string {
	if name, ok := sslv3CipherNames[id]; ok {
		return name
	}
	if std := tls.CipherSuiteName(id); !strings.HasPrefix(std, "0x") {
		return std
	}
	return fmt.Sprintf("0x%04X", id)
}

// ProbeSSLv2 sends an RFC 6176 / Netscape SSL 2.0 CLIENT-HELLO over any of peep's
// 11 supported transport/STARTTLS protocols, parses a cleartext SERVER-HELLO (if
// returned) to extract advertised cipher specs and the X.509 certificate, and closes
// the socket immediately without executing any SSLv2 cryptography.
func ProbeSSLv2(opts ProbeOptions) (*LegacySSLProbeResult, error) {
	res, _, _, err := probeSSLv2WithMeta(opts)
	return res, err
}

func probeSSLv2WithMeta(opts ProbeOptions) (*LegacySSLProbeResult, string, []string, error) {
	proto, target, sniHost, timeout, err := normalizeProbeTarget(opts)
	if err != nil {
		return &LegacySSLProbeResult{Supported: false}, "", nil, err
	}

	clientHello, err := buildSSLv2ClientHello()
	if err != nil {
		return &LegacySSLProbeResult{Supported: false}, "", nil, err
	}

	rawConn, streamConn, remoteIP, notes, err := openPreTLSStream(proto, target, sniHost, timeout)
	if err != nil {
		return &LegacySSLProbeResult{Supported: false}, remoteIP, notes, err
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	if err := writeAll(streamConn, clientHello); err != nil {
		if isPeerClosedOrResetError(err) {
			return &LegacySSLProbeResult{Supported: false}, remoteIP, notes, nil
		}
		return &LegacySSLProbeResult{Supported: false}, remoteIP, notes, err
	}

	res, parseErr := readSSLv2ServerHello(streamConn)
	return res, remoteIP, notes, parseErr
}

func buildSSLv2ClientHello() ([]byte, error) {
	var challenge [16]byte
	if _, err := io.ReadFull(rand.Reader, challenge[:]); err != nil {
		return nil, fmt.Errorf("crypto/rand failure building SSLv2 ClientHello: %w", err)
	}

	cipherSpecsLen := len(defaultSSLv2Suites) * 3
	msgLen := 9 + cipherSpecsLen + len(challenge)

	pkt := make([]byte, 2+msgLen)
	pkt[0] = 0x80 | byte((msgLen>>8)&0x7F)
	pkt[1] = byte(msgLen & 0xFF)
	pkt[2] = ssl2MsgClientHello
	binary.BigEndian.PutUint16(pkt[3:5], VersionSSL20)
	binary.BigEndian.PutUint16(pkt[5:7], uint16(cipherSpecsLen))
	binary.BigEndian.PutUint16(pkt[7:9], 0) // session_id_len = 0
	binary.BigEndian.PutUint16(pkt[9:11], uint16(len(challenge)))

	off := 11
	for _, s := range defaultSSLv2Suites {
		pkt[off] = byte((s.ID >> 16) & 0xFF)
		pkt[off+1] = byte((s.ID >> 8) & 0xFF)
		pkt[off+2] = byte(s.ID & 0xFF)
		off += 3
	}
	copy(pkt[off:], challenge[:])
	return pkt, nil
}

func readSSLv2ServerHello(r io.Reader) (*LegacySSLProbeResult, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) || isPeerClosedOrResetError(err) {
			return &LegacySSLProbeResult{Supported: false}, nil
		}
		return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("failed reading SSLv2 record header: %w", err)
	}

	// SSLv2 2-byte unpadded record headers MUST set MSB (0x80). A TLS alert (0x15),
	// TLS handshake (0x16), or 3-byte padded record header means SSLv2 was not negotiated.
	if (hdr[0] & 0x80) == 0 {
		return &LegacySSLProbeResult{Supported: false}, nil
	}

	recLen := ((int(hdr[0]) & 0x7F) << 8) | int(hdr[1])
	if recLen < minSSLv2RecordLen || recLen > maxSSLv2RecordLen {
		return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("invalid SSLv2 record length: %d", recLen)
	}

	rec := make([]byte, recLen)
	if _, err := io.ReadFull(r, rec); err != nil {
		return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("truncated SSLv2 record payload: %w", err)
	}

	if rec[0] == ssl2MsgError {
		return &LegacySSLProbeResult{Supported: false}, nil
	}

	if len(rec) < minSSLv2ServerHelloLen {
		return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("SSLv2 record too short for ServerHello: %d bytes", len(rec))
	}
	if rec[0] != ssl2MsgServerHello {
		return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("unexpected SSLv2 message type: 0x%02X", rec[0])
	}

	serverVer := binary.BigEndian.Uint16(rec[3:5])
	if serverVer != VersionSSL20 {
		return &LegacySSLProbeResult{Supported: false}, nil
	}

	certLen := int(binary.BigEndian.Uint16(rec[5:7]))
	cipherLen := int(binary.BigEndian.Uint16(rec[7:9]))
	connIDLen := int(binary.BigEndian.Uint16(rec[9:11]))

	if certLen < 0 || certLen > maxSSLv2RecordLen ||
		cipherLen < 3 || cipherLen > maxSSLv2CipherSpecsLen || cipherLen%3 != 0 ||
		connIDLen < 0 || connIDLen > maxSSLv2RecordLen ||
		minSSLv2ServerHelloLen+certLen+cipherLen+connIDLen > len(rec) {
		return &LegacySSLProbeResult{Supported: false}, fmt.Errorf(
			"malformed SSLv2 ServerHello bounds (cert=%d cipher=%d connID=%d rec=%d)",
			certLen, cipherLen, connIDLen, len(rec),
		)
	}

	res := &LegacySSLProbeResult{
		Supported:         true,
		NegotiatedVersion: VersionSSL20,
	}

	if certLen > 0 && rec[2] == ssl2CertTypeX509 {
		certBytes := rec[minSSLv2ServerHelloLen : minSSLv2ServerHelloLen+certLen]
		if cert, err := x509.ParseCertificate(certBytes); err == nil {
			res.PeerCertificates = []*x509.Certificate{cert}
		}
	}

	cipherBytes := rec[minSSLv2ServerHelloLen+certLen : minSSLv2ServerHelloLen+certLen+cipherLen]
	seen := make(map[uint32]struct{}, len(cipherBytes)/3)
	for i := 0; i+3 <= len(cipherBytes) && len(res.AdvertisedSuites) < maxSSLv2CipherCount; i += 3 {
		id := (uint32(cipherBytes[i]) << 16) | (uint32(cipherBytes[i+1]) << 8) | uint32(cipherBytes[i+2])
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		res.AdvertisedSuites = append(res.AdvertisedSuites, LegacySSLSuite{
			ID:      id,
			Name:    SSLv2CipherName(id),
			Version: "SSLv2",
		})
	}
	if len(res.AdvertisedSuites) > 0 {
		res.NegotiatedSuite = res.AdvertisedSuites[0]
	}

	return res, nil
}

// ProbeSSLv3 sends an RFC 6101 SSL 3.0 ClientHello over any of peep's 11 supported
// transport/STARTTLS protocols, validates that the peer genuinely negotiated version
// 0x0300 (never false-positiving on TLS 1.0+), optionally extracts the cleartext
// Certificate chain when wantCerts is true, and closes the socket immediately without
// executing any SSLv3 key exchange or encryption.
func ProbeSSLv3(opts ProbeOptions, suiteIDs []uint16, wantCerts bool) (*LegacySSLProbeResult, error) {
	res, _, _, err := probeSSLv3WithMeta(opts, suiteIDs, wantCerts)
	return res, err
}

func probeSSLv3WithMeta(opts ProbeOptions, suiteIDs []uint16, wantCerts bool) (*LegacySSLProbeResult, string, []string, error) {
	proto, target, sniHost, timeout, err := normalizeProbeTarget(opts)
	if err != nil {
		return &LegacySSLProbeResult{Supported: false}, "", nil, err
	}

	offeredSuites := selectSSLv3OfferedSuites(suiteIDs)
	clientHello, err := buildSSLv3ClientHello(offeredSuites)
	if err != nil {
		return &LegacySSLProbeResult{Supported: false}, "", nil, err
	}

	rawConn, streamConn, remoteIP, notes, err := openPreTLSStream(proto, target, sniHost, timeout)
	if err != nil {
		return &LegacySSLProbeResult{Supported: false}, remoteIP, notes, err
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	if err := writeAll(streamConn, clientHello); err != nil {
		if isPeerClosedOrResetError(err) {
			return &LegacySSLProbeResult{Supported: false}, remoteIP, notes, nil
		}
		return &LegacySSLProbeResult{Supported: false}, remoteIP, notes, err
	}

	res, parseErr := readSSLv3ServerHandshake(streamConn, offeredSuites, wantCerts)
	return res, remoteIP, notes, parseErr
}

func selectSSLv3OfferedSuites(suiteIDs []uint16) []uint16 {
	var out []uint16
	seen := make(map[uint16]struct{})

	src := suiteIDs
	if len(src) == 0 {
		src = defaultSSLv3SuiteIDs
	}

	for _, id := range src {
		if id == tlsEmptyRenegotiationInfoSCSV {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
		if len(out) >= maxSSLv3OfferedSuites {
			break
		}
	}
	return out
}

func buildSSLv3ClientHello(offeredSuites []uint16) ([]byte, error) {
	if len(offeredSuites) == 0 {
		return nil, errors.New("no SSLv3 cipher suites specified")
	}

	var random [32]byte
	if _, err := io.ReadFull(rand.Reader, random[:]); err != nil {
		return nil, fmt.Errorf("crypto/rand failure building SSLv3 ClientHello: %w", err)
	}

	wireSuites := make([]uint16, 0, len(offeredSuites)+1)
	wireSuites = append(wireSuites, offeredSuites...)
	if len(offeredSuites) > 1 {
		wireSuites = append(wireSuites, tlsEmptyRenegotiationInfoSCSV)
	}

	cipherBytesLen := len(wireSuites) * 2
	// Handshake body: version(2) + random(32) + sid_len(1) + cipher_len(2) + ciphers + comp_len(1) + comp(1)
	hsBodyLen := 2 + 32 + 1 + 2 + cipherBytesLen + 1 + 1
	hsTotalLen := 4 + hsBodyLen

	pkt := make([]byte, 5+hsTotalLen)
	// SSLv3 record layer header
	pkt[0] = ssl3RecordHandshake
	pkt[1] = 0x03
	pkt[2] = 0x00
	binary.BigEndian.PutUint16(pkt[3:5], uint16(hsTotalLen))

	// Handshake header
	pkt[5] = ssl3HSClientHello
	pkt[6] = byte((hsBodyLen >> 16) & 0xFF)
	pkt[7] = byte((hsBodyLen >> 8) & 0xFF)
	pkt[8] = byte(hsBodyLen & 0xFF)

	// ClientHello body (zero extensions per RFC 6101)
	pkt[9] = 0x03
	pkt[10] = 0x00
	copy(pkt[11:43], random[:])
	pkt[43] = 0x00 // session_id_len = 0
	binary.BigEndian.PutUint16(pkt[44:46], uint16(cipherBytesLen))

	off := 46
	for _, id := range wireSuites {
		binary.BigEndian.PutUint16(pkt[off:off+2], id)
		off += 2
	}
	pkt[off] = 0x01   // compression_methods_len = 1
	pkt[off+1] = 0x00 // null compression
	return pkt, nil
}

func readSSLv3ServerHandshake(r io.Reader, offeredSuites []uint16, wantCerts bool) (*LegacySSLProbeResult, error) {
	var hsBuf []byte
	totalHSBytes := 0
	warningAlerts := 0
	gotServerHello := false
	res := &LegacySSLProbeResult{Supported: false}

	for recIdx := 0; recIdx < maxSSLv3Records; recIdx++ {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if recIdx == 0 && (errors.Is(err, io.EOF) || isPeerClosedOrResetError(err)) {
				return &LegacySSLProbeResult{Supported: false}, nil
			}
			return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("failed reading SSLv3 record header: %w", err)
		}

		recType := hdr[0]
		recMajor := hdr[1]
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))

		if (recType != ssl3RecordAlert && recType != ssl3RecordHandshake) || recMajor != 0x03 {
			return &LegacySSLProbeResult{Supported: false}, nil
		}
		if recLen <= 0 || recLen > maxSSLv3RecordLen {
			return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("invalid SSLv3 record length: %d", recLen)
		}
		if recType == ssl3RecordHandshake && totalHSBytes+recLen > maxSSLv3HandshakeBytes {
			return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("SSLv3 handshake stream exceeded %d-byte limit", maxSSLv3HandshakeBytes)
		}

		payload := make([]byte, recLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("truncated SSLv3 record payload: %w", err)
		}

		if recType == ssl3RecordAlert {
			if len(payload) < 2 {
				return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("truncated SSLv3 alert record (%d byte)", len(payload))
			}
			for i := 0; i+1 < len(payload); i += 2 {
				level := payload[i]
				desc := payload[i+1]
				if level == 2 || desc == 0 {
					return &LegacySSLProbeResult{Supported: false}, nil
				}
				warningAlerts++
				if warningAlerts > maxSSLv3WarningAlerts {
					return &LegacySSLProbeResult{Supported: false}, nil
				}
			}
			continue
		}

		totalHSBytes += len(payload)
		hsBuf = append(hsBuf, payload...)

		for len(hsBuf) >= 4 {
			hsType := hsBuf[0]
			hsLen := (int(hsBuf[1]) << 16) | (int(hsBuf[2]) << 8) | int(hsBuf[3])
			if hsLen < 0 || hsLen > maxSSLv3HandshakeBytes-4 {
				return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("SSLv3 handshake message length %d exceeds %d-byte limit", hsLen, maxSSLv3HandshakeBytes-4)
			}
			if len(hsBuf) < 4+hsLen {
				break
			}

			body := hsBuf[4 : 4+hsLen]
			hsBuf = hsBuf[4+hsLen:]

			if !gotServerHello {
				if hsType != ssl3HSServerHello {
					return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("unexpected initial SSLv3 handshake message type: 0x%02X", hsType)
				}
				if len(body) < 38 {
					return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("truncated SSLv3 ServerHello (%d bytes)", len(body))
				}

				serverVer := binary.BigEndian.Uint16(body[0:2])
				if serverVer != tls.VersionSSL30 {
					return &LegacySSLProbeResult{Supported: false}, nil
				}

				sidLen := int(body[34])
				if sidLen > 32 || 35+sidLen+3 > len(body) {
					return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("invalid SSLv3 ServerHello session_id length: %d", sidLen)
				}

				cipherID := binary.BigEndian.Uint16(body[35+sidLen : 35+sidLen+2])
				if !isOfferedSSLv3Suite(cipherID, offeredSuites) {
					return &LegacySSLProbeResult{Supported: false}, nil
				}

				suite := LegacySSLSuite{
					ID:      uint32(cipherID),
					Name:    SSLv3CipherName(cipherID),
					Version: "SSLv3",
				}
				gotServerHello = true
				res = &LegacySSLProbeResult{
					Supported:         true,
					NegotiatedVersion: tls.VersionSSL30,
					NegotiatedSuite:   suite,
					AdvertisedSuites:  []LegacySSLSuite{suite},
				}
				if !wantCerts {
					return res, nil
				}
				continue
			}

			switch hsType {
			case ssl3HSCertificate:
				certs, certErr := parseSSLv3Certificates(body)
				if certErr != nil {
					return &LegacySSLProbeResult{Supported: false}, certErr
				}
				res.PeerCertificates = certs
				return res, nil
			case ssl3HSServerHelloDone:
				return res, nil
			}
		}
	}

	return &LegacySSLProbeResult{Supported: false}, fmt.Errorf("SSLv3 handshake exceeded %d-record safety limit", maxSSLv3Records)
}

func parseSSLv3Certificates(body []byte) ([]*x509.Certificate, error) {
	if len(body) < 3 {
		return nil, fmt.Errorf("truncated SSLv3 Certificate message (%d bytes)", len(body))
	}
	listLen := (int(body[0]) << 16) | (int(body[1]) << 8) | int(body[2])
	if listLen < 0 || 3+listLen > len(body) {
		return nil, fmt.Errorf("SSLv3 Certificate list length %d exceeds message body (%d bytes)", listLen, len(body)-3)
	}

	certList := body[3 : 3+listLen]
	var certs []*x509.Certificate
	for entries := 0; len(certList) > 0 && entries < maxSSLv3Certs; entries++ {
		if len(certList) < 3 {
			return nil, errors.New("truncated SSLv3 Certificate entry length")
		}
		certLen := (int(certList[0]) << 16) | (int(certList[1]) << 8) | int(certList[2])
		if certLen <= 0 || certLen > maxSSLv3SingleCertBytes || 3+certLen > len(certList) {
			return nil, fmt.Errorf("invalid SSLv3 DER certificate length: %d", certLen)
		}
		der := certList[3 : 3+certLen]
		certList = certList[3+certLen:]

		if parsed, err := x509.ParseCertificate(der); err == nil {
			certs = append(certs, parsed)
		}
	}
	return certs, nil
}

func isOfferedSSLv3Suite(cipherID uint16, offered []uint16) bool {
	if cipherID == tlsEmptyRenegotiationInfoSCSV {
		return false
	}
	for _, id := range offered {
		if id == cipherID {
			return true
		}
	}
	return false
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func isPeerClosedOrResetError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "connection reset by peer") ||
		strings.Contains(lower, "broken pipe") ||
		strings.Contains(lower, "forcibly closed by the remote host")
}

func isLegacySSLVersionFallbackTrigger(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || isDialOrTimeoutError(err) {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, pat := range []string{
		"protocol version",
		"unsupported sslv2",
		"no mutually supported protocol",
		"handshake failure",
		"insufficient security",
	} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}
