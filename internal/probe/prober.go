package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// maxControlResponseBytes caps total pre-TLS plaintext banner/negotiation bytes
	// read from an untrusted remote socket to prevent memory-exhaustion DoS.
	maxControlResponseBytes = 64 * 1024
	// maxControlLineBytes caps any single pre-TLS text line.
	maxControlLineBytes = 8 * 1024
	// maxControlLines caps multi-line banner/capability continuations.
	maxControlLines = 256
	// maxMySQLHandshakeBytes caps the MySQL Initial Handshake packet payload.
	maxMySQLHandshakeBytes = 16 * 1024
	// maxAcceptableCAs caps decoded mTLS CertificateRequest CA Distinguished Names.
	maxAcceptableCAs = 16
)

// ProbeResult is the raw result from probing a target.
type ProbeResult struct {
	ConnState           *tls.ConnectionState
	LegacyCipherName    string
	Host                string
	Port                string
	IP                  string
	SNI                 string
	Protocol            string   // Human-readable: "HTTPS", "SMTP/STARTTLS", "RDP", etc.
	ProbeType           string   // "tls", "smtp", "rdp", "ldap", etc.
	ProbeNotes          []string // Any interesting observations during probing
	ClientCertRequested bool     // True if peer sent TLS CertificateRequest
	ClientCertRequired  bool     // True if peer aborted handshake after empty client cert
	AcceptableCAs       []string // Up to 16 decoded AcceptableCAs Subject DNs
	ClientAuthAlert     string   // Post-CertificateRequest TLS alert string if required
}

// ProbeOptions configures the probe behavior.
type ProbeOptions struct {
	Host      string
	Port      string
	SNI       string // Optional TLS SNI / protocol virtual-host override (defaults to Host)
	Timeout   time.Duration
	Proto     string      // Force protocol: "", "tls", "smtp", "rdp", "ldap", etc.
	TLSConfig *tls.Config // Optional custom TLS configuration (e.g., for version/cipher probing)
}

// tlsCapture passively records server certificates and mTLS CertificateRequest
// metadata during a TLS handshake so server certs are still recoverable even if
// the server aborts post-CertificateRequest due to mandatory client auth.
type tlsCapture struct {
	mu            sync.Mutex
	certs         []*x509.Certificate
	requested     bool
	required      bool
	acceptableCAs []string
	alertErr      string
	partialState  tls.ConnectionState
	hasPartial    bool
}

func newCapturedTLSConfig(base *tls.Config, hostname string) (*tls.Config, *tlsCapture) {
	cap := &tlsCapture{}
	cfg := buildTLSConfig(base, hostname)

	prevVerify := cfg.VerifyPeerCertificate
	cfg.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		var parsed []*x509.Certificate
		for _, raw := range rawCerts {
			if c, err := x509.ParseCertificate(raw); err == nil {
				parsed = append(parsed, c)
			}
		}
		if len(parsed) > 0 {
			cap.mu.Lock()
			cap.certs = parsed
			cap.mu.Unlock()
		}
		if prevVerify != nil {
			return prevVerify(rawCerts, verifiedChains)
		}
		return nil
	}

	if cfg.GetClientCertificate == nil {
		cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			var cas []string
			if cri != nil {
				limit := len(cri.AcceptableCAs)
				if limit > maxAcceptableCAs {
					limit = maxAcceptableCAs
				}
				for i := 0; i < limit; i++ {
					var rdnSeq pkix.RDNSequence
					if _, err := asn1.Unmarshal(cri.AcceptableCAs[i], &rdnSeq); err == nil {
						dn := strings.TrimSpace(rdnSeq.String())
						if dn != "" {
							cas = append(cas, dn)
						}
					}
				}
			}
			cap.mu.Lock()
			cap.requested = true
			cap.acceptableCAs = cas
			cap.mu.Unlock()
			return &tls.Certificate{}, nil
		}
	}

	return cfg, cap
}

func (c *tlsCapture) isRequested() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requested
}

func (c *tlsCapture) markRequired(alert string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.required = true
	c.alertErr = alert
}

func (c *tlsCapture) recordPartialState(st tls.ConnectionState) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.partialState = st
	c.hasPartial = true
	if len(st.PeerCertificates) > 0 && len(c.certs) == 0 {
		c.certs = st.PeerCertificates
	}
}

func (c *tlsCapture) snapshot() (certs []*x509.Certificate, req, required bool, cas []string, alert string, partial tls.ConnectionState, hasPartial bool) {
	if c == nil {
		return nil, false, false, nil, "", tls.ConnectionState{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	certsCopy := append([]*x509.Certificate(nil), c.certs...)
	casCopy := append([]string(nil), c.acceptableCAs...)
	return certsCopy, c.requested, c.required, casCopy, c.alertErr, c.partialState, c.hasPartial
}

func peekMTLSAlert(rawConn net.Conn, tlsConn *tls.Conn, timeout time.Duration, cap *tlsCapture) {
	if cap == nil || !cap.isRequested() || tlsConn.ConnectionState().Version != tls.VersionTLS13 {
		return
	}
	peekWindow := 500 * time.Millisecond
	if timeout > 0 && timeout < peekWindow {
		peekWindow = timeout
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(peekWindow))
	var one [1]byte
	_, readErr := tlsConn.Read(one[:])
	if readErr != nil && isMTLSAlertError(readErr) {
		cap.markRequired(readErr.Error())
	}
}

// peekMTLSAlertWithQuit detects TLS 1.3 post-handshake mandatory-mTLS alerts on
// STARTTLS protocols that send a graceful logout/QUIT command. Peeking with a
// short read before writing quitCmd prevents Windows Winsock from emitting a
// TCP RST (WSAECONNRESET) and purging an unread certificate_required alert when
// a mandatory-mTLS peer has already sent the alert and closed its socket.
func peekMTLSAlertWithQuit(rawConn net.Conn, tlsConn *tls.Conn, timeout time.Duration, cap *tlsCapture, quitCmd string) {
	if cap == nil || !cap.isRequested() || tlsConn.ConnectionState().Version != tls.VersionTLS13 {
		if quitCmd != "" {
			_, _ = io.WriteString(tlsConn, quitCmd)
		}
		return
	}

	totalWindow := 500 * time.Millisecond
	if timeout > 0 && timeout < totalWindow {
		totalWindow = timeout
	}
	preQuitWindow := 40 * time.Millisecond
	if preQuitWindow > totalWindow {
		preQuitWindow = totalWindow
	}

	// Phase 1: pre-QUIT read peek so mandatory-mTLS alerts are consumed before any write.
	_ = rawConn.SetReadDeadline(time.Now().Add(preQuitWindow))
	var one [1]byte
	_, readErr := tlsConn.Read(one[:])
	if readErr != nil && isMTLSAlertError(readErr) {
		cap.markRequired(readErr.Error())
		return
	}
	if readErr == nil {
		return
	}
	var ne net.Error
	if !errors.As(readErr, &ne) || !ne.Timeout() {
		return
	}

	// Phase 2: Phase 1 timed out (optional-mTLS server awaiting QUIT, or >40ms RTT link).
	if quitCmd != "" {
		_, _ = io.WriteString(tlsConn, quitCmd)
	}
	remWindow := totalWindow - preQuitWindow
	if remWindow <= 0 {
		return
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(remWindow))
	_, readErr = tlsConn.Read(one[:])
	if readErr != nil && isMTLSAlertError(readErr) {
		cap.markRequired(readErr.Error())
	}
}

func isMTLSAlertError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	if errors.Is(err, io.EOF) {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, pat := range []string{
		"certificate required",
		"bad certificate",
		"unknown certificate",
		"certificate unknown",
		"access denied",
		"handshake failure",
		"decrypt error",
		"alert",
		"remote error: tls:",
	} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

func isDialOrTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	lower := strings.ToLower(err.Error())
	for _, pat := range []string{
		"connection refused",
		"no such host",
		"network is unreachable",
		"no route to host",
		"i/o timeout",
		"operation not permitted",
	} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// CleanHostForSNI returns an RFC 6066 Section 3 compliant TLS ServerName:
//   - Literal IPv4 and IPv6 addresses (including bracketed or zoned IPv6 like
//     "fe80::1%en0") MUST NOT be sent in SNI and return "".
//   - Trailing FQDN dots ("example.com.") are stripped.
func CleanHostForSNI(hostname string) string {
	trimmed := strings.TrimSpace(hostname)
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	trimmed = strings.TrimSuffix(trimmed, ".")
	if trimmed == "" {
		return ""
	}
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return ""
	}
	if net.ParseIP(trimmed) != nil {
		return ""
	}
	return trimmed
}

// buildTLSConfig clones custom (if provided) or creates a default TLS config
// with InsecureSkipVerify enabled and an RFC 6066 compliant ServerName.
func buildTLSConfig(custom *tls.Config, hostname string) *tls.Config {
	sni := CleanHostForSNI(hostname)
	if custom != nil {
		cfg := custom.Clone()
		cfg.InsecureSkipVerify = true
		if cfg.ServerName != "" {
			cfg.ServerName = CleanHostForSNI(cfg.ServerName)
		} else {
			cfg.ServerName = sni
		}
		return cfg
	}
	return &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         sni,
	}
}

// bufferedConn preserves any bytes already buffered in a bufio.Reader (or extra slice)
// when upgrading an existing net.Conn to TLS.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func wrapBufferedConn(conn net.Conn, reader *bufio.Reader) net.Conn {
	if reader == nil || reader.Buffered() == 0 {
		return conn
	}
	return &bufferedConn{
		Conn: conn,
		r:    io.MultiReader(reader, conn),
	}
}

func wrapPrefixedConn(conn net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return conn
	}
	return &bufferedConn{
		Conn: conn,
		r:    io.MultiReader(bytes.NewReader(prefix), conn),
	}
}

// peerIPFromConn extracts the connected remote IP string from an active net.Conn.
func peerIPFromConn(conn net.Conn) string {
	if conn == nil || conn.RemoteAddr() == nil {
		return ""
	}
	if tcpAddr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && tcpAddr.IP != nil {
		return tcpAddr.IP.String()
	}
	if host, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil && host != "" {
		return host
	}
	return ""
}

// readBoundedLine reads a single '\n'-terminated line up to maxBytes without
// allowing unbounded memory growth when a remote peer omits '\n'.
func readBoundedLine(reader *bufio.Reader, maxBytes int) (string, error) {
	if maxBytes <= 0 {
		maxBytes = maxControlLineBytes
	}
	var buf bytes.Buffer
	for {
		frag, err := reader.ReadSlice('\n')
		if buf.Len()+len(frag) > maxBytes {
			return "", fmt.Errorf("server response line exceeded %d-byte safety limit", maxBytes)
		}
		buf.Write(frag)
		if err == nil {
			return buf.String(), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf.String(), err
	}
}

func isThreeDigits(s string) bool {
	return len(s) == 3 &&
		s[0] >= '0' && s[0] <= '9' &&
		s[1] >= '0' && s[1] <= '9' &&
		s[2] >= '0' && s[2] <= '9'
}

// readMultiLineNumericResponse reads a single- or multi-line 3-digit status response
// per RFC 5321 (SMTP) and RFC 959 Section 4.2 (FTP) with strict line/total memory caps.
// Multi-line replies starting with "XYZ-" allow arbitrary intermediate lines (including
// blank or space-indented lines) and terminate strictly on "XYZ " (or bare "XYZ").
func readMultiLineNumericResponse(reader *bufio.Reader) (string, error) {
	var response strings.Builder
	var expectedCode string
	totalBytes := 0

	for lineNum := 0; lineNum < maxControlLines; lineNum++ {
		line, err := readBoundedLine(reader, maxControlLineBytes)
		if len(line) > 0 {
			totalBytes += len(line)
			if totalBytes > maxControlResponseBytes {
				return response.String(), fmt.Errorf("server banner/response exceeded %d-byte safety limit", maxControlResponseBytes)
			}
			response.WriteString(line)
		}
		if err != nil {
			return response.String(), err
		}

		trimmed := strings.TrimRight(line, "\r\n")
		if expectedCode == "" {
			if len(trimmed) == 3 && isThreeDigits(trimmed) {
				break
			}
			if len(trimmed) >= 4 && isThreeDigits(trimmed[:3]) {
				if trimmed[3] == ' ' {
					break
				}
				if trimmed[3] == '-' {
					expectedCode = trimmed[:3]
					continue
				}
			}
			// Non-standard single-line response; return so caller can inspect/report it.
			break
		}

		// Inside a multi-line reply: only terminate on matching 3-digit code + space (or bare 3-digit code).
		if trimmed == expectedCode || (len(trimmed) >= 4 && trimmed[:3] == expectedCode && trimmed[3] == ' ') {
			break
		}
	}

	if expectedCode != "" && response.Len() > 0 {
		// Verify loop didn't exhaust maxControlLines without closing line
		lines := strings.Split(strings.TrimRight(response.String(), "\r\n"), "\n")
		last := strings.TrimRight(lines[len(lines)-1], "\r")
		if last != expectedCode && !(len(last) >= 4 && last[:3] == expectedCode && last[3] == ' ') {
			return response.String(), fmt.Errorf("multi-line response exceeded %d lines without closing %s status", maxControlLines, expectedCode)
		}
	}

	return response.String(), nil
}

// portProtocolMap maps well-known ports to their protocol strategies.
var portProtocolMap = map[string]string{
	"443":  "tls",
	"8443": "tls",
	"587":  "smtp",
	"25":   "smtp",
	"465":  "tls",  // SMTPS (implicit TLS)
	"636":  "tls",  // LDAPS (implicit TLS)
	"389":  "ldap", // LDAP STARTTLS
	"3389": "rdp",
	"993":  "tls",      // IMAPS (implicit TLS)
	"995":  "tls",      // POP3S (implicit TLS)
	"5986": "tls",      // WinRM HTTPS
	"853":  "tls",      // DNS over TLS
	"21":   "ftp",      // FTP STARTTLS (AUTH TLS)
	"990":  "tls",      // FTPS (implicit TLS)
	"110":  "pop3",     // POP3 STLS
	"143":  "imap",     // IMAP STARTTLS
	"1433": "mssql",    // Microsoft SQL Server
	"3306": "mysql",    // MySQL
	"5432": "postgres", // PostgreSQL
	"5222": "xmpp",     // XMPP STARTTLS
}

// protocolNames maps probe types to human-readable names.
var protocolNames = map[string]string{
	"tls":      "Direct TLS",
	"smtp":     "SMTP/STARTTLS",
	"rdp":      "RDP (X.224 → TLS)",
	"ldap":     "LDAP/STARTTLS",
	"ftp":      "FTP/STARTTLS (AUTH TLS)",
	"pop3":     "POP3/STLS",
	"imap":     "IMAP/STARTTLS",
	"mssql":    "MSSQL/TDS-TLS",
	"mysql":    "MySQL/SSL",
	"postgres": "PostgreSQL/SSL",
	"xmpp":     "XMPP/STARTTLS",
}

func normalizeProbeTarget(opts ProbeOptions) (proto, target, sniHost string, timeout time.Duration, err error) {
	timeout = opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	proto = strings.ToLower(strings.TrimSpace(opts.Proto))
	if proto == "" {
		proto = detectProtocol(opts.Port)
	} else if _, ok := protocolNames[proto]; !ok {
		return "", "", "", 0, fmt.Errorf("unsupported protocol %q", opts.Proto)
	}

	dialHost := cleanDialHost(opts.Host)
	target = net.JoinHostPort(dialHost, opts.Port)
	sniHost = dialHost
	if strings.TrimSpace(opts.SNI) != "" {
		sniHost = strings.TrimSpace(opts.SNI)
	}
	return proto, target, sniHost, timeout, nil
}

// Probe connects to the target and extracts TLS information using the
// appropriate protocol strategy. It auto-detects the protocol based on port
// unless overridden via ProbeOptions.Proto.
func Probe(opts ProbeOptions) (*ProbeResult, error) {
	proto, target, sniHost, timeout, err := normalizeProbeTarget(opts)
	if err != nil {
		return nil, err
	}

	protocolName := protocolNames[proto]
	if protocolName == "" {
		protocolName = "Direct TLS"
	}

	capturedCfg, cap := newCapturedTLSConfig(opts.TLSConfig, sniHost)
	offerALPN := opts.TLSConfig == nil && proto == "tls" && !isNonHTTPImplicitTLSPort(opts.Port)

	state, remoteIP, notes, err := runProtocolProbeWithCapture(proto, target, sniHost, timeout, capturedCfg, offerALPN, cap)
	capturedCerts, certReq, certRequired, acceptableCAs, alertErr, partialState, hasPartial := cap.snapshot()

	if err != nil && certReq {
		certRequired = true
		if alertErr == "" {
			alertErr = err.Error()
		}
		if len(capturedCerts) > 0 {
			recovered := partialState
			if !hasPartial {
				recovered = tls.ConnectionState{}
			}
			recovered.PeerCertificates = capturedCerts
			state = &recovered
			notes = append(notes, "Server aborted handshake after requesting client certificate (mandatory mTLS); server certificate chain recovered")
			err = nil
		} else {
			err = fmt.Errorf("server requires a client certificate for mutual TLS (mTLS) and aborted handshake before presenting server certificates: %w", err)
		}
	}

	if err != nil && opts.TLSConfig == nil && !certReq && isLegacySSLVersionFallbackTrigger(err) {
		var legacyRes *LegacySSLProbeResult
		var fbIP string
		var fbNotes []string
		verLabel := "SSLv3"

		if ssl3Res, ip3, notes3, err3 := probeSSLv3WithMeta(opts, nil, true); err3 == nil && ssl3Res != nil && ssl3Res.Supported && len(ssl3Res.PeerCertificates) > 0 {
			legacyRes = ssl3Res
			fbIP = ip3
			fbNotes = notes3
		} else if ssl2Res, ip2, notes2, err2 := probeSSLv2WithMeta(opts); err2 == nil && ssl2Res != nil && ssl2Res.Supported && len(ssl2Res.PeerCertificates) > 0 {
			legacyRes = ssl2Res
			fbIP = ip2
			fbNotes = notes2
			verLabel = "SSLv2"
		}

		if legacyRes != nil {
			if fbIP == "" {
				fbIP = remoteIP
			}
			if fbIP == "" {
				fbIP = resolveIPWithTimeout(opts.Host, timeout)
			}
			var cipherID16 uint16
			if legacyRes.NegotiatedSuite.ID <= math.MaxUint16 {
				cipherID16 = uint16(legacyRes.NegotiatedSuite.ID)
			}
			fbNotes = append(fbNotes, fmt.Sprintf("Standard TLS handshake rejected; extracted server certificate chain via legacy %s cleartext handshake probe", verLabel))
			return &ProbeResult{
				ConnState: &tls.ConnectionState{
					Version:          legacyRes.NegotiatedVersion,
					CipherSuite:      cipherID16,
					PeerCertificates: legacyRes.PeerCertificates,
				},
				LegacyCipherName: legacyRes.NegotiatedSuite.Name,
				Host:             opts.Host,
				Port:             opts.Port,
				IP:               fbIP,
				SNI:              CleanHostForSNI(sniHost),
				Protocol:         protocolName,
				ProbeType:        proto,
				ProbeNotes:       fbNotes,
			}, nil
		}
	}

	if err != nil {
		return nil, fmt.Errorf("probe failed for %s (%s): %w", target, protocolName, err)
	}

	if remoteIP == "" {
		remoteIP = resolveIPWithTimeout(opts.Host, timeout)
	}

	return &ProbeResult{
		ConnState:           state,
		Host:                opts.Host,
		Port:                opts.Port,
		IP:                  remoteIP,
		SNI:                 CleanHostForSNI(sniHost),
		Protocol:            protocolName,
		ProbeType:           proto,
		ProbeNotes:          notes,
		ClientCertRequested: certReq,
		ClientCertRequired:  certRequired,
		AcceptableCAs:       acceptableCAs,
		ClientAuthAlert:     alertErr,
	}, nil
}

// TestHandshake performs a protocol-aware TLS handshake using opts.TLSConfig
// (without redundant DNS lookups) and returns nil if the server negotiated it.
func TestHandshake(opts ProbeOptions) error {
	proto, target, sniHost, timeout, err := normalizeProbeTarget(opts)
	if err != nil {
		return err
	}

	_, _, _, err = runProtocolProbeWithCapture(proto, target, sniHost, timeout, opts.TLSConfig, false, nil)
	return err
}

// openPreTLSStream dials target and completes any protocol-specific plaintext
// upgrade (STARTTLS, X.224, TDS 0x12 PreLogin, MySQL SSLRequest, Postgres SSLRequest,
// LDAP ExtendedRequest, or XMPP <starttls/>), returning both the underlying TCP
// rawConn (for deadline/Close management) and the upgraded streamConn ready for
// TLS/SSL handshake bytes. On error, rawConn is guaranteed to be closed.
func openPreTLSStream(proto, target, hostname string, timeout time.Duration) (rawConn net.Conn, streamConn net.Conn, remoteIP string, notes []string, err error) {
	switch proto {
	case "smtp":
		return openSMTPStartTLSStream(target, timeout)
	case "rdp":
		return openRDPTLSStream(target, timeout)
	case "ldap":
		return openLDAPStartTLSStream(target, timeout)
	case "ftp":
		return openFTPStartTLSStream(target, timeout)
	case "pop3":
		return openPOP3StartTLSStream(target, timeout)
	case "imap":
		return openIMAPStartTLSStream(target, timeout)
	case "mssql":
		raw, tds, ip, n, e := openMSSQLTLSStream(target, timeout)
		if e != nil {
			return nil, nil, ip, n, e
		}
		return raw, tds, ip, n, nil
	case "mysql":
		return openMySQLSSLStream(target, timeout)
	case "postgres":
		return openPostgresSSLStream(target, timeout)
	case "xmpp":
		return openXMPPStartTLSStream(target, hostname, timeout)
	default:
		return openDirectTLSStream(target, timeout)
	}
}

func runProtocolProbeWithCapture(proto, target, host string, timeout time.Duration, tlsCfg *tls.Config, offerALPN bool, cap *tlsCapture) (*tls.ConnectionState, string, []string, error) {
	switch proto {
	case "smtp":
		return probeSTARTTLS(target, host, timeout, tlsCfg, cap)
	case "rdp":
		return probeRDP(target, host, timeout, tlsCfg, cap)
	case "ldap":
		return probeLDAPStartTLS(target, host, timeout, tlsCfg, cap)
	case "ftp":
		return probeFTPStartTLS(target, host, timeout, tlsCfg, cap)
	case "pop3":
		return probePOP3StartTLS(target, host, timeout, tlsCfg, cap)
	case "imap":
		return probeIMAPStartTLS(target, host, timeout, tlsCfg, cap)
	case "mssql":
		return probeMSSQLTLS(target, host, timeout, tlsCfg, cap)
	case "mysql":
		return probeMySQLSSL(target, host, timeout, tlsCfg, cap)
	case "postgres":
		return probePostgresSSL(target, host, timeout, tlsCfg, cap)
	case "xmpp":
		return probeXMPPStartTLS(target, host, timeout, tlsCfg, cap)
	default:
		return probeDirectTLSWithOptions(target, host, timeout, tlsCfg, offerALPN, cap)
	}
}

func cleanDialHost(host string) string {
	trimmed := strings.TrimSpace(host)
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		return trimmed[1 : len(trimmed)-1]
	}
	return trimmed
}

func isNonHTTPImplicitTLSPort(port string) bool {
	switch strings.TrimSpace(port) {
	case "465", "563", "636", "853", "989", "990", "992", "993", "995", "3269", "5061", "5223", "5671", "6697", "8883":
		return true
	default:
		return false
	}
}

// detectProtocol determines the appropriate protocol based on port number.
func detectProtocol(port string) string {
	if proto, ok := portProtocolMap[port]; ok {
		return proto
	}
	return "tls" // Default to direct TLS
}

// resolveIPWithTimeout resolves a hostname or IP literal within timeout.
func resolveIPWithTimeout(host string, timeout time.Duration) string {
	cleanHost := cleanDialHost(host)
	if addr, err := netip.ParseAddr(cleanHost); err == nil {
		return addr.String()
	}
	if ip := net.ParseIP(cleanHost); ip != nil {
		return ip.String()
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, cleanHost)
	if err != nil || len(addrs) == 0 {
		return "Unknown"
	}
	return addrs[0].IP.String()
}

// ProtocolList returns the list of supported protocols for documentation.
func ProtocolList() map[string]string {
	return map[string]string{
		"tls":      "Direct TLS handshake (HTTPS, LDAPS, IMAPS, etc.)",
		"smtp":     "SMTP STARTTLS upgrade (ports 25, 587)",
		"rdp":      "RDP X.224 negotiation followed by TLS (port 3389)",
		"ldap":     "LDAP STARTTLS extended operation (port 389)",
		"ftp":      "FTP AUTH TLS/SSL upgrade (port 21)",
		"pop3":     "POP3 STLS upgrade (port 110)",
		"imap":     "IMAP STARTTLS upgrade (port 143)",
		"mssql":    "MSSQL TDS PreLogin TLS negotiation (port 1433)",
		"mysql":    "MySQL SSL request negotiation (port 3306)",
		"postgres": "PostgreSQL SSLRequest negotiation (port 5432)",
		"xmpp":     "XMPP STARTTLS XML stream negotiation (port 5222)",
	}
}
