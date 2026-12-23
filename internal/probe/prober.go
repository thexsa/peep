package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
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
)

// ProbeResult is the raw result from probing a target.
type ProbeResult struct {
	ConnState  *tls.ConnectionState
	Host       string
	Port       string
	IP         string
	Protocol   string   // Human-readable: "HTTPS", "SMTP/STARTTLS", "RDP", etc.
	ProbeType  string   // "tls", "smtp", "rdp", "ldap", etc.
	ProbeNotes []string // Any interesting observations during probing
}

// ProbeOptions configures the probe behavior.
type ProbeOptions struct {
	Host      string
	Port      string
	Timeout   time.Duration
	Proto     string      // Force protocol: "", "tls", "smtp", "rdp", "ldap", etc.
	TLSConfig *tls.Config // Optional custom TLS configuration (e.g., for version/cipher probing)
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

// Probe connects to the target and extracts TLS information using the
// appropriate protocol strategy. It auto-detects the protocol based on port
// unless overridden via ProbeOptions.Proto.
func Probe(opts ProbeOptions) (*ProbeResult, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	proto := opts.Proto
	if proto == "" {
		proto = detectProtocol(opts.Port)
	}

	target := net.JoinHostPort(opts.Host, opts.Port)

	state, remoteIP, notes, err := runProtocolProbe(proto, target, opts.Host, timeout, opts.TLSConfig)
	if err != nil {
		protoLabel := protocolNames[proto]
		if protoLabel == "" {
			protoLabel = "Direct TLS"
		}
		return nil, fmt.Errorf("probe failed for %s (%s): %w", target, protoLabel, err)
	}

	if remoteIP == "" {
		remoteIP = resolveIPWithTimeout(opts.Host, timeout)
	}

	protocolName := protocolNames[proto]
	if protocolName == "" {
		protocolName = "Direct TLS"
	}

	return &ProbeResult{
		ConnState:  state,
		Host:       opts.Host,
		Port:       opts.Port,
		IP:         remoteIP,
		Protocol:   protocolName,
		ProbeType:  proto,
		ProbeNotes: notes,
	}, nil
}

// TestHandshake performs a protocol-aware TLS handshake using opts.TLSConfig
// (without redundant DNS lookups) and returns nil if the server negotiated it.
func TestHandshake(opts ProbeOptions) error {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	proto := opts.Proto
	if proto == "" {
		proto = detectProtocol(opts.Port)
	}
	target := net.JoinHostPort(opts.Host, opts.Port)

	_, _, _, err := runProtocolProbe(proto, target, opts.Host, timeout, opts.TLSConfig)
	return err
}

func runProtocolProbe(proto, target, host string, timeout time.Duration, tlsCfg *tls.Config) (*tls.ConnectionState, string, []string, error) {
	switch proto {
	case "smtp":
		return probeSTARTTLS(target, host, timeout, tlsCfg)
	case "rdp":
		return probeRDP(target, host, timeout, tlsCfg)
	case "ldap":
		return probeLDAPStartTLS(target, host, timeout, tlsCfg)
	case "ftp":
		return probeFTPStartTLS(target, host, timeout, tlsCfg)
	case "pop3":
		return probePOP3StartTLS(target, host, timeout, tlsCfg)
	case "imap":
		return probeIMAPStartTLS(target, host, timeout, tlsCfg)
	case "mssql":
		return probeMSSQLTLS(target, host, timeout, tlsCfg)
	case "mysql":
		return probeMySQLSSL(target, host, timeout, tlsCfg)
	case "postgres":
		return probePostgresSSL(target, host, timeout, tlsCfg)
	case "xmpp":
		return probeXMPPStartTLS(target, host, timeout, tlsCfg)
	default:
		return probeDirectTLS(target, host, timeout, tlsCfg)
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
	if addr, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		return addr.String()
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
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
