package dns

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"strings"
	"time"

	"github.com/thexsa/peep/internal/acme/secrets"
)

// DNS wire protocol constants (RFC 1035, RFC 2136, RFC 8945).
const (
	ClassIN   uint16 = 1
	ClassNONE uint16 = 254
	ClassANY  uint16 = 255

	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypeTXT   uint16 = 16
	TypeTSIG  uint16 = 250
	TypeANY   uint16 = 255

	OpcodeQuery  uint16 = 0
	OpcodeUpdate uint16 = 5

	RcodeNoError  uint16 = 0
	RcodeFormErr  uint16 = 1
	RcodeServFail uint16 = 2
	RcodeNXDomain uint16 = 3
	RcodeNotImp   uint16 = 4
	RcodeRefused  uint16 = 5
	RcodeYXDomain uint16 = 6
	RcodeYXRRSet  uint16 = 7
	RcodeNXRRSet  uint16 = 8
	RcodeNotAuth  uint16 = 9
	RcodeNotZone  uint16 = 10

	// TSIG error codes (RFC 8945).
	RcodeBadSig   uint16 = 16
	RcodeBadKey   uint16 = 17
	RcodeBadTime  uint16 = 18
	RcodeBadMode  uint16 = 19
	RcodeBadName  uint16 = 20
	RcodeBadAlg   uint16 = 21
	RcodeBadTrunc uint16 = 22

	defaultDNSQueryTimeout    = 5 * time.Second
	defaultRFC2136Timeout     = 10 * time.Second
	defaultPropagationTimeout = 120 * time.Second
	defaultPollingInterval    = 2 * time.Second
	defaultTSIGFudge          = 300
	maxDNSCompressionJumps    = 64
	maxCNAMEHops              = 8
)

var (
	defaultPublicResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	dnsQueryTimeout        = defaultDNSQueryTimeout
)

// RcodeString returns the standard human-readable mnemonic for a DNS RCODE or TSIG error code.
func RcodeString(rcode uint16) string {
	switch rcode {
	case RcodeNoError:
		return "NOERROR"
	case RcodeFormErr:
		return "FORMERR"
	case RcodeServFail:
		return "SERVFAIL"
	case RcodeNXDomain:
		return "NXDOMAIN"
	case RcodeNotImp:
		return "NOTIMP"
	case RcodeRefused:
		return "REFUSED"
	case RcodeYXDomain:
		return "YXDOMAIN"
	case RcodeYXRRSet:
		return "YXRRSET"
	case RcodeNXRRSet:
		return "NXRRSET"
	case RcodeNotAuth:
		return "NOTAUTH"
	case RcodeNotZone:
		return "NOTZONE"
	case RcodeBadSig:
		return "BADSIG"
	case RcodeBadKey:
		return "BADKEY"
	case RcodeBadTime:
		return "BADTIME"
	case RcodeBadMode:
		return "BADMODE"
	case RcodeBadName:
		return "BADNAME"
	case RcodeBadAlg:
		return "BADALG"
	case RcodeBadTrunc:
		return "BADTRUNC"
	default:
		return fmt.Sprintf("RCODE_%d", rcode)
	}
}

// CanonicalFQDN normalizes a DNS name to lowercase with a single trailing dot.
func CanonicalFQDN(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || n == "." {
		return "."
	}
	n = strings.TrimRight(n, ".")
	if n == "" {
		return "."
	}
	return n + "."
}

// UnFQDN removes any trailing dot(s) and normalizes whitespace.
func UnFQDN(name string) string {
	return strings.TrimRight(strings.TrimSpace(name), ".")
}

// dnsRR represents a parsed DNS resource record.
type dnsRR struct {
	Name   string
	Type   uint16
	Class  uint16
	TTL    uint32
	RData  []byte
	Offset int // byte offset where this RR started in the wire message
}

// dnsMessage represents a decoded DNS wire message.
type dnsMessage struct {
	ID         uint16
	Flags      uint16
	Rcode      uint16
	Truncated  bool
	Questions  []dnsQuestion
	Answers    []dnsRR
	Authority  []dnsRR
	Additional []dnsRR
}

type dnsQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

// encodeDNSName encodes a domain name into uncompressed RFC 1035 wire format.
func encodeDNSName(name string) ([]byte, error) {
	n := strings.TrimSpace(name)
	if n == "" || n == "." {
		return []byte{0}, nil
	}
	n = strings.TrimSuffix(n, ".")
	labels := strings.Split(n, ".")
	out := make([]byte, 0, len(n)+2)
	for _, label := range labels {
		if len(label) == 0 {
			return nil, fmt.Errorf("invalid DNS name %q: empty label", name)
		}
		if len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS name %q: label exceeds 63 bytes", name)
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	if len(out) > 255 {
		return nil, fmt.Errorf("invalid DNS name %q: wire length exceeds 255 bytes", name)
	}
	return out, nil
}

// decodeDNSName decodes an RFC 1035 domain name starting at offset, supporting
// compression pointers with strict bounds and cycle/jump protection.
func decodeDNSName(msg []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(msg) {
		return "", 0, errors.New("dns name offset out of bounds")
	}
	var labels []string
	pos := offset
	nextOffset := 0
	jumped := false
	jumps := 0
	totalLen := 0
	visited := make(map[int]struct{})

	for {
		if pos >= len(msg) {
			return "", 0, errors.New("dns name truncated")
		}
		length := int(msg[pos])
		if length == 0 {
			if !jumped {
				nextOffset = pos + 1
			}
			break
		}

		switch length & 0xC0 {
		case 0xC0:
			// Compression pointer (RFC 1035 Section 4.1.4).
			if pos+1 >= len(msg) {
				return "", 0, errors.New("dns compression pointer truncated")
			}
			ptr := ((length & 0x3F) << 8) | int(msg[pos+1])
			if ptr < 12 || ptr >= len(msg) {
				return "", 0, fmt.Errorf("dns compression pointer %d out of bounds", ptr)
			}
			if _, seen := visited[ptr]; seen {
				return "", 0, errors.New("dns compression pointer loop detected")
			}
			visited[ptr] = struct{}{}
			jumps++
			if jumps > maxDNSCompressionJumps {
				return "", 0, errors.New("dns compression pointer jump limit exceeded")
			}
			if !jumped {
				nextOffset = pos + 2
				jumped = true
			}
			pos = ptr
		case 0x00:
			pos++
			if pos+length > len(msg) {
				return "", 0, errors.New("dns label exceeds message bounds")
			}
			totalLen += length + 1
			if totalLen >= 255 {
				return "", 0, errors.New("decoded dns name exceeds 255 bytes")
			}
			labels = append(labels, string(msg[pos:pos+length]))
			pos += length
		default:
			return "", 0, fmt.Errorf("unsupported dns label type 0x%02x", length&0xC0)
		}
	}

	if len(labels) == 0 {
		return ".", nextOffset, nil
	}
	return strings.ToLower(strings.Join(labels, ".")) + ".", nextOffset, nil
}

// encodeTXTRData encodes a string into one or more RFC 1035 <character-string> chunks.
func encodeTXTRData(value string) []byte {
	if len(value) == 0 {
		return []byte{0}
	}
	raw := []byte(value)
	out := make([]byte, 0, len(raw)+(len(raw)/255)+1)
	for len(raw) > 0 {
		chunkLen := len(raw)
		if chunkLen > 255 {
			chunkLen = 255
		}
		out = append(out, byte(chunkLen))
		out = append(out, raw[:chunkLen]...)
		raw = raw[chunkLen:]
	}
	return out
}

// decodeTXTRData parses one or more RFC 1035 <character-string> chunks from TXT RDATA.
func decodeTXTRData(rdata []byte) (string, error) {
	var b strings.Builder
	pos := 0
	for pos < len(rdata) {
		n := int(rdata[pos])
		pos++
		if pos+n > len(rdata) {
			return "", errors.New("truncated TXT character-string in RDATA")
		}
		b.Write(rdata[pos : pos+n])
		pos += n
	}
	return b.String(), nil
}

func randomDNSID() (uint16, error) {
	var buf [2]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return 0, fmt.Errorf("failed to generate DNS message ID: %w", err)
	}
	return binary.BigEndian.Uint16(buf[:]), nil
}

func buildQueryMessage(fqdn string, qtype uint16) ([]byte, uint16, error) {
	id, err := randomDNSID()
	if err != nil {
		return nil, 0, err
	}
	qname, err := encodeDNSName(CanonicalFQDN(fqdn))
	if err != nil {
		return nil, 0, err
	}

	msg := make([]byte, 12, 12+len(qname)+4)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100) // Standard query with RD=1
	binary.BigEndian.PutUint16(msg[4:6], 1)      // QDCOUNT=1
	msg = append(msg, qname...)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, ClassIN)
	return msg, id, nil
}

func parseDNSMessage(wire []byte) (*dnsMessage, error) {
	if len(wire) < 12 {
		return nil, fmt.Errorf("dns message too short (%d bytes)", len(wire))
	}
	m := &dnsMessage{
		ID:        binary.BigEndian.Uint16(wire[0:2]),
		Flags:     binary.BigEndian.Uint16(wire[2:4]),
		Rcode:     binary.BigEndian.Uint16(wire[2:4]) & 0x000F,
		Truncated: (binary.BigEndian.Uint16(wire[2:4]) & 0x0200) != 0,
	}
	qdCount := int(binary.BigEndian.Uint16(wire[4:6]))
	anCount := int(binary.BigEndian.Uint16(wire[6:8]))
	nsCount := int(binary.BigEndian.Uint16(wire[8:10]))
	arCount := int(binary.BigEndian.Uint16(wire[10:12]))

	pos := 12
	for i := 0; i < qdCount; i++ {
		name, next, err := decodeDNSName(wire, pos)
		if err != nil {
			return nil, fmt.Errorf("question %d name: %w", i, err)
		}
		if next+4 > len(wire) {
			return nil, fmt.Errorf("question %d truncated", i)
		}
		m.Questions = append(m.Questions, dnsQuestion{
			Name:  name,
			Type:  binary.BigEndian.Uint16(wire[next : next+2]),
			Class: binary.BigEndian.Uint16(wire[next+2 : next+4]),
		})
		pos = next + 4
	}

	var err error
	m.Answers, pos, err = parseRRs(wire, pos, anCount)
	if err != nil {
		return nil, fmt.Errorf("answer section: %w", err)
	}
	m.Authority, pos, err = parseRRs(wire, pos, nsCount)
	if err != nil {
		return nil, fmt.Errorf("authority section: %w", err)
	}
	m.Additional, _, err = parseRRs(wire, pos, arCount)
	if err != nil {
		return nil, fmt.Errorf("additional section: %w", err)
	}

	return m, nil
}

func parseRRs(wire []byte, pos, count int) ([]dnsRR, int, error) {
	if count == 0 {
		return nil, pos, nil
	}
	maxPossible := 0
	if pos < len(wire) {
		maxPossible = (len(wire) - pos) / 11
	}
	allocCap := count
	if allocCap > maxPossible {
		allocCap = maxPossible
	}
	out := make([]dnsRR, 0, allocCap)
	for i := 0; i < count; i++ {
		start := pos
		name, next, err := decodeDNSName(wire, pos)
		if err != nil {
			return nil, 0, fmt.Errorf("rr %d name: %w", i, err)
		}
		if next+10 > len(wire) {
			return nil, 0, fmt.Errorf("rr %d header truncated", i)
		}
		rtype := binary.BigEndian.Uint16(wire[next : next+2])
		rclass := binary.BigEndian.Uint16(wire[next+2 : next+4])
		ttl := binary.BigEndian.Uint32(wire[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(wire[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(wire) {
			return nil, 0, fmt.Errorf("rr %d rdata truncated", i)
		}
		rdata := make([]byte, rdlen)
		copy(rdata, wire[rdataStart:rdataStart+rdlen])
		out = append(out, dnsRR{
			Name:   name,
			Type:   rtype,
			Class:  rclass,
			TTL:    ttl,
			RData:  rdata,
			Offset: start,
		})
		pos = rdataStart + rdlen
	}
	return out, pos, nil
}

func normalizeResolverAddr(addr string) string {
	a := strings.TrimSpace(addr)
	if a == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(a); err == nil {
		return a
	}
	return net.JoinHostPort(strings.Trim(a, "[]"), "53")
}

func effectiveResolvers(resolvers []string) []string {
	if len(resolvers) > 0 {
		out := make([]string, 0, len(resolvers))
		for _, r := range resolvers {
			if norm := normalizeResolverAddr(r); norm != "" {
				out = append(out, norm)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if sys := readSystemNameservers(); len(sys) > 0 {
		return sys
	}
	out := make([]string, len(defaultPublicResolvers))
	copy(out, defaultPublicResolvers)
	return out
}

func parseResolvConf(data []byte) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if norm := normalizeResolverAddr(fields[1]); norm != "" {
				if _, ok := seen[norm]; !ok {
					seen[norm] = struct{}{}
					out = append(out, norm)
				}
			}
		}
	}
	return out
}

func parseWindowsDNSServerList(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == ';'
	})
	var out []string
	seen := make(map[string]struct{})
	for _, tok := range fields {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		ip := net.ParseIP(strings.Trim(tok, "[]"))
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		// Skip Windows default stateless IPv6 site-local DNS placeholders (fec0:0:0:ffff::1..3).
		if strings.HasPrefix(strings.ToLower(ip.String()), "fec0:0:0:ffff::") {
			continue
		}
		norm := normalizeResolverAddr(ip.String())
		if norm == "" {
			continue
		}
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	return out
}

func exchangeDNSUDP(ctx context.Context, server string, query []byte, expectedID uint16) ([]byte, error) {
	timeout := dnsQueryTimeout
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	setConnDeadline(ctx, conn, timeout)
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resp := buf[:n]
	if len(resp) < 12 {
		return nil, errors.New("dns UDP response shorter than 12-byte header")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != expectedID {
		return nil, errors.New("dns UDP response ID mismatch")
	}
	if (binary.BigEndian.Uint16(resp[2:4]) & 0x8000) == 0 {
		return nil, errors.New("dns UDP response missing QR flag")
	}
	return resp, nil
}

func exchangeDNSTCP(ctx context.Context, server string, query []byte, expectedID uint16, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = dnsQueryTimeout
	}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	setConnDeadline(ctx, conn, timeout)

	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 {
		return nil, fmt.Errorf("dns TCP response too short (%d bytes)", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint16(resp[0:2]) != expectedID {
		return nil, errors.New("dns TCP response ID mismatch")
	}
	if (binary.BigEndian.Uint16(resp[2:4]) & 0x8000) == 0 {
		return nil, errors.New("dns TCP response missing QR flag")
	}
	return resp, nil
}

func setConnDeadline(ctx context.Context, conn net.Conn, fallback time.Duration) {
	target := time.Now().Add(fallback)
	if dl, ok := ctx.Deadline(); ok && dl.Before(target) {
		target = dl
	}
	_ = conn.SetDeadline(target)
}

func queryDNS(ctx context.Context, fqdn string, qtype uint16, resolvers []string) (*dnsMessage, []byte, error) {
	query, id, err := buildQueryMessage(fqdn, qtype)
	if err != nil {
		return nil, nil, err
	}
	servers := effectiveResolvers(resolvers)
	var lastErr error

	for _, srv := range servers {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		respWire, err := exchangeDNSUDP(ctx, srv, query, id)
		if err != nil {
			lastErr = fmt.Errorf("dns query to %s failed: %w", srv, err)
			continue
		}
		flags := binary.BigEndian.Uint16(respWire[2:4])
		if (flags & 0x0200) != 0 {
			// TC=1 (truncated): retry automatically over TCP per RFC 1035.
			respWire, err = exchangeDNSTCP(ctx, srv, query, id, dnsQueryTimeout)
			if err != nil {
				lastErr = fmt.Errorf("dns TCP fallback to %s failed: %w", srv, err)
				continue
			}
		}
		msg, err := parseDNSMessage(respWire)
		if err != nil {
			lastErr = fmt.Errorf("dns parse from %s failed: %w", srv, err)
			continue
		}
		if msg.Rcode != RcodeNoError && msg.Rcode != RcodeNXDomain {
			lastErr = fmt.Errorf("dns query to %s returned %s (RCODE %d)", srv, RcodeString(msg.Rcode), msg.Rcode)
			continue
		}
		return msg, respWire, nil
	}

	if lastErr != nil {
		return nil, nil, lastErr
	}
	return nil, nil, errors.New("no DNS resolvers available")
}

// LookupTXT queries TXT records for fqdn across the provided resolvers (with UDP->TCP fallback on TC=1).
// Returns (nil, nil) when no TXT records exist (NXDOMAIN or NODATA).
func LookupTXT(ctx context.Context, fqdn string, resolvers []string) ([]string, error) {
	msg, _, err := queryDNS(ctx, fqdn, TypeTXT, resolvers)
	if err != nil {
		return nil, err
	}
	if msg.Rcode == RcodeNXDomain {
		return nil, nil
	}

	var values []string
	for _, rr := range msg.Answers {
		if rr.Type != TypeTXT {
			continue
		}
		txt, err := decodeTXTRData(rr.RData)
		if err != nil {
			return nil, fmt.Errorf("failed to decode TXT RDATA for %s: %w", fqdn, err)
		}
		values = append(values, txt)
	}
	return values, nil
}

// LookupCNAME queries a CNAME record for fqdn.
// Returns ("", nil) when no CNAME record exists (NXDOMAIN or NODATA).
// Answers are inspected before checking NXDOMAIN so CNAME delegations whose target
// does not yet exist are still followed.
func LookupCNAME(ctx context.Context, fqdn string, resolvers []string) (string, error) {
	msg, wire, err := queryDNS(ctx, fqdn, TypeCNAME, resolvers)
	if err != nil {
		return "", err
	}

	target := CanonicalFQDN(fqdn)
	for _, rr := range msg.Answers {
		if rr.Type != TypeCNAME {
			continue
		}
		if CanonicalFQDN(rr.Name) != target {
			continue
		}
		if len(rr.RData) == 0 {
			return "", fmt.Errorf("empty CNAME RDATA for %s", fqdn)
		}
		// Decode RDATA name from original wire message so compression pointers resolve properly.
		_, nameEnd, err := decodeDNSName(wire, rr.Offset)
		if err != nil {
			return "", err
		}
		rdataOffset := nameEnd + 10
		rdataEnd := rdataOffset + len(rr.RData)
		if rdataOffset < 0 || rdataEnd > len(wire) {
			return "", fmt.Errorf("CNAME RDATA out of wire bounds for %s", fqdn)
		}
		cname, cnameEnd, err := decodeDNSName(wire, rdataOffset)
		if err != nil {
			return "", fmt.Errorf("failed to decode CNAME target for %s: %w", fqdn, err)
		}
		if cnameEnd > rdataEnd {
			return "", fmt.Errorf("CNAME target name exceeds RDATA bounds for %s", fqdn)
		}
		return CanonicalFQDN(cname), nil
	}
	if msg.Rcode == RcodeNXDomain {
		return "", nil
	}
	return "", nil
}

// FindZoneBySOA walks parent labels of fqdn querying SOA records to locate
// the authoritative DNS zone cut automatically.
func FindZoneBySOA(ctx context.Context, fqdn string, resolvers []string) (string, error) {
	canon := CanonicalFQDN(fqdn)
	if canon == "." {
		return "", errors.New("cannot discover zone for root domain")
	}

	labels := strings.Split(strings.TrimSuffix(canon, "."), ".")
	var lastErr error

	for i := 0; i < len(labels); i++ {
		candidate := strings.Join(labels[i:], ".") + "."
		msg, _, err := queryDNS(ctx, candidate, TypeSOA, resolvers)
		if err != nil {
			lastErr = err
			continue
		}
		for _, rr := range msg.Answers {
			if rr.Type == TypeSOA {
				zone := CanonicalFQDN(rr.Name)
				if zone != "." && isAncestorOrEqual(zone, canon) {
					return zone, nil
				}
			}
		}
		for _, rr := range msg.Authority {
			if rr.Type == TypeSOA {
				zone := CanonicalFQDN(rr.Name)
				if zone != "." && isAncestorOrEqual(zone, canon) {
					return zone, nil
				}
			}
		}
	}

	if lastErr != nil {
		return "", fmt.Errorf("failed to discover authoritative zone for %s via SOA: %w", fqdn, lastErr)
	}
	return "", fmt.Errorf("unable to locate authoritative SOA zone for %s", fqdn)
}

func isAncestorOrEqual(zone, fqdn string) bool {
	z := CanonicalFQDN(zone)
	f := CanonicalFQDN(fqdn)
	if z == f {
		return true
	}
	return strings.HasSuffix(f, "."+z)
}

// ResolveChallengeFQDN normalizes _acme-challenge.<domain>., applies an explicit
// cnameAlias when set, or follows live DNS CNAME delegation chains automatically.
func ResolveChallengeFQDN(ctx context.Context, domain string, cnameAlias string, resolvers []string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimPrefix(d, "*.")
	d = UnFQDN(d)
	if d == "" {
		return "", errors.New("domain must not be empty")
	}

	var current string
	if strings.HasPrefix(d, "_acme-challenge.") {
		current = CanonicalFQDN(d)
	} else {
		current = CanonicalFQDN("_acme-challenge." + d)
	}

	if alias := strings.TrimSpace(cnameAlias); alias != "" {
		canonAlias := CanonicalFQDN(alias)
		if canonAlias == "." {
			return "", errors.New("CNAME alias must not be root domain '.'")
		}
		return canonAlias, nil
	}

	visited := map[string]struct{}{current: {}}
	for hop := 0; hop < maxCNAMEHops; hop++ {
		target, err := LookupCNAME(ctx, current, resolvers)
		if err != nil {
			return "", fmt.Errorf("CNAME delegation lookup for %s failed: %w", current, err)
		}
		if target == "" {
			return current, nil
		}
		if target == "." {
			return "", fmt.Errorf("CNAME delegation for %s resolved to root domain '.'", current)
		}
		if _, seen := visited[target]; seen {
			return "", fmt.Errorf("CNAME delegation loop detected at %s", target)
		}
		visited[target] = struct{}{}
		current = target
	}

	return "", fmt.Errorf("CNAME delegation exceeded maximum hop limit (%d) starting from %s", maxCNAMEHops, domain)
}

// WaitForPropagation polls TXT records for fqdn until expectedValue appears or timeout expires.
func WaitForPropagation(ctx context.Context, fqdn, expectedValue string, resolvers []string, timeout, interval time.Duration) error {
	if timeout <= 0 {
		timeout = defaultPropagationTimeout
	}
	if interval <= 0 {
		interval = defaultPollingInterval
	}

	pollCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	servers := effectiveResolvers(resolvers)
	explicit := len(resolvers) > 0

	checkOnce := func() (bool, error) {
		if explicit && len(servers) > 1 {
			for _, srv := range servers {
				vals, err := LookupTXT(pollCtx, fqdn, []string{srv})
				if err != nil {
					return false, err
				}
				if !containsString(vals, expectedValue) {
					return false, nil
				}
			}
			return true, nil
		}
		vals, err := LookupTXT(pollCtx, fqdn, servers)
		if err != nil {
			return false, err
		}
		return containsString(vals, expectedValue), nil
	}

	var lastErr error
	if ok, err := checkOnce(); ok {
		return nil
	} else if err != nil {
		lastErr = err
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-pollCtx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if lastErr != nil {
				return fmt.Errorf("timed out waiting for TXT propagation at %s after %s (last lookup error: %w)", fqdn, timeout, lastErr)
			}
			return fmt.Errorf("timed out waiting for TXT propagation at %s after %s", fqdn, timeout)
		case <-ticker.C:
			ok, err := checkOnce()
			if ok {
				return nil
			}
			if err != nil {
				lastErr = err
			}
		}
	}
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// RFC2136Request describes a dynamic DNS UPDATE request (RFC 2136) with optional RFC 8945 TSIG authentication.
type RFC2136Request struct {
	Server          string        // host or host:port (default port 53)
	Zone            string        // authoritative zone FQDN (e.g. "example.com.")
	FQDN            string        // record owner FQDN (e.g. "_acme-challenge.example.com.")
	Value           string        // TXT record value
	TTL             uint32        // record TTL in seconds (default 60)
	Delete          bool          // false = Add TXT RR; true = Delete specific TXT RR
	TSIGKeyName     string        // TSIG key name; optional when unsigned
	TSIGSecret      string        // base64-encoded TSIG secret (optional if TSIGSecretBytes is set)
	TSIGSecretBytes []byte        // raw decoded TSIG key bytes (takes precedence over TSIGSecret)
	TSIGAlgorithm   string        // hmac-sha256 (default), hmac-sha512, hmac-sha1, hmac-md5
	UseUDP          bool          // false = TCP (recommended default); true = UDP
	Timeout         time.Duration // default 10s
}

// DecodeTSIGSecret decodes a base64-encoded TSIG shared secret into raw bytes.
func DecodeTSIGSecret(b64 string) ([]byte, error) {
	cleaned := strings.TrimSpace(b64)
	if cleaned == "" {
		return nil, errors.New("TSIG secret is empty")
	}
	if decoded, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return decoded, nil
	}
	decoded, err := base64.RawStdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, errors.New("invalid base64 TSIG secret")
	}
	return decoded, nil
}

// DecodeTSIGSecretBytes decodes base64 TSIG secret bytes into raw key bytes without string allocation.
func DecodeTSIGSecretBytes(b64 []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(b64)
	if len(trimmed) == 0 {
		return nil, errors.New("TSIG secret is empty")
	}
	dst := make([]byte, base64.StdEncoding.DecodedLen(len(trimmed)))
	n, err := base64.StdEncoding.Decode(dst, trimmed)
	if err == nil {
		return dst[:n], nil
	}
	secrets.ZeroBytes(dst)
	dst = make([]byte, base64.RawStdEncoding.DecodedLen(len(trimmed)))
	n, err = base64.RawStdEncoding.Decode(dst, trimmed)
	if err != nil {
		secrets.ZeroBytes(dst)
		return nil, errors.New("invalid base64 TSIG secret")
	}
	return dst[:n], nil
}

func resolveTSIGAlgorithm(alg string) (canonicalName string, hashFn func() hash.Hash, err error) {
	norm := strings.ToLower(strings.TrimSpace(alg))
	norm = strings.TrimSuffix(norm, ".")
	switch norm {
	case "", "hmac-sha256":
		return "hmac-sha256.", sha256.New, nil
	case "hmac-sha512":
		return "hmac-sha512.", sha512.New, nil
	case "hmac-sha1":
		return "hmac-sha1.", sha1.New, nil
	case "hmac-md5", "hmac-md5.sig-alg.reg.int":
		return "hmac-md5.sig-alg.reg.int.", md5.New, nil
	default:
		return "", nil, fmt.Errorf("unsupported TSIG algorithm %q (supported: hmac-sha256, hmac-sha512, hmac-sha1, hmac-md5)", alg)
	}
}

// RFC2136Update executes an RFC 2136 Dynamic DNS UPDATE (Add TXT or Delete specific TXT RR),
// optionally signed with RFC 8945 TSIG HMAC authentication.
func RFC2136Update(ctx context.Context, req RFC2136Request) error {
	server := normalizeResolverAddr(req.Server)
	if server == "" {
		return errors.New("RFC 2136 server address is required")
	}
	zone := CanonicalFQDN(req.Zone)
	if zone == "." {
		return errors.New("RFC 2136 authoritative zone is required")
	}
	fqdn := CanonicalFQDN(req.FQDN)
	if fqdn == "." {
		return errors.New("RFC 2136 record FQDN is required")
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = 60
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultRFC2136Timeout
	}

	var keyBytes []byte
	var zeroKeyOnExit bool
	if len(req.TSIGSecretBytes) > 0 {
		keyBytes = req.TSIGSecretBytes
	} else if strings.TrimSpace(req.TSIGSecret) != "" {
		var err error
		keyBytes, err = DecodeTSIGSecret(req.TSIGSecret)
		if err != nil {
			return err
		}
		zeroKeyOnExit = true
	}
	if zeroKeyOnExit {
		defer secrets.ZeroBytes(keyBytes)
	}

	signed := len(keyBytes) > 0
	if signed && strings.TrimSpace(req.TSIGKeyName) == "" {
		return errors.New("RFC 2136 TSIG key name is required when TSIG secret is configured")
	}

	id, err := randomDNSID()
	if err != nil {
		return err
	}

	zoneWire, err := encodeDNSName(zone)
	if err != nil {
		return fmt.Errorf("encode zone: %w", err)
	}
	fqdnWire, err := encodeDNSName(fqdn)
	if err != nil {
		return fmt.Errorf("encode fqdn: %w", err)
	}
	txtRData := encodeTXTRData(req.Value)

	// Build unsigned RFC 2136 UPDATE packet.
	msg := make([]byte, 12, 12+len(zoneWire)+4+len(fqdnWire)+10+len(txtRData)+128)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], OpcodeUpdate<<11) // QR=0, Opcode=5 (UPDATE)
	binary.BigEndian.PutUint16(msg[4:6], 1)                // ZOCOUNT=1
	binary.BigEndian.PutUint16(msg[6:8], 0)                // PRCOUNT=0
	binary.BigEndian.PutUint16(msg[8:10], 1)               // UPCOUNT=1
	binary.BigEndian.PutUint16(msg[10:12], 0)              // ADCOUNT=0 (updated if TSIG added)

	// Zone section: ZNAME, ZTYPE=SOA, ZCLASS=IN
	msg = append(msg, zoneWire...)
	msg = binary.BigEndian.AppendUint16(msg, TypeSOA)
	msg = binary.BigEndian.AppendUint16(msg, ClassIN)

	// Update section: Add TXT (ClassIN, TTL) or Delete specific TXT RR (ClassNONE, TTL=0).
	msg = append(msg, fqdnWire...)
	msg = binary.BigEndian.AppendUint16(msg, TypeTXT)
	if req.Delete {
		msg = binary.BigEndian.AppendUint16(msg, ClassNONE)
		msg = binary.BigEndian.AppendUint32(msg, 0)
	} else {
		msg = binary.BigEndian.AppendUint16(msg, ClassIN)
		msg = binary.BigEndian.AppendUint32(msg, ttl)
	}
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(txtRData)))
	msg = append(msg, txtRData...)

	var reqMAC []byte
	var algCanon string
	var hashFn func() hash.Hash
	if signed {
		algCanon, hashFn, err = resolveTSIGAlgorithm(req.TSIGAlgorithm)
		if err != nil {
			return err
		}
		msg, reqMAC, err = signTSIGMessage(msg, req.TSIGKeyName, algCanon, hashFn, keyBytes, time.Now().UTC(), defaultTSIGFudge)
		if err != nil {
			return err
		}
	}

	var respWire []byte
	if req.UseUDP {
		respWire, err = exchangeDNSUDP(ctx, server, msg, id)
	} else {
		respWire, err = exchangeDNSTCP(ctx, server, msg, id, timeout)
	}
	if err != nil {
		return fmt.Errorf("RFC 2136 update to %s failed: %w", server, err)
	}

	respMsg, err := parseDNSMessage(respWire)
	if err != nil {
		return fmt.Errorf("failed to parse RFC 2136 response from %s: %w", server, err)
	}

	// Per RFC 8945 Section 5.1, at most one TSIG RR may appear and it MUST be the final Additional RR
	// with ClassANY and TTL 0.
	var tsigRR *dnsRR
	for i := 0; i < len(respMsg.Additional); i++ {
		if respMsg.Additional[i].Type == TypeTSIG {
			if i != len(respMsg.Additional)-1 {
				return fmt.Errorf("invalid TSIG record in RFC 2136 response from %s: TSIG must be the final Additional RR", server)
			}
			tsigRR = &respMsg.Additional[i]
		}
	}

	if tsigRR != nil {
		if tsigRR.Class != ClassANY || tsigRR.TTL != 0 {
			return fmt.Errorf("invalid TSIG record in RFC 2136 response from %s: expected ClassANY and TTL 0", server)
		}
		parsedTSIG, parseErr := parseTSIGRData(tsigRR.RData)
		if parseErr != nil {
			return fmt.Errorf("invalid TSIG record in RFC 2136 response: %w", parseErr)
		}
		if parsedTSIG.Error != 0 {
			return fmt.Errorf("RFC 2136 update rejected by %s: %s (TSIG error: %s)",
				server, RcodeString(respMsg.Rcode), RcodeString(parsedTSIG.Error))
		}
		if signed && respMsg.Rcode == RcodeNoError {
			if err := verifyTSIGResponse(respWire, tsigRR, parsedTSIG, reqMAC, req.TSIGKeyName, algCanon, id, keyBytes, time.Now().UTC()); err != nil {
				return fmt.Errorf("RFC 2136 response TSIG verification failed: %w", err)
			}
		}
	} else if signed && respMsg.Rcode == RcodeNoError {
		return fmt.Errorf("RFC 2136 response from %s missing required TSIG signature", server)
	}

	if respMsg.Rcode != RcodeNoError {
		return fmt.Errorf("RFC 2136 update rejected by %s: %s (RCODE %d)", server, RcodeString(respMsg.Rcode), respMsg.Rcode)
	}

	return nil
}

type tsigRData struct {
	Algorithm  string
	TimeSigned uint64
	Fudge      uint16
	MAC        []byte
	OrigID     uint16
	Error      uint16
	OtherData  []byte
}

func signTSIGMessage(unsignedMsg []byte, keyName, algCanon string, hashFn func() hash.Hash, key []byte, now time.Time, fudge uint16) ([]byte, []byte, error) {
	keyCanon := CanonicalFQDN(keyName)
	keyWire, err := encodeDNSName(keyCanon)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid TSIG key name: %w", err)
	}
	algWire, err := encodeDNSName(algCanon)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid TSIG algorithm name: %w", err)
	}

	timeSigned := uint64(now.Unix())
	tsigVars := encodeTSIGVariables(keyWire, algWire, timeSigned, fudge, 0, nil)

	mac := hmac.New(hashFn, key)
	mac.Write(unsignedMsg)
	mac.Write(tsigVars)
	digest := mac.Sum(nil)

	origID := binary.BigEndian.Uint16(unsignedMsg[0:2])
	rdata := encodeTSIGRData(algWire, timeSigned, fudge, digest, origID, 0, nil)

	signed := make([]byte, len(unsignedMsg), len(unsignedMsg)+len(keyWire)+10+len(rdata))
	copy(signed, unsignedMsg)
	arCount := binary.BigEndian.Uint16(signed[10:12])
	binary.BigEndian.PutUint16(signed[10:12], arCount+1)

	signed = append(signed, keyWire...)
	signed = binary.BigEndian.AppendUint16(signed, TypeTSIG)
	signed = binary.BigEndian.AppendUint16(signed, ClassANY)
	signed = binary.BigEndian.AppendUint32(signed, 0) // TTL=0
	signed = binary.BigEndian.AppendUint16(signed, uint16(len(rdata)))
	signed = append(signed, rdata...)

	return signed, digest, nil
}

func encodeTSIGVariables(keyWire, algWire []byte, timeSigned uint64, fudge, tsigErr uint16, otherData []byte) []byte {
	out := make([]byte, 0, len(keyWire)+len(algWire)+18+len(otherData))
	out = append(out, keyWire...)
	out = binary.BigEndian.AppendUint16(out, ClassANY)
	out = binary.BigEndian.AppendUint32(out, 0) // TTL=0
	out = append(out, algWire...)
	out = appendUint48(out, timeSigned)
	out = binary.BigEndian.AppendUint16(out, fudge)
	out = binary.BigEndian.AppendUint16(out, tsigErr)
	out = binary.BigEndian.AppendUint16(out, uint16(len(otherData)))
	out = append(out, otherData...)
	return out
}

func encodeTSIGRData(algWire []byte, timeSigned uint64, fudge uint16, macBytes []byte, origID, tsigErr uint16, otherData []byte) []byte {
	out := make([]byte, 0, len(algWire)+16+len(macBytes)+len(otherData))
	out = append(out, algWire...)
	out = appendUint48(out, timeSigned)
	out = binary.BigEndian.AppendUint16(out, fudge)
	out = binary.BigEndian.AppendUint16(out, uint16(len(macBytes)))
	out = append(out, macBytes...)
	out = binary.BigEndian.AppendUint16(out, origID)
	out = binary.BigEndian.AppendUint16(out, tsigErr)
	out = binary.BigEndian.AppendUint16(out, uint16(len(otherData)))
	out = append(out, otherData...)
	return out
}

func parseTSIGRData(rdata []byte) (*tsigRData, error) {
	alg, pos, err := decodeDNSName(rdata, 0)
	if err != nil {
		return nil, fmt.Errorf("tsig algorithm name: %w", err)
	}
	if pos+10 > len(rdata) {
		return nil, errors.New("tsig rdata truncated before MAC")
	}
	timeSigned := readUint48(rdata[pos : pos+6])
	pos += 6
	fudge := binary.BigEndian.Uint16(rdata[pos : pos+2])
	pos += 2
	macSize := int(binary.BigEndian.Uint16(rdata[pos : pos+2]))
	pos += 2
	if pos+macSize+6 > len(rdata) {
		return nil, errors.New("tsig rdata truncated in MAC/footer")
	}
	macBytes := make([]byte, macSize)
	copy(macBytes, rdata[pos:pos+macSize])
	pos += macSize
	origID := binary.BigEndian.Uint16(rdata[pos : pos+2])
	pos += 2
	tsigErr := binary.BigEndian.Uint16(rdata[pos : pos+2])
	pos += 2
	otherLen := int(binary.BigEndian.Uint16(rdata[pos : pos+2]))
	pos += 2
	if pos+otherLen > len(rdata) {
		return nil, errors.New("tsig other data truncated")
	}
	otherData := make([]byte, otherLen)
	copy(otherData, rdata[pos:pos+otherLen])

	return &tsigRData{
		Algorithm:  CanonicalFQDN(alg),
		TimeSigned: timeSigned,
		Fudge:      fudge,
		MAC:        macBytes,
		OrigID:     origID,
		Error:      tsigErr,
		OtherData:  otherData,
	}, nil
}

// VerifyTSIGRequest verifies an incoming RFC 8945 TSIG-signed DNS request message.
// Returns the TSIG error code (0 on success, or BADKEY/BADALG/BADTIME/BADSIG) and the request MAC.
func VerifyTSIGRequest(wire []byte, expectedKeyName string, key []byte, now time.Time) (tsigErr uint16, reqMAC []byte, err error) {
	msg, err := parseDNSMessage(wire)
	if err != nil {
		return RcodeFormErr, nil, err
	}
	if len(msg.Additional) == 0 {
		return RcodeBadSig, nil, errors.New("message contains no TSIG record")
	}
	tsigRR := msg.Additional[len(msg.Additional)-1]
	if tsigRR.Type != TypeTSIG || tsigRR.Class != ClassANY || tsigRR.TTL != 0 {
		return RcodeFormErr, nil, errors.New("final additional record is not a valid TSIG RR")
	}
	parsed, err := parseTSIGRData(tsigRR.RData)
	if err != nil {
		return RcodeFormErr, nil, err
	}
	if CanonicalFQDN(tsigRR.Name) != CanonicalFQDN(expectedKeyName) {
		return RcodeBadKey, nil, fmt.Errorf("unexpected TSIG key name %q", tsigRR.Name)
	}
	algCanon, hashFn, err := resolveTSIGAlgorithm(parsed.Algorithm)
	if err != nil {
		return RcodeBadAlg, nil, err
	}

	nowSec := now.UTC().Unix()
	diff := nowSec - int64(parsed.TimeSigned)
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(parsed.Fudge) {
		return RcodeBadTime, nil, errors.New("TSIG timestamp outside fudge window")
	}

	unsigned := make([]byte, tsigRR.Offset)
	copy(unsigned, wire[:tsigRR.Offset])
	binary.BigEndian.PutUint16(unsigned[0:2], parsed.OrigID)
	arCount := binary.BigEndian.Uint16(unsigned[10:12])
	if arCount == 0 {
		return RcodeFormErr, nil, errors.New("invalid ARCOUNT in TSIG message")
	}
	binary.BigEndian.PutUint16(unsigned[10:12], arCount-1)

	keyWire, err := encodeDNSName(CanonicalFQDN(tsigRR.Name))
	if err != nil {
		return RcodeFormErr, nil, err
	}
	algWire, err := encodeDNSName(algCanon)
	if err != nil {
		return RcodeFormErr, nil, err
	}
	tsigVars := encodeTSIGVariables(keyWire, algWire, parsed.TimeSigned, parsed.Fudge, parsed.Error, parsed.OtherData)

	mac := hmac.New(hashFn, key)
	mac.Write(unsigned)
	mac.Write(tsigVars)
	expectedMAC := mac.Sum(nil)

	if !hmac.Equal(expectedMAC, parsed.MAC) {
		return RcodeBadSig, nil, errors.New("TSIG HMAC signature mismatch")
	}
	return 0, parsed.MAC, nil
}

func verifyTSIGResponse(wire []byte, tsigRR *dnsRR, parsed *tsigRData, reqMAC []byte, expectedKeyName, expectedAlgCanon string, expectedOrigID uint16, key []byte, now time.Time) error {
	if tsigRR.Class != ClassANY || tsigRR.TTL != 0 {
		return errors.New("response TSIG RR must have ClassANY and TTL 0")
	}
	if CanonicalFQDN(tsigRR.Name) != CanonicalFQDN(expectedKeyName) {
		return fmt.Errorf("unexpected response TSIG key name %q", tsigRR.Name)
	}
	algCanon, hashFn, err := resolveTSIGAlgorithm(parsed.Algorithm)
	if err != nil {
		return err
	}
	if algCanon != CanonicalFQDN(expectedAlgCanon) {
		return fmt.Errorf("response TSIG algorithm %q does not match request algorithm %q", algCanon, expectedAlgCanon)
	}
	if parsed.OrigID != expectedOrigID {
		return fmt.Errorf("response TSIG OrigID %d does not match request ID %d", parsed.OrigID, expectedOrigID)
	}
	nowSec := now.UTC().Unix()
	diff := nowSec - int64(parsed.TimeSigned)
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(parsed.Fudge) {
		return errors.New("response TSIG timestamp outside fudge window")
	}

	unsigned := make([]byte, tsigRR.Offset)
	copy(unsigned, wire[:tsigRR.Offset])
	binary.BigEndian.PutUint16(unsigned[0:2], parsed.OrigID)
	arCount := binary.BigEndian.Uint16(unsigned[10:12])
	if arCount == 0 {
		return errors.New("invalid ARCOUNT in TSIG response")
	}
	binary.BigEndian.PutUint16(unsigned[10:12], arCount-1)

	keyWire, err := encodeDNSName(CanonicalFQDN(tsigRR.Name))
	if err != nil {
		return err
	}
	algWire, err := encodeDNSName(algCanon)
	if err != nil {
		return err
	}
	tsigVars := encodeTSIGVariables(keyWire, algWire, parsed.TimeSigned, parsed.Fudge, parsed.Error, parsed.OtherData)

	var reqMACLen [2]byte
	binary.BigEndian.PutUint16(reqMACLen[:], uint16(len(reqMAC)))

	mac := hmac.New(hashFn, key)
	mac.Write(reqMACLen[:])
	mac.Write(reqMAC)
	mac.Write(unsigned)
	mac.Write(tsigVars)
	expectedMAC := mac.Sum(nil)

	if !hmac.Equal(expectedMAC, parsed.MAC) {
		return errors.New("response TSIG HMAC signature mismatch")
	}
	return nil
}

func appendUint48(dst []byte, v uint64) []byte {
	return append(dst,
		byte(v>>40),
		byte(v>>32),
		byte(v>>24),
		byte(v>>16),
		byte(v>>8),
		byte(v),
	)
}

func readUint48(b []byte) uint64 {
	return uint64(b[0])<<40 |
		uint64(b[1])<<32 |
		uint64(b[2])<<24 |
		uint64(b[3])<<16 |
		uint64(b[4])<<8 |
		uint64(b[5])
}
