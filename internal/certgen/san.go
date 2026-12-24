package certgen

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math"
	"net"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SubjectSpec defines X.509 Distinguished Name fields for certificates and CSRs.
type SubjectSpec struct {
	CommonName         string `json:"common_name,omitempty"`
	Organization       string `json:"organization,omitempty"`
	OrganizationalUnit string `json:"organizational_unit,omitempty"`
	Country            string `json:"country,omitempty"`
	Province           string `json:"province,omitempty"`
	Locality           string `json:"locality,omitempty"`
	SerialNumber       string `json:"serial_number,omitempty"`
}

// ToPKIX converts SubjectSpec into a standard pkix.Name, omitting empty fields.
func (s SubjectSpec) ToPKIX() pkix.Name {
	name := pkix.Name{
		CommonName:   strings.TrimSpace(s.CommonName),
		SerialNumber: strings.TrimSpace(s.SerialNumber),
	}
	if v := strings.TrimSpace(s.Organization); v != "" {
		name.Organization = []string{v}
	}
	if v := strings.TrimSpace(s.OrganizationalUnit); v != "" {
		name.OrganizationalUnit = []string{v}
	}
	if v := strings.TrimSpace(s.Country); v != "" {
		name.Country = []string{v}
	}
	if v := strings.TrimSpace(s.Province); v != "" {
		name.Province = []string{v}
	}
	if v := strings.TrimSpace(s.Locality); v != "" {
		name.Locality = []string{v}
	}
	return name
}

// SANSet holds classified and deduplicated Subject Alternative Names.
type SANSet struct {
	DNSNames         []string   `json:"dns_names,omitempty"`
	IPAddresses      []net.IP   `json:"-"`
	IPAddressStrings []string   `json:"ip_addresses,omitempty"`
	URIs             []*url.URL `json:"-"`
	URIStrings       []string   `json:"uris,omitempty"`
	EmailAddresses   []string   `json:"email_addresses,omitempty"`
}

// IsEmpty reports whether the SANSet contains no SAN entries of any type.
func (s SANSet) IsEmpty() bool {
	return len(s.DNSNames) == 0 && len(s.IPAddresses) == 0 && len(s.IPAddressStrings) == 0 &&
		len(s.URIs) == 0 && len(s.URIStrings) == 0 && len(s.EmailAddresses) == 0
}

// HasHostSAN reports whether at least one DNS or IP SAN is present.
func (s SANSet) HasHostSAN() bool {
	return len(s.DNSNames) > 0 || len(s.IPAddresses) > 0 || len(s.IPAddressStrings) > 0
}

// PrimaryHost returns the first DNS SAN, or the first IP SAN if no DNS SAN exists.
func (s SANSet) PrimaryHost() string {
	if len(s.DNSNames) > 0 {
		return s.DNSNames[0]
	}
	if len(s.IPAddressStrings) > 0 {
		return s.IPAddressStrings[0]
	}
	if len(s.IPAddresses) > 0 {
		return s.IPAddresses[0].String()
	}
	return ""
}

// privateLocalWildcardTLDs lists reserved local/internal single-label TLDs
// where a single-suffix wildcard (such as *.local or *.localhost) is permitted
// for local development and private labs. Public TLDs (such as *.com) require
// at least two labels after "*.".
var privateLocalWildcardTLDs = map[string]bool{
	"local":     true,
	"localhost": true,
	"internal":  true,
	"test":      true,
	"lan":       true,
	"home":      true,
	"corp":      true,
	"example":   true,
	"invalid":   true,
}

// ClassifySANs parses, validates, normalizes, and deduplicates SAN inputs
// (preserving order). Inputs may be bare values (example.com, *.example.com,
// 192.0.2.10, ::1, spiffe://cluster.local/ns/prod/sa/api, ops@example.com)
// or explicitly prefixed with DNS:, IP:, URI:, or email: (case-insensitive).
func ClassifySANs(inputs []string) (SANSet, error) {
	var out SANSet
	seenDNS := make(map[string]bool)
	seenIP := make(map[string]bool)
	seenURI := make(map[string]bool)
	seenEmail := make(map[string]bool)

	for _, raw := range inputs {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}

		kind, val := splitExplicitSANPrefix(entry)
		if kind != "" {
			val = strings.TrimSpace(val)
			if val == "" {
				return SANSet{}, fmt.Errorf("empty %s SAN value in %q", kind, raw)
			}
		} else {
			kind, val = inferSANKind(entry)
		}

		switch kind {
		case "DNS":
			norm, err := normalizeAndValidateDNS(val)
			if err != nil {
				return SANSet{}, fmt.Errorf("invalid DNS SAN %q: %w", raw, err)
			}
			if !seenDNS[norm] {
				seenDNS[norm] = true
				out.DNSNames = append(out.DNSNames, norm)
			}

		case "IP":
			ip, canonical, err := normalizeAndValidateIP(val)
			if err != nil {
				return SANSet{}, fmt.Errorf("invalid IP SAN %q: %w", raw, err)
			}
			if !seenIP[canonical] {
				seenIP[canonical] = true
				out.IPAddresses = append(out.IPAddresses, ip)
				out.IPAddressStrings = append(out.IPAddressStrings, canonical)
			}

		case "URI":
			u, canonical, err := normalizeAndValidateURI(val)
			if err != nil {
				return SANSet{}, fmt.Errorf("invalid URI SAN %q: %w", raw, err)
			}
			if !seenURI[canonical] {
				seenURI[canonical] = true
				out.URIs = append(out.URIs, u)
				out.URIStrings = append(out.URIStrings, canonical)
			}

		case "EMAIL":
			email, err := normalizeAndValidateEmail(val)
			if err != nil {
				return SANSet{}, fmt.Errorf("invalid email SAN %q: %w", raw, err)
			}
			if !seenEmail[email] {
				seenEmail[email] = true
				out.EmailAddresses = append(out.EmailAddresses, email)
			}

		default:
			return SANSet{}, fmt.Errorf("unsupported SAN type %q in %q", kind, raw)
		}
	}

	return out, nil
}

// ExtractSpecFromCert extracts SubjectSpec and SANSet from an existing X.509
// certificate (powering CSR regeneration via --from-cert).
func ExtractSpecFromCert(cert *x509.Certificate) (SubjectSpec, SANSet) {
	if cert == nil {
		return SubjectSpec{}, SANSet{}
	}

	subj := SubjectSpec{
		CommonName:   cert.Subject.CommonName,
		SerialNumber: cert.Subject.SerialNumber,
	}
	if len(cert.Subject.Organization) > 0 {
		subj.Organization = cert.Subject.Organization[0]
	}
	if len(cert.Subject.OrganizationalUnit) > 0 {
		subj.OrganizationalUnit = cert.Subject.OrganizationalUnit[0]
	}
	if len(cert.Subject.Country) > 0 {
		subj.Country = cert.Subject.Country[0]
	}
	if len(cert.Subject.Province) > 0 {
		subj.Province = cert.Subject.Province[0]
	}
	if len(cert.Subject.Locality) > 0 {
		subj.Locality = cert.Subject.Locality[0]
	}

	var sans SANSet
	seenDNS := make(map[string]bool)
	for _, d := range cert.DNSNames {
		if d != "" && !seenDNS[d] {
			seenDNS[d] = true
			sans.DNSNames = append(sans.DNSNames, d)
		}
	}

	seenIP := make(map[string]bool)
	for _, ip := range cert.IPAddresses {
		if ip == nil {
			continue
		}
		norm := canonicalIP(ip)
		s := norm.String()
		if !seenIP[s] {
			seenIP[s] = true
			sans.IPAddresses = append(sans.IPAddresses, norm)
			sans.IPAddressStrings = append(sans.IPAddressStrings, s)
		}
	}

	seenURI := make(map[string]bool)
	for _, u := range cert.URIs {
		if u == nil {
			continue
		}
		s := u.String()
		if s != "" && !seenURI[s] {
			seenURI[s] = true
			cp := *u
			sans.URIs = append(sans.URIs, &cp)
			sans.URIStrings = append(sans.URIStrings, s)
		}
	}

	seenEmail := make(map[string]bool)
	for _, e := range cert.EmailAddresses {
		if e != "" && !seenEmail[e] {
			seenEmail[e] = true
			sans.EmailAddresses = append(sans.EmailAddresses, e)
		}
	}

	return subj, sans
}

// normalizeSANSet ensures typed slices (IPAddresses, URIs) and string slices
// (IPAddressStrings, URIStrings) are hydrated and deduplicated cleanly when
// callers construct a SANSet directly.
func normalizeSANSet(in SANSet) (SANSet, error) {
	var out SANSet
	seenDNS := make(map[string]bool)
	for _, d := range in.DNSNames {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		norm, err := normalizeAndValidateDNS(d)
		if err != nil {
			return SANSet{}, fmt.Errorf("invalid DNS SAN %q: %w", d, err)
		}
		if !seenDNS[norm] {
			seenDNS[norm] = true
			out.DNSNames = append(out.DNSNames, norm)
		}
	}

	seenIP := make(map[string]bool)
	for _, ip := range in.IPAddresses {
		if ip == nil {
			continue
		}
		norm := canonicalIP(ip)
		s := norm.String()
		if !seenIP[s] {
			seenIP[s] = true
			out.IPAddresses = append(out.IPAddresses, norm)
			out.IPAddressStrings = append(out.IPAddressStrings, s)
		}
	}
	for _, ipStr := range in.IPAddressStrings {
		ipStr = strings.TrimSpace(ipStr)
		if ipStr == "" {
			continue
		}
		ip, s, err := normalizeAndValidateIP(ipStr)
		if err != nil {
			return SANSet{}, fmt.Errorf("invalid IP SAN %q: %w", ipStr, err)
		}
		if !seenIP[s] {
			seenIP[s] = true
			out.IPAddresses = append(out.IPAddresses, ip)
			out.IPAddressStrings = append(out.IPAddressStrings, s)
		}
	}

	seenURI := make(map[string]bool)
	for _, u := range in.URIs {
		if u == nil {
			continue
		}
		s := strings.TrimSpace(u.String())
		if s == "" {
			continue
		}
		parsed, canonical, err := normalizeAndValidateURI(s)
		if err != nil {
			return SANSet{}, fmt.Errorf("invalid URI SAN %q: %w", s, err)
		}
		if !seenURI[canonical] {
			seenURI[canonical] = true
			out.URIs = append(out.URIs, parsed)
			out.URIStrings = append(out.URIStrings, canonical)
		}
	}
	for _, uStr := range in.URIStrings {
		uStr = strings.TrimSpace(uStr)
		if uStr == "" {
			continue
		}
		parsed, canonical, err := normalizeAndValidateURI(uStr)
		if err != nil {
			return SANSet{}, fmt.Errorf("invalid URI SAN %q: %w", uStr, err)
		}
		if !seenURI[canonical] {
			seenURI[canonical] = true
			out.URIs = append(out.URIs, parsed)
			out.URIStrings = append(out.URIStrings, canonical)
		}
	}

	seenEmail := make(map[string]bool)
	for _, e := range in.EmailAddresses {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		norm, err := normalizeAndValidateEmail(e)
		if err != nil {
			return SANSet{}, fmt.Errorf("invalid email SAN %q: %w", e, err)
		}
		if !seenEmail[norm] {
			seenEmail[norm] = true
			out.EmailAddresses = append(out.EmailAddresses, norm)
		}
	}

	return out, nil
}

// mergeSANSets combines base and extra SAN sets, deduplicating while preserving order.
func mergeSANSets(base, extra SANSet) SANSet {
	var out SANSet

	seenDNS := make(map[string]bool)
	for _, list := range [][]string{base.DNSNames, extra.DNSNames} {
		for _, d := range list {
			if d != "" && !seenDNS[d] {
				seenDNS[d] = true
				out.DNSNames = append(out.DNSNames, d)
			}
		}
	}

	seenIP := make(map[string]bool)
	for _, list := range [][]net.IP{base.IPAddresses, extra.IPAddresses} {
		for _, ip := range list {
			if ip == nil {
				continue
			}
			norm := canonicalIP(ip)
			s := norm.String()
			if !seenIP[s] {
				seenIP[s] = true
				out.IPAddresses = append(out.IPAddresses, norm)
				out.IPAddressStrings = append(out.IPAddressStrings, s)
			}
		}
	}

	seenURI := make(map[string]bool)
	for _, list := range [][]*url.URL{base.URIs, extra.URIs} {
		for _, u := range list {
			if u == nil {
				continue
			}
			s := u.String()
			if s != "" && !seenURI[s] {
				seenURI[s] = true
				cp := *u
				out.URIs = append(out.URIs, &cp)
				out.URIStrings = append(out.URIStrings, s)
			}
		}
	}

	seenEmail := make(map[string]bool)
	for _, list := range [][]string{base.EmailAddresses, extra.EmailAddresses} {
		for _, e := range list {
			if e != "" && !seenEmail[e] {
				seenEmail[e] = true
				out.EmailAddresses = append(out.EmailAddresses, e)
			}
		}
	}

	return out
}

func splitExplicitSANPrefix(s string) (kind string, val string) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", s
	}
	prefix := strings.ToUpper(strings.TrimSpace(s[:idx]))
	switch prefix {
	case "DNS", "IP", "URI", "EMAIL":
		return prefix, s[idx+1:]
	default:
		return "", s
	}
}

func inferSANKind(s string) (string, string) {
	lower := strings.ToLower(s)
	if strings.Contains(s, "://") || strings.HasPrefix(lower, "urn:") || strings.HasPrefix(lower, "mailto:") {
		return "URI", s
	}

	candidateIP := s
	if len(candidateIP) >= 2 && candidateIP[0] == '[' && candidateIP[len(candidateIP)-1] == ']' {
		candidateIP = candidateIP[1 : len(candidateIP)-1]
	}
	if net.ParseIP(candidateIP) != nil {
		return "IP", candidateIP
	}

	if strings.Contains(s, "@") {
		return "EMAIL", s
	}

	return "DNS", s
}

func canonicalIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		cp := make(net.IP, net.IPv4len)
		copy(cp, v4)
		return cp
	}
	cp := make(net.IP, len(ip))
	copy(cp, ip)
	return cp
}

func normalizeAndValidateIP(val string) (net.IP, string, error) {
	s := strings.TrimSpace(val)
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		s = s[1 : len(s)-1]
	}
	if strings.Contains(s, "%") {
		return nil, "", fmt.Errorf("IPv6 zone identifiers are not permitted in X.509 IP SANs")
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, "", fmt.Errorf("not a valid IPv4 or IPv6 address")
	}
	norm := canonicalIP(ip)
	return norm, norm.String(), nil
}

func normalizeAndValidateURI(val string) (*url.URL, string, error) {
	s := strings.TrimSpace(val)
	if strings.ContainsAny(s, " \t\r\n") {
		return nil, "", fmt.Errorf("URI must not contain whitespace")
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, "", err
	}
	if u.Scheme == "" {
		return nil, "", fmt.Errorf("URI must include a scheme (e.g. spiffe:// or https://)")
	}
	if u.Host == "" && u.Opaque == "" && u.Path == "" {
		return nil, "", fmt.Errorf("URI has no authority or path")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	return u, u.String(), nil
}

func normalizeAndValidateEmail(val string) (string, error) {
	s := strings.TrimSpace(val)
	if strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("email address must not contain whitespace")
	}
	parts := strings.Split(s, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("email must be in local@domain format")
	}
	local := parts[0]
	for _, r := range local {
		if r < 0x21 || r > 0x7e {
			return "", fmt.Errorf("email local part must contain printable ASCII characters")
		}
	}
	domain, err := normalizeAndValidateDNS(parts[1])
	if err != nil {
		return "", fmt.Errorf("invalid email domain %q: %w", parts[1], err)
	}
	if strings.HasPrefix(domain, "*.") {
		return "", fmt.Errorf("wildcard domains are not permitted in email SANs")
	}
	return local + "@" + domain, nil
}

func normalizeAndValidateDNS(val string) (string, error) {
	s := strings.TrimSpace(val)
	if s == "" {
		return "", fmt.Errorf("hostname cannot be empty")
	}
	if !utf8.ValidString(s) {
		return "", fmt.Errorf("hostname contains invalid UTF-8")
	}
	if strings.ContainsAny(s, " \t\r\n/\\:@") {
		return "", fmt.Errorf("hostname contains disallowed characters")
	}

	// Normalize UTS #46 Unicode label separators to ASCII '.'.
	s = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".").Replace(s)

	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return "", fmt.Errorf("hostname must not begin or end with a dot")
	}

	labels := strings.Split(s, ".")
	isWildcard := false
	for i, lbl := range labels {
		if lbl == "" {
			return "", fmt.Errorf("hostname contains an empty label")
		}
		if strings.Contains(lbl, "*") {
			if i != 0 || lbl != "*" {
				return "", fmt.Errorf("illegal wildcard %q (wildcard '*' is only allowed as a full leftmost label)", s)
			}
			isWildcard = true
		}
	}

	if isWildcard {
		if len(labels) < 2 {
			return "", fmt.Errorf("bare wildcard '*' is not permitted")
		}
		suffixLabels := labels[1:]
		if len(suffixLabels) == 1 {
			tld := strings.ToLower(suffixLabels[0])
			if !privateLocalWildcardTLDs[tld] {
				return "", fmt.Errorf("wildcard on single-label public TLD %q is not permitted (use at least 2 labels after '*.' or a local TLD like '*.local')", s)
			}
		}
	}

	outLabels := make([]string, len(labels))
	for i, lbl := range labels {
		if isWildcard && i == 0 {
			outLabels[i] = "*"
			continue
		}
		aLabel, err := normalizeDNSLabel(lbl)
		if err != nil {
			return "", err
		}
		outLabels[i] = aLabel
	}

	result := strings.Join(outLabels, ".")
	if len(result) > 253 {
		return "", fmt.Errorf("hostname exceeds maximum DNS length of 253 bytes")
	}
	return result, nil
}

func normalizeDNSLabel(label string) (string, error) {
	isASCII := true
	for i := 0; i < len(label); i++ {
		if label[i] >= 0x80 {
			isASCII = false
			break
		}
	}

	var asciiLabel string
	if isASCII {
		asciiLabel = strings.ToLower(label)
	} else {
		lower := strings.ToLower(label)
		if strings.HasPrefix(lower, "-") || strings.HasSuffix(lower, "-") {
			return "", fmt.Errorf("DNS label %q must not begin or end with '-'", label)
		}
		for _, r := range lower {
			if unicode.IsControl(r) || unicode.IsSpace(r) {
				return "", fmt.Errorf("label %q contains whitespace or control characters", label)
			}
			if r < 0x80 && !isAllowedDNSRune(r) {
				return "", fmt.Errorf("label %q contains disallowed character %q", label, r)
			}
		}
		encoded, err := encodePunycode([]rune(lower))
		if err != nil {
			return "", fmt.Errorf("failed to Punycode-encode label %q: %w", label, err)
		}
		asciiLabel = "xn--" + encoded
	}

	if len(asciiLabel) == 0 || len(asciiLabel) > 63 {
		return "", fmt.Errorf("DNS label %q length must be between 1 and 63 bytes", asciiLabel)
	}
	if asciiLabel[0] == '-' || asciiLabel[len(asciiLabel)-1] == '-' {
		return "", fmt.Errorf("DNS label %q must not begin or end with '-'", asciiLabel)
	}
	for _, r := range asciiLabel {
		if !isAllowedDNSRune(r) {
			return "", fmt.Errorf("DNS label %q contains disallowed character %q", asciiLabel, r)
		}
	}
	return asciiLabel, nil
}

func isAllowedDNSRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
}

// encodePunycode encodes a Unicode label per RFC 3492 (Bootstring) without the "xn--" prefix.
func encodePunycode(runes []rune) (string, error) {
	const (
		base        = 36
		tmin        = 1
		tmax        = 26
		skew        = 38
		damp        = 700
		initialBias = 72
		initialN    = 128
	)

	var out strings.Builder
	for _, r := range runes {
		if r < 0x80 {
			out.WriteByte(byte(r))
		}
	}

	b := out.Len()
	h := b
	if b > 0 {
		out.WriteByte('-')
	}

	n := initialN
	delta := 0
	bias := initialBias

	for h < len(runes) {
		m := math.MaxInt32
		for _, r := range runes {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		if m-n > (math.MaxInt32-delta)/(h+1) {
			return "", fmt.Errorf("punycode overflow")
		}
		delta += (m - n) * (h + 1)
		n = m

		for _, r := range runes {
			ri := int(r)
			if ri < n {
				delta++
				if delta < 0 {
					return "", fmt.Errorf("punycode overflow")
				}
			}
			if ri == n {
				q := delta
				for k := base; ; k += base {
					t := k - bias
					if t < tmin {
						t = tmin
					} else if t > tmax {
						t = tmax
					}
					if q < t {
						break
					}
					out.WriteByte(punycodeDigit(t + (q-t)%(base-t)))
					q = (q - t) / (base - t)
				}
				out.WriteByte(punycodeDigit(q))
				bias = punycodeAdapt(delta, h+1, h == b)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}

	return out.String(), nil
}

func punycodeDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + (d - 26))
}

func punycodeAdapt(delta, numPoints int, firstTime bool) int {
	if firstTime {
		delta /= 700
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((36-1)*26)/2 {
		delta /= 35
		k += 36
	}
	return k + (36*delta)/(delta+38)
}
