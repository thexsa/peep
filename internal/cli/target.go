package cli

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const maxTargetsInputBytes = 1 * 1024 * 1024 // 1 MB safety cap for --targets files/stdin

// resolvedEndpoint holds the logical verification target alongside the actual
// TCP dial address and TLS SNI override when --sni or --connect-to is used.
type resolvedEndpoint struct {
	TargetHost     string
	TargetPort     string
	DialHost       string
	DialPort       string
	VerifyHost     string
	SNIHost        string
	SNIOverride    string
	ConnectToLabel string
}

// resolveTargetEndpoint parses rawTarget and applies optional --sni and --connect-to overrides.
func resolveTargetEndpoint(rawTarget, sniOverride, connectToOverride string) (resolvedEndpoint, error) {
	targetHost, targetPort, err := parseAndValidateTarget(rawTarget)
	if err != nil {
		return resolvedEndpoint{}, err
	}

	ep := resolvedEndpoint{
		TargetHost: targetHost,
		TargetPort: targetPort,
		DialHost:   targetHost,
		DialPort:   targetPort,
		VerifyHost: targetHost,
		SNIHost:    targetHost,
	}

	if strings.TrimSpace(connectToOverride) != "" {
		dHost, dPort, cErr := parseConnectTo(connectToOverride, targetPort)
		if cErr != nil {
			return resolvedEndpoint{}, cErr
		}
		ep.DialHost = dHost
		ep.DialPort = dPort
		ep.ConnectToLabel = net.JoinHostPort(dHost, dPort)
	}

	if strings.TrimSpace(sniOverride) != "" {
		cleanSNI, sErr := validateSNIOverride(sniOverride)
		if sErr != nil {
			return resolvedEndpoint{}, sErr
		}
		ep.VerifyHost = cleanSNI
		ep.SNIHost = cleanSNI
		ep.SNIOverride = cleanSNI
	}

	return ep, nil
}

// parseConnectTo parses --connect-to <host[:port]>, defaulting port to defaultPort
// when omitted so `peep api.example.com:8443 --connect-to 10.20.30.44` dials port 8443.
func parseConnectTo(rawConnectTo, defaultPort string) (string, string, error) {
	trimmed := strings.TrimSpace(rawConnectTo)
	if trimmed == "" {
		return "", "", fmt.Errorf("invalid --connect-to: host cannot be empty")
	}
	if defaultPort == "" {
		defaultPort = "443"
	}

	// Bracketed IPv6 without port: [2001:db8::1] or [2001:db8::1]:
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]:") {
		inner := trimmed[1 : len(trimmed)-2]
		if err := validateHost(inner); err != nil {
			return "", "", fmt.Errorf("invalid --connect-to: %w", err)
		}
		return inner, defaultPort, nil
	}
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		inner := trimmed[1 : len(trimmed)-1]
		if err := validateHost(inner); err != nil {
			return "", "", fmt.Errorf("invalid --connect-to: %w", err)
		}
		return inner, defaultPort, nil
	}

	// Bare IPv4 or bare/zoned IPv6 without port
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return trimmed, defaultPort, nil
	}
	if ip := net.ParseIP(trimmed); ip != nil {
		return trimmed, defaultPort, nil
	}

	// Single trailing colon: "10.20.30.44:" or "backend.internal:"
	if strings.Count(trimmed, ":") == 1 && strings.HasSuffix(trimmed, ":") {
		host := strings.TrimSuffix(trimmed, ":")
		if err := validateHost(host); err != nil {
			return "", "", fmt.Errorf("invalid --connect-to: %w", err)
		}
		return host, defaultPort, nil
	}

	// Host with explicit port (e.g. "10.20.30.44:8443" or "[2001:db8::1]:8443")
	if strings.Contains(trimmed, ":") {
		host, port, err := net.SplitHostPort(trimmed)
		if err != nil {
			return "", "", fmt.Errorf("invalid --connect-to %q: %w", rawConnectTo, err)
		}
		if err := validateHost(host); err != nil {
			return "", "", fmt.Errorf("invalid --connect-to: %w", err)
		}
		if port == "" {
			port = defaultPort
		}
		p, pErr := strconv.Atoi(port)
		if pErr != nil || p < 1 || p > 65535 {
			return "", "", fmt.Errorf("invalid --connect-to port %q: must be an integer between 1 and 65535", port)
		}
		return host, port, nil
	}

	// Bare hostname without port
	if err := validateHost(trimmed); err != nil {
		return "", "", fmt.Errorf("invalid --connect-to: %w", err)
	}
	return trimmed, defaultPort, nil
}

// validateSNIOverride validates --sni <hostname> (supporting DNS names, Punycode,
// or IP literals for SAN checks while rejecting ports, non-ASCII IDNs, and control chars).
func validateSNIOverride(rawSNI string) (string, error) {
	s := strings.TrimSpace(rawSNI)
	if s == "" {
		return "", fmt.Errorf("invalid --sni: hostname cannot be empty")
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	if err := validateHost(s); err != nil {
		return "", fmt.Errorf("invalid --sni: %w", err)
	}
	// Reject host:port (unless s is a valid IPv6 literal)
	if strings.Contains(s, ":") {
		if _, err := netip.ParseAddr(s); err != nil && net.ParseIP(s) == nil {
			return "", fmt.Errorf("invalid --sni %q: specify hostname only without a port", rawSNI)
		}
	}
	return s, nil
}

// resolveLocalFileTarget checks whether explicitFileFlag or positional rawArg refers
// to a local PEM/DER certificate file on disk.
func resolveLocalFileTarget(rawArg, explicitFileFlag string) (string, bool, error) {
	if strings.TrimSpace(explicitFileFlag) != "" {
		expanded := expandTildePath(strings.TrimSpace(explicitFileFlag))
		info, err := os.Stat(expanded)
		if err != nil {
			return "", true, fmt.Errorf("cannot access certificate file %q: %w", explicitFileFlag, err)
		}
		if info.IsDir() {
			return "", true, fmt.Errorf("certificate path %q is a directory", explicitFileFlag)
		}
		return expanded, true, nil
	}

	trimmed := strings.TrimSpace(rawArg)
	if trimmed == "" {
		return "", false, nil
	}

	if hasExplicitFilePathPrefix(trimmed) {
		expanded := expandTildePath(trimmed)
		info, err := os.Stat(expanded)
		if err != nil {
			return "", true, fmt.Errorf("cannot access certificate file %q: %w", trimmed, err)
		}
		if info.IsDir() {
			return "", true, fmt.Errorf("certificate path %q is a directory", trimmed)
		}
		return expanded, true, nil
	}

	if hasCertFileExtension(trimmed) {
		expanded := expandTildePath(trimmed)
		if info, err := os.Stat(expanded); err == nil && info.Mode().IsRegular() {
			return expanded, true, nil
		}
	}

	return "", false, nil
}

func hasExplicitFilePathPrefix(s string) bool {
	if strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~/") ||
		strings.HasPrefix(s, `.\`) || strings.HasPrefix(s, `..\`) ||
		strings.HasPrefix(s, `~\`) {
		return true
	}
	// Windows drive-letter path: C:\... or C:/...
	if len(s) >= 3 && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) &&
		s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	return false
}

func hasCertFileExtension(s string) bool {
	ext := strings.ToLower(filepath.Ext(s))
	switch ext {
	case ".pem", ".crt", ".cer", ".der", ".csr", ".req", ".p7b", ".p7c":
		return true
	default:
		return false
	}
}

func expandTildePath(p string) string {
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// collectTargets merges positional arguments with entries read from --targets <file|->.
func collectTargets(positional []string, targetsPath string) ([]string, error) {
	var out []string
	for _, p := range positional {
		out = append(out, p)
	}

	if strings.TrimSpace(targetsPath) == "" {
		return out, nil
	}

	var (
		r      io.Reader
		closer io.Closer
	)
	if strings.TrimSpace(targetsPath) == "-" {
		r = os.Stdin
	} else {
		expanded := expandTildePath(strings.TrimSpace(targetsPath))
		f, err := os.Open(expanded)
		if err != nil {
			return nil, fmt.Errorf("cannot open --targets file %q: %w", targetsPath, err)
		}
		r = f
		closer = f
	}
	if closer != nil {
		defer closer.Close()
	}

	fromFile, err := parseTargetsFromReader(r)
	if err != nil {
		return nil, err
	}
	out = append(out, fromFile...)
	if len(out) == 0 {
		return nil, fmt.Errorf("no targets found in --targets %q", targetsPath)
	}
	return out, nil
}

func parseTargetsFromReader(r io.Reader) ([]string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxTargetsInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read --targets input: %w", err)
	}
	if len(raw) > maxTargetsInputBytes {
		return nil, fmt.Errorf("--targets input exceeded 1 MB safety limit")
	}

	var targets []string
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip inline trailing comment preceded by whitespace (preserving URL #fragments)
		for i := 1; i < len(line); i++ {
			if line[i] == '#' && (line[i-1] == ' ' || line[i-1] == '\t') {
				line = strings.TrimSpace(line[:i])
				break
			}
		}
		if line != "" {
			targets = append(targets, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("failed to parse --targets lines: %w", err)
	}
	return targets, nil
}

// parseTarget extracts a clean host and port (defaulting to "443") from a user
// target string. Supports hostnames, IPv4, bracketed IPv6 ([2001:db8::1]:8443 or
// [2001:db8::1]), bare/zoned IPv6 (2001:db8::1, ::1, fe80::1%en0), and URLs.
func parseTarget(target string) (string, string) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", "443"
	}

	// Case-insensitive scheme prefix removal (https://, http://, or other scheme://)
	if idx := strings.Index(target, "://"); idx > 0 {
		scheme := target[:idx]
		if isValidSchemePrefix(scheme) {
			target = target[idx+3:]
		}
	}

	// Strip URL path, query string, or fragment
	if idx := strings.IndexAny(target, "/?#"); idx != -1 {
		target = target[:idx]
	}

	if target == "" {
		return "", "443"
	}

	// Bracketed IPv6 with trailing empty colon: [2001:db8::1]:
	if strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]:") {
		inner := target[1 : len(target)-2]
		if inner != "" {
			return inner, "443"
		}
	}

	// Bracketed IPv6 without port: [2001:db8::1] or [fe80::1%en0]
	if strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]") {
		inner := target[1 : len(target)-1]
		if inner != "" {
			return inner, "443"
		}
	}

	// Bare IPv4 or bare/zoned IPv6 without port (e.g. 2001:db8::1, ::1, fe80::1%en0, 192.0.2.1)
	if _, err := netip.ParseAddr(target); err == nil {
		return target, "443"
	}
	if ip := net.ParseIP(target); ip != nil {
		return target, "443"
	}

	// Single trailing colon with empty port: "example.com:"
	if strings.Count(target, ":") == 1 && strings.HasSuffix(target, ":") {
		return strings.TrimSuffix(target, ":"), "443"
	}

	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return target, "443"
	}
	if port == "" {
		return host, "443"
	}
	return host, port
}

func isValidSchemePrefix(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// parseHostOnly extracts just the host portion (stripping any scheme, path,
// brackets, or port) for multi-port scanners like portscan and find-certs.
func parseHostOnly(target string) string {
	host, _ := parseTarget(target)
	return host
}

// parseAndValidateTarget parses target and validates that host is non-empty,
// ASCII/Punycode-safe, and port is in 1..65535.
func parseAndValidateTarget(target string) (string, string, error) {
	if strings.TrimSpace(target) == "" {
		return "", "", fmt.Errorf("invalid target: host cannot be empty")
	}
	host, port := parseTarget(target)
	if err := validateHost(host); err != nil {
		return "", "", err
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", "", fmt.Errorf("invalid port %q: must be an integer between 1 and 65535", port)
	}
	return host, port, nil
}

// parseAndValidateHostOnly parses target for multi-port commands and validates the host.
func parseAndValidateHostOnly(target string) (string, error) {
	if strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("invalid target: host cannot be empty")
	}
	host := parseHostOnly(target)
	if err := validateHost(host); err != nil {
		return "", err
	}
	return host, nil
}

func validateHost(host string) error {
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("invalid target: host cannot be empty")
	}
	for _, r := range host {
		if r > 0x7f {
			return fmt.Errorf("non-ASCII internationalized hostname %q is not supported directly; convert to ASCII Punycode (xn--...) first", host)
		}
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("invalid target %q: contains whitespace or control characters", host)
		}
	}
	if strings.ContainsAny(host, "[]") {
		return fmt.Errorf("invalid target host %q: malformed brackets", host)
	}
	if strings.Contains(host, ":") {
		if _, err := netip.ParseAddr(host); err != nil && net.ParseIP(host) == nil {
			return fmt.Errorf("invalid target host %q: malformed host or port", host)
		}
	}
	return nil
}

// isTransientSocketError reports whether err indicates temporary socket/FD
// exhaustion (EMFILE, ENFILE, WSAENOBUFS, ephemeral port exhaustion) that
// warrants a brief retry rather than treating the port as closed.
func isTransientSocketError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "too many open files") ||
		strings.Contains(lower, "no buffer space available") ||
		strings.Contains(lower, "only one usage of each socket address") ||
		strings.Contains(lower, "cannot assign requested address")
}
