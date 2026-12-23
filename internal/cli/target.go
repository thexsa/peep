package cli

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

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
	// If user explicitly provided a port (e.g. host:99999), still validate host cleanly.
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
