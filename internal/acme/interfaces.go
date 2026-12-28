package acme

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const maxSecretFileBytes = 1 * 1024 * 1024 // 1 MiB safety limit for file:// secret refs

// SecretResolver resolves secret references such as env://, file://, or vault://
// into plaintext strings or raw bytes. Concrete implementations (e.g., HashiCorp Vault)
// are wired in by the CLI layer without coupling core ACME logic to Vault SDKs.
type SecretResolver interface {
	Resolve(ctx context.Context, ref string) (string, error)
	ResolveBytes(ctx context.Context, ref string) ([]byte, error)
}

// DNSChallenger abstracts a DNS-01 provider capable of creating and cleaning up
// _acme-challenge TXT records.
type DNSChallenger interface {
	Name() string
	Present(ctx context.Context, fqdn, value string) error
	CleanUp(ctx context.Context, fqdn, value string) error
	CheckConfig(ctx context.Context) error
}

// DNSPropagationFunc waits until the expected TXT record value is observable in DNS
// for the target domain (or its CNAME alias) and returns the resolved challenge FQDN.
type DNSPropagationFunc func(ctx context.Context, domain, cnameAlias, expectedValue string) (fqdn string, err error)

// ChallengeFQDNFunc computes the DNS FQDN (with trailing dot) where the DNS-01 TXT
// record should be presented for domain, honoring any CNAME alias delegation.
type ChallengeFQDNFunc func(ctx context.Context, domain, cnameAlias string) (string, error)

// DNSProviderFactory constructs a concrete DNSChallenger from DNSConfig and a SecretResolver.
type DNSProviderFactory func(cfg DNSConfig, resolver SecretResolver) (DNSChallenger, error)

// LiteralResolver is the default SecretResolver fallback when no external secret backend
// (such as Vault) is configured. It supports env://, file://, and literal strings.
type LiteralResolver struct{}

// EnsureResolver returns r if non-nil, otherwise a LiteralResolver fallback.
func EnsureResolver(r SecretResolver) SecretResolver {
	if r != nil {
		return r
	}
	return LiteralResolver{}
}

// Resolve resolves ref as env://VAR, file:///path, or a literal string.
// vault:// references return a clear error directing the caller to configure Vault.
func (LiteralResolver) Resolve(ctx context.Context, ref string) (string, error) {
	if ref == "" {
		return "", nil
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	switch {
	case strings.HasPrefix(ref, "vault://"):
		return "", fmt.Errorf("vault:// secret reference requires a configured Vault secret resolver")
	case strings.HasPrefix(ref, "env://"):
		varName := strings.TrimSpace(strings.TrimPrefix(ref, "env://"))
		if varName == "" {
			return "", fmt.Errorf("invalid env:// secret reference: empty variable name")
		}
		val, ok := os.LookupEnv(varName)
		if !ok || val == "" {
			return "", fmt.Errorf("environment variable %q referenced by secret is unset or empty", varName)
		}
		return val, nil
	case strings.HasPrefix(ref, "file://"):
		raw, err := readSecretFile(strings.TrimPrefix(ref, "file://"))
		if err != nil {
			return "", err
		}
		return strings.TrimRight(string(raw), "\r\n"), nil
	default:
		return ref, nil
	}
}

// ResolveBytes resolves ref as raw bytes. For file:// references, file contents are returned
// without stripping newlines so binary or PEM/JSON payloads stay intact.
func (LiteralResolver) ResolveBytes(ctx context.Context, ref string) ([]byte, error) {
	if ref == "" {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.HasPrefix(ref, "file://") {
		return readSecretFile(strings.TrimPrefix(ref, "file://"))
	}
	s, err := (LiteralResolver{}).Resolve(ctx, ref)
	if err != nil {
		return nil, err
	}
	return []byte(s), nil
}

func readSecretFile(path string) ([]byte, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("invalid file:// secret reference: empty path")
	}
	if runtime.GOOS == "windows" && len(path) >= 3 && path[0] == '/' && path[2] == ':' {
		path = path[1:]
	}
	if strings.HasPrefix(path, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(path, `~\`)) {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("cannot resolve home directory for secret file %q: %w", path, err)
		}
		path = filepath.Join(home, path[2:])
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("cannot access secret file %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("secret file path %q is a directory", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open secret file %q: %w", path, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read secret file %q: %w", path, err)
	}
	if len(raw) > maxSecretFileBytes {
		return nil, fmt.Errorf("secret file %q exceeded 1 MiB safety limit", path)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("secret file %q is empty", path)
	}
	return raw, nil
}

// DefaultChallengeFQDN returns the standard RFC 8555 DNS-01 FQDN for domain,
// stripping any wildcard prefix ("*.") and honoring cnameAlias if provided.
func DefaultChallengeFQDN(_ context.Context, domain, cnameAlias string) (string, error) {
	if alias := strings.TrimSpace(cnameAlias); alias != "" {
		alias = strings.TrimSuffix(alias, ".")
		if alias == "" {
			return "", fmt.Errorf("invalid DNS CNAME alias %q", cnameAlias)
		}
		return strings.ToLower(alias) + ".", nil
	}
	clean := strings.TrimSpace(domain)
	clean = strings.TrimPrefix(clean, "*.")
	clean = strings.TrimSuffix(clean, ".")
	if clean == "" {
		return "", fmt.Errorf("invalid domain %q for DNS-01 challenge", domain)
	}
	return "_acme-challenge." + strings.ToLower(clean) + ".", nil
}

// DefaultWaitDNSPropagation returns a standard-library DNSPropagationFunc that polls
// TXT records via the given resolvers (or system default resolver when empty) until
// expectedValue is observed or timeout expires.
func DefaultWaitDNSPropagation(resolvers []string, timeout, interval time.Duration) DNSPropagationFunc {
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}

	return func(ctx context.Context, domain, cnameAlias, expectedValue string) (string, error) {
		fqdn, err := DefaultChallengeFQDN(ctx, domain, cnameAlias)
		if err != nil {
			return "", err
		}
		lookupName := strings.TrimSuffix(fqdn, ".")

		deadlineCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		targets := normalizeResolvers(resolvers)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		var lastErr error
		for {
			found, err := checkTXTRecord(deadlineCtx, lookupName, expectedValue, targets)
			if found {
				return fqdn, nil
			}
			if err != nil {
				lastErr = err
			}

			select {
			case <-deadlineCtx.Done():
				if lastErr != nil && !errors.Is(deadlineCtx.Err(), context.Canceled) {
					return fqdn, fmt.Errorf("timed out waiting for DNS TXT propagation at %s: %w (last lookup error: %v)", fqdn, deadlineCtx.Err(), lastErr)
				}
				return fqdn, fmt.Errorf("timed out waiting for DNS TXT propagation at %s: %w", fqdn, deadlineCtx.Err())
			case <-ticker.C:
			}
		}
	}
}

func normalizeResolvers(resolvers []string) []string {
	var out []string
	for _, r := range resolvers {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(r); err != nil {
			r = net.JoinHostPort(strings.Trim(r, "[]"), "53")
		}
		out = append(out, r)
	}
	return out
}

func checkTXTRecord(ctx context.Context, name, expected string, resolvers []string) (bool, error) {
	if len(resolvers) == 0 {
		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		txts, err := net.DefaultResolver.LookupTXT(lookupCtx, name)
		if err != nil {
			return false, err
		}
		for _, txt := range txts {
			if strings.TrimSpace(txt) == expected {
				return true, nil
			}
		}
		return false, nil
	}

	var lastErr error
	for _, addr := range resolvers {
		rAddr := addr
		res := &net.Resolver{
			PreferGo: true,
			Dial: func(dCtx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 5 * time.Second}
				return d.DialContext(dCtx, network, rAddr)
			},
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		txts, err := res.LookupTXT(lookupCtx, name)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		matched := false
		for _, txt := range txts {
			if strings.TrimSpace(txt) == expected {
				matched = true
				break
			}
		}
		if !matched {
			return false, nil
		}
	}
	if lastErr != nil {
		return false, lastErr
	}
	return true, nil
}
