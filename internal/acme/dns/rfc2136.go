package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/thexsa/peep/internal/acme/secrets"
)

// RFC2136Provider manages DNS-01 TXT records using RFC 2136 Dynamic DNS UPDATE
// and optional RFC 8945 TSIG authentication with in-memory secret resolution.
type RFC2136Provider struct {
	cfg      ProviderConfig
	resolver *secrets.Resolver
	server   string
	ttl      uint32
}

func newRFC2136Provider(cfg ProviderConfig, resolver *secrets.Resolver) (*RFC2136Provider, error) {
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return nil, errors.New("rfc2136 provider requires host (DNS server hostname or host:port)")
	}
	server := host
	if _, _, err := net.SplitHostPort(server); err != nil {
		port := cfg.Port
		if port <= 0 {
			port = 53
		}
		server = net.JoinHostPort(strings.Trim(server, "[]"), strconv.Itoa(port))
	}
	return &RFC2136Provider{
		cfg:      cfg,
		resolver: resolver,
		server:   server,
		ttl:      uint32(effectiveTTL(cfg.TTL)),
	}, nil
}

func (p *RFC2136Provider) Name() string { return "rfc2136" }

func (p *RFC2136Provider) resolveTSIG(ctx context.Context) (keyName string, keyBytes []byte, alg string, err error) {
	keyName, err = resolveSecretOrEnvString(ctx, p.resolver, p.cfg.TSIGKeyName, "PEEP_DNS_TSIG_KEY_NAME", "RFC2136_TSIG_KEY")
	if err != nil {
		return "", nil, "", fmt.Errorf("rfc2136 TSIG key name resolution failed: %w", err)
	}
	keyName = strings.TrimSpace(keyName)

	rawSecret, err := resolveSecretOrEnvBytes(ctx, p.resolver, p.cfg.TSIGSecret, "PEEP_DNS_TSIG_SECRET", "RFC2136_TSIG_SECRET")
	if err != nil {
		return "", nil, "", fmt.Errorf("rfc2136 TSIG secret resolution failed: %w", err)
	}
	defer secrets.ZeroBytes(rawSecret)

	alg, err = resolveSecretOrEnvString(ctx, p.resolver, p.cfg.TSIGAlgorithm, "PEEP_DNS_TSIG_ALGORITHM", "RFC2136_TSIG_ALGORITHM")
	if err != nil {
		return "", nil, "", fmt.Errorf("rfc2136 TSIG algorithm resolution failed: %w", err)
	}
	alg = strings.TrimSpace(alg)
	if alg == "" {
		alg = "hmac-sha256"
	}

	if keyName == "" && len(rawSecret) == 0 {
		// Unsigned RFC 2136 update (e.g. internal IP-ACL protected BIND/AD zone).
		return "", nil, "", nil
	}
	if keyName == "" || len(rawSecret) == 0 {
		return "", nil, "", errors.New("rfc2136 requires both tsig_key_name and tsig_secret when TSIG is enabled")
	}

	if _, _, err := resolveTSIGAlgorithm(alg); err != nil {
		return "", nil, "", err
	}

	keyBytes, err = DecodeTSIGSecretBytes(rawSecret)
	if err != nil {
		return "", nil, "", err
	}
	return keyName, keyBytes, alg, nil
}

func (p *RFC2136Provider) resolveZone(ctx context.Context, fqdn string) (string, error) {
	if z := strings.TrimSpace(p.cfg.Zone); z != "" {
		return CanonicalFQDN(z), nil
	}
	resolvers := make([]string, 0, 1+len(p.cfg.Resolvers))
	resolvers = append(resolvers, p.server)
	resolvers = append(resolvers, p.cfg.Resolvers...)
	zone, err := FindZoneBySOA(ctx, fqdn, resolvers)
	if err != nil {
		return "", fmt.Errorf("rfc2136 automatic zone discovery failed (set zone explicitly if SOA queries are blocked): %w", err)
	}
	return zone, nil
}

func (p *RFC2136Provider) CheckConfig(ctx context.Context) error {
	_, keyBytes, _, err := p.resolveTSIG(ctx)
	if err != nil {
		return err
	}
	defer secrets.ZeroBytes(keyBytes)

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", p.server)
	if err != nil {
		return fmt.Errorf("rfc2136 server %s is unreachable over TCP: %w", p.server, err)
	}
	_ = conn.Close()
	return nil
}

func (p *RFC2136Provider) Present(ctx context.Context, fqdn, value string) error {
	return p.update(ctx, fqdn, value, false)
}

func (p *RFC2136Provider) CleanUp(ctx context.Context, fqdn, value string) error {
	return p.update(ctx, fqdn, value, true)
}

func (p *RFC2136Provider) update(ctx context.Context, fqdn, value string, del bool) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}

	zone, err := p.resolveZone(ctx, fqdn)
	if err != nil {
		return err
	}

	keyName, keyBytes, alg, err := p.resolveTSIG(ctx)
	if err != nil {
		return err
	}
	defer secrets.ZeroBytes(keyBytes)

	return RFC2136Update(ctx, RFC2136Request{
		Server:          p.server,
		Zone:            zone,
		FQDN:            CanonicalFQDN(fqdn),
		Value:           value,
		TTL:             p.ttl,
		Delete:          del,
		TSIGKeyName:     keyName,
		TSIGSecretBytes: keyBytes,
		TSIGAlgorithm:   alg,
		UseUDP:          false,
	})
}
