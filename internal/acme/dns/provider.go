package dns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/thexsa/peep/internal/acme/secrets"
)

const (
	defaultRecordTTL     = 60
	defaultHTTPTimeout   = 30 * time.Second
	maxHTTPResponseBytes = 1 * 1024 * 1024
	maxHookOutputBytes   = 64 * 1024
)

var (
	reSafeDNSName  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,253}$`)
	reSafeTXTValue = regexp.MustCompile(`^[A-Za-z0-9._+/=-]{1,512}$`)
	reSafeHostname = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,255}$`)
)

// ProviderConfig holds unified configuration for all DNS-01 providers.
// Credential fields accept plain values or secret references (vault://, env://, file://).
type ProviderConfig struct {
	Provider              string        `json:"provider,omitempty" yaml:"provider,omitempty"`
	Host                  string        `json:"host,omitempty" yaml:"host,omitempty"`
	Port                  int           `json:"port,omitempty" yaml:"port,omitempty"`
	Zone                  string        `json:"zone,omitempty" yaml:"zone,omitempty"`
	View                  string        `json:"view,omitempty" yaml:"view,omitempty"`
	APIVersion            string        `json:"api_version,omitempty" yaml:"api_version,omitempty"`
	Username              string        `json:"username,omitempty" yaml:"username,omitempty"`
	Password              string        `json:"password,omitempty" yaml:"password,omitempty"`
	APIToken              string        `json:"api_token,omitempty" yaml:"api_token,omitempty"`
	TSIGKeyName           string        `json:"tsig_key_name,omitempty" yaml:"tsig_key_name,omitempty"`
	TSIGSecret            string        `json:"tsig_secret,omitempty" yaml:"tsig_secret,omitempty"`
	TSIGAlgorithm         string        `json:"tsig_algorithm,omitempty" yaml:"tsig_algorithm,omitempty"`
	AWSAccessKeyID        string        `json:"aws_access_key_id,omitempty" yaml:"aws_access_key_id,omitempty"`
	AWSSecretAccessKey    string        `json:"aws_secret_access_key,omitempty" yaml:"aws_secret_access_key,omitempty"`
	AWSSessionToken       string        `json:"aws_session_token,omitempty" yaml:"aws_session_token,omitempty"`
	AWSRegion             string        `json:"aws_region,omitempty" yaml:"aws_region,omitempty"`
	HostedZoneID          string        `json:"hosted_zone_id,omitempty" yaml:"hosted_zone_id,omitempty"`
	GCPProject            string        `json:"gcp_project,omitempty" yaml:"gcp_project,omitempty"`
	GCPServiceAccountJSON string        `json:"gcp_service_account_json,omitempty" yaml:"gcp_service_account_json,omitempty"`
	HookCommand           string        `json:"hook_command,omitempty" yaml:"hook_command,omitempty"`
	MSDNSMode             string        `json:"msdns_mode,omitempty" yaml:"msdns_mode,omitempty"`
	UseHTTPS              bool          `json:"use_https,omitempty" yaml:"use_https,omitempty"`
	AllowInsecureHTTP     bool          `json:"allow_insecure_http,omitempty" yaml:"allow_insecure_http,omitempty"`
	InsecureSkipVerify    bool          `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
	CABundle              string        `json:"ca_bundle,omitempty" yaml:"ca_bundle,omitempty"`
	CNAMEAlias            string        `json:"cname_alias,omitempty" yaml:"cname_alias,omitempty"`
	Resolvers             []string      `json:"resolvers,omitempty" yaml:"resolvers,omitempty"`
	PropagationTimeout    time.Duration `json:"propagation_timeout,omitempty" yaml:"propagation_timeout,omitempty"`
	PollingInterval       time.Duration `json:"polling_interval,omitempty" yaml:"polling_interval,omitempty"`
	SkipPropagationCheck  bool          `json:"skip_propagation_check,omitempty" yaml:"skip_propagation_check,omitempty"`
	TTL                   int           `json:"ttl,omitempty" yaml:"ttl,omitempty"`
}

// Provider defines the DNS-01 challenge automation interface.
type Provider interface {
	Name() string
	Present(ctx context.Context, fqdn, value string) error
	CleanUp(ctx context.Context, fqdn, value string) error
	CheckConfig(ctx context.Context) error
}

// SupportedProviders returns the canonical list of built-in DNS-01 provider names.
func SupportedProviders() []string {
	return []string{
		"infoblox",
		"rfc2136",
		"msdns",
		"cloudflare",
		"route53",
		"digitalocean",
		"gcloud",
		"hook",
		"manual",
	}
}

// NewProvider instantiates a DNS-01 Provider from cfg and an optional secrets.Resolver.
func NewProvider(cfg ProviderConfig, resolver *secrets.Resolver) (Provider, error) {
	res, err := ensureResolver(resolver)
	if err != nil {
		return nil, err
	}

	name := strings.ToLower(strings.TrimSpace(cfg.Provider))
	switch name {
	case "infoblox":
		return newInfobloxProvider(cfg, res)
	case "rfc2136":
		return newRFC2136Provider(cfg, res)
	case "msdns":
		return newMSDNSProvider(cfg, res)
	case "cloudflare":
		return newCloudflareProvider(cfg, res)
	case "route53":
		return newRoute53Provider(cfg, res)
	case "digitalocean":
		return newDigitalOceanProvider(cfg, res)
	case "gcloud":
		return newGCloudProvider(cfg, res)
	case "hook":
		return newHookProvider(cfg)
	case "manual":
		return newManualProvider(cfg, os.Stderr), nil
	default:
		return nil, fmt.Errorf("unsupported DNS provider %q (supported: %s)", cfg.Provider, strings.Join(SupportedProviders(), ", "))
	}
}

func ensureResolver(r *secrets.Resolver) (*secrets.Resolver, error) {
	if r != nil {
		return r, nil
	}
	return secrets.NewResolver(secrets.VaultConfig{})
}

func effectiveTTL(ttl int) int {
	if ttl <= 0 {
		return defaultRecordTTL
	}
	return ttl
}

// ValidateDNSName checks that name is a safe DNS domain or FQDN without injection characters.
// It rejects relative apex placeholders such as "@"; use validateRelativeDNSName for relative node names.
func ValidateDNSName(name string) error {
	trimmed := UnFQDN(name)
	if trimmed == "" {
		return errors.New("DNS name must not be empty")
	}
	if !reSafeDNSName.MatchString(trimmed) {
		return fmt.Errorf("DNS name %q contains disallowed characters", name)
	}
	for _, label := range strings.Split(trimmed, ".") {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("DNS name %q has invalid label length", name)
		}
	}
	return nil
}

// validateRelativeDNSName validates a relative DNS record name within a zone, permitting "@" for the zone apex.
func validateRelativeDNSName(name string) error {
	if strings.TrimSpace(name) == "@" {
		return nil
	}
	return ValidateDNSName(name)
}

func isLoopbackHostname(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.IsLoopback()
}

// ValidateTXTValue validates that a TXT challenge value contains only safe printable token characters.
func ValidateTXTValue(value string) error {
	if value == "" {
		return errors.New("TXT record value must not be empty")
	}
	if !reSafeTXTValue.MatchString(value) {
		return errors.New("TXT record value contains disallowed characters")
	}
	return nil
}

// ValidateHostname checks that host is a safe hostname or IP address with no shell/PowerShell metacharacters.
func ValidateHostname(host string) error {
	h := strings.TrimSpace(host)
	if h == "" {
		return errors.New("host must not be empty")
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil {
		return nil
	}
	if !reSafeHostname.MatchString(h) {
		return fmt.Errorf("host %q contains disallowed characters", host)
	}
	return nil
}

// relativeRecordName strips the zone suffix from fqdn, returning "@" if fqdn equals zone.
func relativeRecordName(fqdn, zone string) (string, error) {
	f := strings.ToLower(UnFQDN(fqdn))
	z := strings.ToLower(UnFQDN(zone))
	if f == "" || z == "" {
		return "", errors.New("both fqdn and zone are required")
	}
	if f == z {
		return "@", nil
	}
	suffix := "." + z
	if !strings.HasSuffix(f, suffix) {
		return "", fmt.Errorf("FQDN %q is not within zone %q", fqdn, zone)
	}
	rel := strings.TrimSuffix(f, suffix)
	if rel == "" {
		return "@", nil
	}
	return rel, nil
}

// newHTTPClient creates an HTTP client with TLS >= 1.2 and optional custom CA bundle.
func newHTTPClient(caBundle string, insecureSkipVerify bool, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify,
	}
	if ca := strings.TrimSpace(caBundle); ca != "" {
		pemData, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("failed to read CA bundle %q: %w", ca, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("CA bundle %q contains no valid PEM certificates", ca)
		}
		tlsCfg.RootCAs = pool
	}
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     tlsCfg,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        10,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func readCappedResponse(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxHTTPResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxHTTPResponseBytes {
		return nil, fmt.Errorf("HTTP response exceeded maximum size of %d bytes", maxHTTPResponseBytes)
	}
	return body, nil
}

// resolveSecretOrEnvBytes resolves a configured value (supporting vault://, env://, file://, or literal)
// and falls back to the first non-empty environment variable if the config field is empty.
func resolveSecretOrEnvBytes(ctx context.Context, resolver *secrets.Resolver, cfgVal string, envVars ...string) ([]byte, error) {
	if v := strings.TrimSpace(cfgVal); v != "" {
		return resolver.ResolveBytes(ctx, v)
	}
	for _, envName := range envVars {
		if val, ok := os.LookupEnv(envName); ok && val != "" {
			out := make([]byte, len(val))
			copy(out, val)
			return out, nil
		}
	}
	return nil, nil
}

func resolveSecretOrEnvString(ctx context.Context, resolver *secrets.Resolver, cfgVal string, envVars ...string) (string, error) {
	b, err := resolveSecretOrEnvBytes(ctx, resolver, cfgVal, envVars...)
	if err != nil {
		return "", err
	}
	defer secrets.ZeroBytes(b)
	return string(b), nil
}

// HookProvider delegates DNS-01 Present/CleanUp to an external executable without shell interpolation.
type HookProvider struct {
	command string
}

func newHookProvider(cfg ProviderConfig) (*HookProvider, error) {
	cmd := strings.TrimSpace(cfg.HookCommand)
	if cmd == "" {
		return nil, errors.New("hook provider requires hook_command")
	}
	return &HookProvider{command: cmd}, nil
}

func (p *HookProvider) Name() string { return "hook" }

func (p *HookProvider) CheckConfig(_ context.Context) error {
	argv, err := parseHookCommand(p.command)
	if err != nil {
		return err
	}
	if _, err := exec.LookPath(argv[0]); err != nil {
		return fmt.Errorf("hook executable %q not found: %w", argv[0], err)
	}
	return nil
}

func (p *HookProvider) Present(ctx context.Context, fqdn, value string) error {
	return p.run(ctx, "present", fqdn, value)
}

func (p *HookProvider) CleanUp(ctx context.Context, fqdn, value string) error {
	return p.run(ctx, "cleanup", fqdn, value)
}

func (p *HookProvider) run(ctx context.Context, action, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return fmt.Errorf("hook %s rejected unsafe FQDN: %w", action, err)
	}
	if err := ValidateTXTValue(value); err != nil {
		return fmt.Errorf("hook %s rejected unsafe TXT value: %w", action, err)
	}

	argv, err := parseHookCommand(p.command)
	if err != nil {
		return err
	}

	cleanFQDN := UnFQDN(fqdn)
	args := append(argv[1:], action, cleanFQDN, value)
	cmd := exec.CommandContext(ctx, argv[0], args...)
	cmd.Env = append(os.Environ(),
		"PEEP_DNS_ACTION="+action,
		"PEEP_DNS_FQDN="+cleanFQDN,
		"PEEP_DNS_VALUE="+value,
	)

	var out bytes.Buffer
	limited := &limitedWriter{w: &out, max: maxHookOutputBytes}
	cmd.Stdout = limited
	cmd.Stderr = limited

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if msg != "" {
			return fmt.Errorf("dns hook %s failed: %w: %s", action, err, msg)
		}
		return fmt.Errorf("dns hook %s failed: %w", action, err)
	}
	return nil
}

func parseHookCommand(command string) ([]string, error) {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return nil, errors.New("hook_command must not be empty")
	}
	// If the entire string points directly to an existing file (supporting paths with spaces), use it verbatim.
	if info, err := os.Stat(trimmed); err == nil && !info.IsDir() {
		return []string{trimmed}, nil
	}
	args, err := splitCommandArgs(trimmed)
	if err != nil || len(args) == 0 {
		return nil, fmt.Errorf("invalid hook_command %q", command)
	}
	return args, nil
}

func splitCommandArgs(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	var quote rune
	inToken := false

	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			inToken = true
		case r == ' ' || r == '\t':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if quote != 0 {
		return nil, errors.New("unterminated quote in hook_command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

type limitedWriter struct {
	w   io.Writer
	max int
	n   int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	origLen := len(p)
	if l.n >= l.max {
		return origLen, nil
	}
	rem := l.max - l.n
	if len(p) > rem {
		p = p[:rem]
	}
	written, err := l.w.Write(p)
	l.n += written
	if err != nil {
		return written, err
	}
	return origLen, nil
}

// ManualProvider writes DNS-01 TXT record instructions to an io.Writer (defaults to os.Stderr).
type ManualProvider struct {
	ttl int
	out io.Writer
}

func newManualProvider(cfg ProviderConfig, out io.Writer) *ManualProvider {
	if out == nil {
		out = os.Stderr
	}
	return &ManualProvider{
		ttl: effectiveTTL(cfg.TTL),
		out: out,
	}
}

func (p *ManualProvider) Name() string { return "manual" }

func (p *ManualProvider) CheckConfig(_ context.Context) error { return nil }

func (p *ManualProvider) Present(_ context.Context, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}
	_, err := fmt.Fprintf(p.out,
		"Manual DNS-01 action required: create the following TXT record:\n"+
			"  Name:  %s\n"+
			"  Type:  TXT\n"+
			"  Value: %s\n"+
			"  TTL:   %d\n",
		UnFQDN(fqdn), value, p.ttl,
	)
	return err
}

func (p *ManualProvider) CleanUp(_ context.Context, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}
	_, err := fmt.Fprintf(p.out,
		"Manual DNS-01 cleanup: you may now remove the TXT record:\n"+
			"  Name:  %s\n"+
			"  Type:  TXT\n"+
			"  Value: %s\n",
		UnFQDN(fqdn), value,
	)
	return err
}
