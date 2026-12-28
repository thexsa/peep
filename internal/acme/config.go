package acme

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	CurrentConfigVersion = 1
	maxConfigFileBytes   = 10 * 1024 * 1024 // 10 MiB safety limit
)

var (
	certNameRegex = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
	domainRegex   = regexp.MustCompile(`^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
)

// Config is the root configuration schema for peep acme (supports both JSON and YAML).
type Config struct {
	Version      int           `json:"version" yaml:"version"`
	StateDir     string        `json:"state_dir,omitempty" yaml:"state_dir,omitempty"`
	CA           CAConfig      `json:"ca" yaml:"ca"`
	Vault        VaultSettings `json:"vault,omitempty" yaml:"vault,omitempty"`
	DNS          DNSConfig     `json:"dns,omitempty" yaml:"dns,omitempty"`
	Defaults     CertDefaults  `json:"defaults,omitempty" yaml:"defaults,omitempty"`
	Certificates []ManagedCert `json:"certificates" yaml:"certificates"`
}

// CAConfig configures the ACME Certificate Authority endpoint, account contact,
// custom trust bundle, and optional External Account Binding (EAB).
type CAConfig struct {
	Preset            string `json:"preset,omitempty" yaml:"preset,omitempty"`
	Directory         string `json:"directory,omitempty" yaml:"directory,omitempty"`
	Email             string `json:"email,omitempty" yaml:"email,omitempty"`
	CABundle          string `json:"ca_bundle,omitempty" yaml:"ca_bundle,omitempty"`
	EABKID            string `json:"eab_kid,omitempty" yaml:"eab_kid,omitempty"`
	EABHMAC           string `json:"eab_hmac,omitempty" yaml:"eab_hmac,omitempty"`
	PreferredChain    string `json:"preferred_chain,omitempty" yaml:"preferred_chain,omitempty"`
	AllowInsecureACME bool   `json:"allow_insecure_acme,omitempty" yaml:"allow_insecure_acme,omitempty"`
}

// VaultSettings configures HashiCorp Vault authentication for resolving vault:// secret refs.
type VaultSettings struct {
	Addr                   string `json:"addr,omitempty" yaml:"addr,omitempty"`
	Auth                   string `json:"auth,omitempty" yaml:"auth,omitempty"`
	Namespace              string `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	CABundle               string `json:"ca_bundle,omitempty" yaml:"ca_bundle,omitempty"`
	RoleID                 string `json:"role_id,omitempty" yaml:"role_id,omitempty"`
	SecretID               string `json:"secret_id,omitempty" yaml:"secret_id,omitempty"`
	AppRoleMount           string `json:"approle_mount,omitempty" yaml:"approle_mount,omitempty"`
	Token                  string `json:"token,omitempty" yaml:"token,omitempty"`
	TokenFile              string `json:"token_file,omitempty" yaml:"token_file,omitempty"`
	K8sRole                string `json:"k8s_role,omitempty" yaml:"k8s_role,omitempty"`
	K8sMount               string `json:"k8s_mount,omitempty" yaml:"k8s_mount,omitempty"`
	K8sJWTPath             string `json:"k8s_jwt_path,omitempty" yaml:"k8s_jwt_path,omitempty"`
	InsecureSkipVerify     bool   `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
	FollowStandbyRedirects bool   `json:"follow_standby_redirects,omitempty" yaml:"follow_standby_redirects,omitempty"`
}

// DNSConfig configures a DNS-01 challenge provider and propagation checks.
// Field names and tags mirror dns.ProviderConfig for direct CLI wiring.
type DNSConfig struct {
	Provider              string   `json:"provider,omitempty" yaml:"provider,omitempty"`
	Host                  string   `json:"host,omitempty" yaml:"host,omitempty"`
	Port                  int      `json:"port,omitempty" yaml:"port,omitempty"`
	Zone                  string   `json:"zone,omitempty" yaml:"zone,omitempty"`
	View                  string   `json:"view,omitempty" yaml:"view,omitempty"`
	APIVersion            string   `json:"api_version,omitempty" yaml:"api_version,omitempty"`
	Username              string   `json:"username,omitempty" yaml:"username,omitempty"`
	Password              string   `json:"password,omitempty" yaml:"password,omitempty"`
	APIToken              string   `json:"api_token,omitempty" yaml:"api_token,omitempty"`
	TSIGKeyName           string   `json:"tsig_key_name,omitempty" yaml:"tsig_key_name,omitempty"`
	TSIGSecret            string   `json:"tsig_secret,omitempty" yaml:"tsig_secret,omitempty"`
	TSIGAlgorithm         string   `json:"tsig_algorithm,omitempty" yaml:"tsig_algorithm,omitempty"`
	AWSAccessKeyID        string   `json:"aws_access_key_id,omitempty" yaml:"aws_access_key_id,omitempty"`
	AWSSecretAccessKey    string   `json:"aws_secret_access_key,omitempty" yaml:"aws_secret_access_key,omitempty"`
	AWSSessionToken       string   `json:"aws_session_token,omitempty" yaml:"aws_session_token,omitempty"`
	AWSRegion             string   `json:"aws_region,omitempty" yaml:"aws_region,omitempty"`
	HostedZoneID          string   `json:"hosted_zone_id,omitempty" yaml:"hosted_zone_id,omitempty"`
	GCPProject            string   `json:"gcp_project,omitempty" yaml:"gcp_project,omitempty"`
	GCPServiceAccountJSON string   `json:"gcp_service_account_json,omitempty" yaml:"gcp_service_account_json,omitempty"`
	HookCommand           string   `json:"hook_command,omitempty" yaml:"hook_command,omitempty"`
	MSDNSMode             string   `json:"msdns_mode,omitempty" yaml:"msdns_mode,omitempty"`
	UseHTTPS              bool     `json:"use_https,omitempty" yaml:"use_https,omitempty"`
	AllowInsecureHTTP     bool     `json:"allow_insecure_http,omitempty" yaml:"allow_insecure_http,omitempty"`
	InsecureSkipVerify    bool     `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
	CABundle              string   `json:"ca_bundle,omitempty" yaml:"ca_bundle,omitempty"`
	CNAMEAlias            string   `json:"cname_alias,omitempty" yaml:"cname_alias,omitempty"`
	Resolvers             []string `json:"resolvers,omitempty" yaml:"resolvers,omitempty"`
	PropagationTimeout    string   `json:"propagation_timeout,omitempty" yaml:"propagation_timeout,omitempty"`
	PollingInterval       string   `json:"polling_interval,omitempty" yaml:"polling_interval,omitempty"`
	SkipPropagationCheck  bool     `json:"skip_propagation_check,omitempty" yaml:"skip_propagation_check,omitempty"`
	TTL                   int      `json:"ttl,omitempty" yaml:"ttl,omitempty"`
}

// CertDefaults sets global certificate lifecycle and verification defaults.
type CertDefaults struct {
	KeyAlg         string            `json:"key_alg,omitempty" yaml:"key_alg,omitempty"`
	RenewBefore    string            `json:"renew_before,omitempty" yaml:"renew_before,omitempty"`
	KeepBackups    int               `json:"keep_backups,omitempty" yaml:"keep_backups,omitempty"`
	RollbackOnFail *bool             `json:"rollback_on_fail,omitempty" yaml:"rollback_on_fail,omitempty"`
	VerifyRetries  int               `json:"verify_retries,omitempty" yaml:"verify_retries,omitempty"`
	VerifyDelay    string            `json:"verify_delay,omitempty" yaml:"verify_delay,omitempty"`
	WebhookURL     string            `json:"webhook_url,omitempty" yaml:"webhook_url,omitempty"`
	WebhookHeaders map[string]string `json:"webhook_headers,omitempty" yaml:"webhook_headers,omitempty"`
	HookTimeout    string            `json:"hook_timeout,omitempty" yaml:"hook_timeout,omitempty"`
	LogFile        string            `json:"log_file,omitempty" yaml:"log_file,omitempty"`
	LogFormat      string            `json:"log_format,omitempty" yaml:"log_format,omitempty"`
}

// DeployConfig maps issued certificate artifacts to target filesystem paths.
type DeployConfig struct {
	CertPath      string `json:"cert_path,omitempty" yaml:"cert_path,omitempty"`
	ChainPath     string `json:"chain_path,omitempty" yaml:"chain_path,omitempty"`
	FullchainPath string `json:"fullchain_path,omitempty" yaml:"fullchain_path,omitempty"`
	KeyPath       string `json:"key_path,omitempty" yaml:"key_path,omitempty"`
	CombinedPath  string `json:"combined_path,omitempty" yaml:"combined_path,omitempty"`
	P12Path       string `json:"p12_path,omitempty" yaml:"p12_path,omitempty"`
	P12Password   string `json:"p12_password,omitempty" yaml:"p12_password,omitempty"`
	P12Legacy     bool   `json:"p12_legacy,omitempty" yaml:"p12_legacy,omitempty"`
}

// ManagedCert describes one ACME-managed certificate, its validation method,
// deployment paths, reload hook, and closed-loop live verification target.
type ManagedCert struct {
	Name           string       `json:"name" yaml:"name"`
	Domains        []string     `json:"domains" yaml:"domains"`
	Challenge      string       `json:"challenge,omitempty" yaml:"challenge,omitempty"`
	HTTPAddr       string       `json:"http_addr,omitempty" yaml:"http_addr,omitempty"`
	Webroot        string       `json:"webroot,omitempty" yaml:"webroot,omitempty"`
	ALPNAddr       string       `json:"alpn_addr,omitempty" yaml:"alpn_addr,omitempty"`
	DNS            *DNSConfig   `json:"dns,omitempty" yaml:"dns,omitempty"`
	KeyAlg         string       `json:"key_alg,omitempty" yaml:"key_alg,omitempty"`
	ReuseKey       bool         `json:"reuse_key,omitempty" yaml:"reuse_key,omitempty"`
	RenewBefore    string       `json:"renew_before,omitempty" yaml:"renew_before,omitempty"`
	PreferredChain string       `json:"preferred_chain,omitempty" yaml:"preferred_chain,omitempty"`
	Deploy         DeployConfig `json:"deploy,omitempty" yaml:"deploy,omitempty"`
	PostHook       string       `json:"post_hook,omitempty" yaml:"post_hook,omitempty"`
	VerifyTarget   string       `json:"verify_target,omitempty" yaml:"verify_target,omitempty"`
	VerifySNI      string       `json:"verify_sni,omitempty" yaml:"verify_sni,omitempty"`
	VerifyProto    string       `json:"verify_proto,omitempty" yaml:"verify_proto,omitempty"`
	VerifyCABundle string       `json:"verify_ca_bundle,omitempty" yaml:"verify_ca_bundle,omitempty"`
	RollbackOnFail *bool        `json:"rollback_on_fail,omitempty" yaml:"rollback_on_fail,omitempty"`
}

// BoolPtr returns a pointer to b (convenience helper for RollbackOnFail).
func BoolPtr(b bool) *bool { return &b }

// DefaultStateDir returns an OS-appropriate default state directory for ACME accounts,
// keys, certificates, archives, and lockfiles. Honors PEEP_ACME_DIR when set.
func DefaultStateDir() string {
	if envDir := strings.TrimSpace(os.Getenv("PEEP_ACME_DIR")); envDir != "" {
		return filepath.Clean(envDir)
	}
	if runtime.GOOS == "windows" {
		if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
			return filepath.Join(localAppData, "peep", "acme")
		}
		if programData := strings.TrimSpace(os.Getenv("ProgramData")); programData != "" {
			return filepath.Join(programData, "peep", "acme")
		}
		return filepath.Join(".", "peep-acme")
	}
	if os.Geteuid() == 0 {
		return "/etc/peep/acme"
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "peep", "acme")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "peep", "acme")
	}
	return filepath.Join(".", ".peep-acme")
}

// LoadConfig reads and validates a JSON (.json) or YAML (.yaml/.yml) ACME config file.
// Format is detected by extension or by peeking at the first non-whitespace byte ('{').
func LoadConfig(path string) (*Config, error) {
	cfg, err := LoadConfigRaw(path)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return cfg, nil
}

// LoadConfigRaw reads and parses a JSON or YAML ACME config file and applies defaults
// without running Validate(). Use this when CLI flags (e.g. --allow-insecure-acme,
// --staging, --directory) must override config fields prior to validation.
func LoadConfigRaw(path string) (*Config, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("cannot access config file %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("config path %q is a directory", path)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open config file %q: %w", path, err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read config file %q: %w", path, err)
	}
	if len(data) > maxConfigFileBytes {
		return nil, fmt.Errorf("config file %q exceeded 10 MiB safety limit", path)
	}

	cfg, err := ParseConfigBytesRaw(data, filepath.Ext(path))
	if err != nil {
		return nil, fmt.Errorf("invalid config %q: %w", path, err)
	}
	return cfg, nil
}

// ParseConfigBytes parses raw JSON or YAML configuration bytes, applies defaults, and validates.
func ParseConfigBytes(data []byte, formatHint string) (*Config, error) {
	cfg, err := ParseConfigBytesRaw(data, formatHint)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ParseConfigBytesRaw parses raw JSON or YAML configuration bytes and applies defaults
// without running Validate().
func ParseConfigBytesRaw(data []byte, formatHint string) (*Config, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("configuration is empty")
	}

	ext := strings.ToLower(strings.TrimSpace(formatHint))
	isJSON := ext == ".json" || ext == "json" || trimmed[0] == '{'

	var cfg Config
	if isJSON {
		if err := json.Unmarshal(trimmed, &cfg); err != nil {
			return nil, fmt.Errorf("JSON parse error: %w", err)
		}
	} else {
		if err := yaml.Unmarshal(trimmed, &cfg); err != nil {
			return nil, fmt.Errorf("YAML parse error: %w", err)
		}
	}

	cfg.ApplyDefaults()
	return &cfg, nil
}

// SaveConfig serializes cfg to path in pretty JSON (for .json) or clean 2-space YAML otherwise.
// Files are written atomically with 0600 permissions.
func SaveConfig(path string, cfg *Config) error {
	if cfg == nil {
		return fmt.Errorf("cannot save nil config")
	}
	ext := strings.ToLower(filepath.Ext(path))
	var out []byte
	var err error
	if ext == ".json" {
		out, err = json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal JSON config: %w", err)
		}
		out = append(out, '\n')
	} else {
		var buf bytes.Buffer
		enc := yaml.NewEncoder(&buf)
		enc.SetIndent(2)
		if err := enc.Encode(cfg); err != nil {
			_ = enc.Close()
			return fmt.Errorf("marshal YAML config: %w", err)
		}
		if err := enc.Close(); err != nil {
			return fmt.Errorf("finalize YAML config: %w", err)
		}
		out = buf.Bytes()
	}
	return atomicWriteFile(path, out, 0600)
}

// ApplyDefaults populates unset optional fields with safe production defaults.
func (c *Config) ApplyDefaults() {
	if c.Version == 0 {
		c.Version = CurrentConfigVersion
	}
	if strings.TrimSpace(c.StateDir) == "" {
		c.StateDir = DefaultStateDir()
	}
	if strings.TrimSpace(c.Defaults.KeyAlg) == "" {
		c.Defaults.KeyAlg = "ecdsa-p256"
	}
	if strings.TrimSpace(c.Defaults.RenewBefore) == "" {
		c.Defaults.RenewBefore = "33%"
	}
	if c.Defaults.KeepBackups <= 0 {
		c.Defaults.KeepBackups = 5
	}
	if c.Defaults.RollbackOnFail == nil {
		c.Defaults.RollbackOnFail = BoolPtr(true)
	}
	if c.Defaults.VerifyRetries <= 0 {
		c.Defaults.VerifyRetries = 3
	}
	if strings.TrimSpace(c.Defaults.VerifyDelay) == "" {
		c.Defaults.VerifyDelay = "2s"
	}
	if strings.TrimSpace(c.Defaults.HookTimeout) == "" {
		c.Defaults.HookTimeout = "60s"
	}
	for i := range c.Certificates {
		if strings.TrimSpace(c.Certificates[i].Challenge) == "" {
			c.Certificates[i].Challenge = "http-01"
		}
	}
}

// Validate checks schema version, CA endpoint, defaults, and every ManagedCert entry.
func (c *Config) Validate() error {
	if c.Version != CurrentConfigVersion {
		return fmt.Errorf("unsupported config version %d (expected %d)", c.Version, CurrentConfigVersion)
	}

	dirURL, err := ResolveDirectoryURL(c.CA.Preset, c.CA.Directory)
	if err != nil {
		return fmt.Errorf("ca config: %w", err)
	}
	if err := ValidateDirectoryURL(dirURL, c.CA.AllowInsecureACME); err != nil {
		return fmt.Errorf("ca directory: %w", err)
	}

	if (c.CA.EABKID != "" && c.CA.EABHMAC == "") || (c.CA.EABKID == "" && c.CA.EABHMAC != "") {
		return fmt.Errorf("ca config: both eab_kid and eab_hmac must be provided together")
	}

	if err := validateKeyAlg(c.Defaults.KeyAlg); err != nil {
		return fmt.Errorf("defaults.key_alg: %w", err)
	}
	if err := validateRenewBeforeSpec(c.Defaults.RenewBefore); err != nil {
		return fmt.Errorf("defaults.renew_before: %w", err)
	}
	if c.Defaults.VerifyDelay != "" {
		if _, err := ParseHumanDuration(c.Defaults.VerifyDelay); err != nil {
			return fmt.Errorf("defaults.verify_delay: %w", err)
		}
	}
	if c.Defaults.HookTimeout != "" {
		if _, err := ParseHumanDuration(c.Defaults.HookTimeout); err != nil {
			return fmt.Errorf("defaults.hook_timeout: %w", err)
		}
	}
	if _, err := ParseAuditLogFormat(c.Defaults.LogFormat); err != nil {
		return fmt.Errorf("defaults.log_format: %w", err)
	}
	if strings.TrimSpace(c.Defaults.WebhookURL) != "" {
		if err := ValidateWebhookURL(c.Defaults.WebhookURL, c.CA.AllowInsecureACME); err != nil {
			return fmt.Errorf("defaults.webhook_url: %w", err)
		}
	}
	if err := validateDNSTimings(c.DNS); err != nil {
		return fmt.Errorf("dns: %w", err)
	}

	seen := make(map[string]bool, len(c.Certificates))
	for i, cert := range c.Certificates {
		if err := ValidateCertName(cert.Name); err != nil {
			return fmt.Errorf("certificates[%d].name: %w", i, err)
		}
		if seen[cert.Name] {
			return fmt.Errorf("duplicate certificate name %q", cert.Name)
		}
		seen[cert.Name] = true

		if len(cert.Domains) == 0 {
			return fmt.Errorf("certificate %q must specify at least one domain", cert.Name)
		}

		challenge := strings.ToLower(strings.TrimSpace(cert.Challenge))
		if challenge == "" {
			challenge = "http-01"
		}
		switch challenge {
		case "http-01", "webroot", "tls-alpn-01", "dns-01":
		default:
			return fmt.Errorf("certificate %q has unsupported challenge %q (valid: http-01, webroot, tls-alpn-01, dns-01)", cert.Name, cert.Challenge)
		}

		for _, d := range cert.Domains {
			if err := ValidateDomain(d); err != nil {
				return fmt.Errorf("certificate %q domain %q: %w", cert.Name, d, err)
			}
			if strings.HasPrefix(strings.TrimSpace(d), "*.") && challenge != "dns-01" {
				return fmt.Errorf("certificate %q requests wildcard domain %q which requires challenge \"dns-01\" (got %q)", cert.Name, d, challenge)
			}
		}

		if challenge == "webroot" && strings.TrimSpace(cert.Webroot) == "" {
			return fmt.Errorf("certificate %q uses webroot challenge but webroot path is empty", cert.Name)
		}

		if challenge == "dns-01" {
			effDNS := c.EffectiveDNS(cert)
			if strings.TrimSpace(effDNS.Provider) == "" {
				return fmt.Errorf("certificate %q uses dns-01 challenge but no dns.provider is configured", cert.Name)
			}
			if err := validateDNSTimings(effDNS); err != nil {
				return fmt.Errorf("certificate %q dns: %w", cert.Name, err)
			}
		}

		if cert.KeyAlg != "" {
			if err := validateKeyAlg(cert.KeyAlg); err != nil {
				return fmt.Errorf("certificate %q key_alg: %w", cert.Name, err)
			}
		}
		if cert.RenewBefore != "" {
			if err := validateRenewBeforeSpec(cert.RenewBefore); err != nil {
				return fmt.Errorf("certificate %q renew_before: %w", cert.Name, err)
			}
		}
	}

	return nil
}

func validateDNSTimings(d DNSConfig) error {
	if d.PropagationTimeout != "" {
		if _, err := ParseHumanDuration(d.PropagationTimeout); err != nil {
			return fmt.Errorf("propagation_timeout: %w", err)
		}
	}
	if d.PollingInterval != "" {
		if _, err := ParseHumanDuration(d.PollingInterval); err != nil {
			return fmt.Errorf("polling_interval: %w", err)
		}
	}
	if d.TTL < 0 {
		return fmt.Errorf("ttl must be >= 0")
	}
	return nil
}

// ValidateCertName enforces strict filesystem-safe certificate names (prevents path traversal).
func ValidateCertName(name string) error {
	if name == "" {
		return fmt.Errorf("certificate name must not be empty")
	}
	if len(name) > 128 {
		return fmt.Errorf("certificate name %q exceeds 128 characters", name)
	}
	if name == "." || name == ".." || strings.Contains(name, "..") {
		return fmt.Errorf("certificate name %q contains forbidden path sequence", name)
	}
	if !certNameRegex.MatchString(name) {
		return fmt.Errorf("certificate name %q must match ^[a-zA-Z0-9._-]+$", name)
	}
	return nil
}

// ValidateDomain verifies a certificate identifier is a valid DNS hostname, wildcard, or IP.
func ValidateDomain(domain string) error {
	d := strings.TrimSpace(domain)
	if d == "" {
		return fmt.Errorf("domain must not be empty")
	}
	if strings.ContainsAny(d, " \t\r\n/\\") {
		return fmt.Errorf("domain contains invalid whitespace or path characters")
	}
	if ip := net.ParseIP(d); ip != nil {
		return nil
	}
	clean := strings.TrimSuffix(d, ".")
	if len(clean) > 253 {
		return fmt.Errorf("domain exceeds 253 characters")
	}
	if !domainRegex.MatchString(clean) {
		return fmt.Errorf("invalid DNS hostname or wildcard syntax")
	}
	return nil
}

func validateKeyAlg(alg string) error {
	switch strings.ToLower(strings.TrimSpace(alg)) {
	case "", "ecdsa-p256", "ecdsa-p384", "rsa-2048", "rsa-4096":
		return nil
	default:
		return fmt.Errorf("unsupported key algorithm %q (supported: ecdsa-p256, ecdsa-p384, rsa-2048, rsa-4096)", alg)
	}
}

// ValidateWebhookURL verifies that a webhook endpoint is well-formed and uses HTTPS
// unless allowInsecure is explicitly enabled for local testing.
func ValidateWebhookURL(rawURL string, allowInsecure bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid webhook URL %q: %w", rawURL, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !allowInsecure {
			return fmt.Errorf("webhook URL %q uses insecure http:// scheme (use https://, or set allow_insecure_acme: true only for local testing)", rawURL)
		}
	default:
		return fmt.Errorf("webhook URL %q has unsupported scheme %q (expected https)", rawURL, u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("webhook URL %q is missing a host", rawURL)
	}
	return nil
}

func validateRenewBeforeSpec(spec string) error {
	s := strings.TrimSpace(spec)
	if s == "" {
		return nil
	}
	if strings.HasSuffix(s, "%") {
		pctStr := strings.TrimSpace(strings.TrimSuffix(s, "%"))
		pct, err := strconv.ParseFloat(pctStr, 64)
		if err != nil || math.IsNaN(pct) || math.IsInf(pct, 0) || pct <= 0 || pct >= 100 {
			return fmt.Errorf("invalid renewal percentage %q (expected 1%%-99%%)", spec)
		}
		return nil
	}
	d, err := ParseHumanDuration(s)
	if err != nil || d <= 0 {
		return fmt.Errorf("invalid renewal duration %q (expected e.g. 30d, 720h, or 33%%)", spec)
	}
	return nil
}

// ParseHumanDuration parses Go durations plus day ("d") and week ("w") suffixes (e.g., "30d", "2w", "720h", "5s").
func ParseHumanDuration(s string) (time.Duration, error) {
	trimmed := strings.TrimSpace(strings.ToLower(s))
	if trimmed == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if strings.HasSuffix(trimmed, "d") && !strings.ContainsAny(trimmed[:len(trimmed)-1], "hmsw") {
		days, err := strconv.ParseFloat(trimmed[:len(trimmed)-1], 64)
		if err != nil || math.IsNaN(days) || math.IsInf(days, 0) || days < 0 || days > 36500 {
			return 0, fmt.Errorf("invalid day duration %q", s)
		}
		return time.Duration(days * float64(24*time.Hour)), nil
	}
	if strings.HasSuffix(trimmed, "w") && !strings.ContainsAny(trimmed[:len(trimmed)-1], "hmsd") {
		weeks, err := strconv.ParseFloat(trimmed[:len(trimmed)-1], 64)
		if err != nil || math.IsNaN(weeks) || math.IsInf(weeks, 0) || weeks < 0 || weeks > 5200 {
			return 0, fmt.Errorf("invalid week duration %q", s)
		}
		return time.Duration(weeks * float64(7*24*time.Hour)), nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", s, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("duration %q must not be negative", s)
	}
	return d, nil
}

// EffectiveDNS merges a per-certificate DNS override onto the global DNSConfig.
func (c *Config) EffectiveDNS(cert ManagedCert) DNSConfig {
	eff := c.DNS
	if len(c.DNS.Resolvers) > 0 {
		eff.Resolvers = append([]string(nil), c.DNS.Resolvers...)
	}
	if cert.DNS == nil {
		return eff
	}
	o := cert.DNS
	if o.Provider != "" {
		eff.Provider = o.Provider
	}
	if o.Host != "" {
		eff.Host = o.Host
	}
	if o.Port != 0 {
		eff.Port = o.Port
	}
	if o.Zone != "" {
		eff.Zone = o.Zone
	}
	if o.View != "" {
		eff.View = o.View
	}
	if o.APIVersion != "" {
		eff.APIVersion = o.APIVersion
	}
	if o.Username != "" {
		eff.Username = o.Username
	}
	if o.Password != "" {
		eff.Password = o.Password
	}
	if o.APIToken != "" {
		eff.APIToken = o.APIToken
	}
	if o.TSIGKeyName != "" {
		eff.TSIGKeyName = o.TSIGKeyName
	}
	if o.TSIGSecret != "" {
		eff.TSIGSecret = o.TSIGSecret
	}
	if o.TSIGAlgorithm != "" {
		eff.TSIGAlgorithm = o.TSIGAlgorithm
	}
	if o.AWSAccessKeyID != "" {
		eff.AWSAccessKeyID = o.AWSAccessKeyID
	}
	if o.AWSSecretAccessKey != "" {
		eff.AWSSecretAccessKey = o.AWSSecretAccessKey
	}
	if o.AWSSessionToken != "" {
		eff.AWSSessionToken = o.AWSSessionToken
	}
	if o.AWSRegion != "" {
		eff.AWSRegion = o.AWSRegion
	}
	if o.HostedZoneID != "" {
		eff.HostedZoneID = o.HostedZoneID
	}
	if o.GCPProject != "" {
		eff.GCPProject = o.GCPProject
	}
	if o.GCPServiceAccountJSON != "" {
		eff.GCPServiceAccountJSON = o.GCPServiceAccountJSON
	}
	if o.HookCommand != "" {
		eff.HookCommand = o.HookCommand
	}
	if o.MSDNSMode != "" {
		eff.MSDNSMode = o.MSDNSMode
	}
	if o.UseHTTPS {
		eff.UseHTTPS = true
	}
	if o.AllowInsecureHTTP {
		eff.AllowInsecureHTTP = true
	}
	if o.InsecureSkipVerify {
		eff.InsecureSkipVerify = true
	}
	if o.CABundle != "" {
		eff.CABundle = o.CABundle
	}
	if o.CNAMEAlias != "" {
		eff.CNAMEAlias = o.CNAMEAlias
	}
	if len(o.Resolvers) > 0 {
		eff.Resolvers = append([]string(nil), o.Resolvers...)
	}
	if o.PropagationTimeout != "" {
		eff.PropagationTimeout = o.PropagationTimeout
	}
	if o.PollingInterval != "" {
		eff.PollingInterval = o.PollingInterval
	}
	if o.SkipPropagationCheck {
		eff.SkipPropagationCheck = true
	}
	if o.TTL != 0 {
		eff.TTL = o.TTL
	}
	return eff
}

// EffectiveKeyAlg returns the effective key algorithm for cert.
func (c *Config) EffectiveKeyAlg(cert ManagedCert) string {
	if strings.TrimSpace(cert.KeyAlg) != "" {
		return strings.ToLower(strings.TrimSpace(cert.KeyAlg))
	}
	if strings.TrimSpace(c.Defaults.KeyAlg) != "" {
		return strings.ToLower(strings.TrimSpace(c.Defaults.KeyAlg))
	}
	return "ecdsa-p256"
}

// EffectiveRenewBefore returns the effective renewal threshold spec for cert.
func (c *Config) EffectiveRenewBefore(cert ManagedCert) string {
	if strings.TrimSpace(cert.RenewBefore) != "" {
		return strings.TrimSpace(cert.RenewBefore)
	}
	if strings.TrimSpace(c.Defaults.RenewBefore) != "" {
		return strings.TrimSpace(c.Defaults.RenewBefore)
	}
	return "33%"
}

// EffectiveRollbackOnFail returns whether automatic rollback is enabled for cert.
func (c *Config) EffectiveRollbackOnFail(cert ManagedCert) bool {
	if cert.RollbackOnFail != nil {
		return *cert.RollbackOnFail
	}
	if c.Defaults.RollbackOnFail != nil {
		return *c.Defaults.RollbackOnFail
	}
	return true
}

// EffectivePreferredChain returns the preferred issuer CN override for cert.
func (c *Config) EffectivePreferredChain(cert ManagedCert) string {
	if strings.TrimSpace(cert.PreferredChain) != "" {
		return strings.TrimSpace(cert.PreferredChain)
	}
	return strings.TrimSpace(c.CA.PreferredChain)
}

// EffectiveVerifyCABundle returns the trust bundle path used for pre-audit and live verification.
func (c *Config) EffectiveVerifyCABundle(cert ManagedCert) string {
	if strings.TrimSpace(cert.VerifyCABundle) != "" {
		return strings.TrimSpace(cert.VerifyCABundle)
	}
	return strings.TrimSpace(c.CA.CABundle)
}

// EffectiveVerifyRetries returns the live verification retry count.
func (c *Config) EffectiveVerifyRetries() int {
	if c.Defaults.VerifyRetries > 0 {
		return c.Defaults.VerifyRetries
	}
	return 3
}

// EffectiveVerifyDelay returns the delay between live verification retries.
func (c *Config) EffectiveVerifyDelay() time.Duration {
	if c.Defaults.VerifyDelay != "" {
		if d, err := ParseHumanDuration(c.Defaults.VerifyDelay); err == nil && d > 0 {
			return d
		}
	}
	return 2 * time.Second
}

// EffectiveHookTimeout returns the timeout applied to post-deploy reload hooks.
func (c *Config) EffectiveHookTimeout() time.Duration {
	if c.Defaults.HookTimeout != "" {
		if d, err := ParseHumanDuration(c.Defaults.HookTimeout); err == nil && d > 0 {
			return d
		}
	}
	return 60 * time.Second
}

// EffectiveKeepBackups returns how many archived generations to retain per certificate.
func (c *Config) EffectiveKeepBackups() int {
	if c.Defaults.KeepBackups > 0 {
		return c.Defaults.KeepBackups
	}
	return 5
}

// EffectiveLogFile resolves the ACME audit log path and disabled state from
// defaults.log_file, PEEP_ACME_LOG_FILE, or the default <state_dir>/peep_acme.log.
func (c *Config) EffectiveLogFile() (string, bool) {
	if c == nil {
		return ResolveAuditLogPath("", DefaultStateDir())
	}
	stateDir := strings.TrimSpace(c.StateDir)
	if stateDir == "" {
		stateDir = DefaultStateDir()
	}
	return ResolveAuditLogPath(c.Defaults.LogFile, stateDir)
}

// EffectiveLogFormat returns the configured ACME audit log format ("text" or "json").
func (c *Config) EffectiveLogFormat() AuditLogFormat {
	if c == nil {
		return AuditLogText
	}
	if f, err := ParseAuditLogFormat(c.Defaults.LogFormat); err == nil {
		return f
	}
	return AuditLogText
}

// PresetInfo describes an available starter configuration preset.
type PresetInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// PresetOptions customizes GeneratePresetConfig output.
type PresetOptions struct {
	Format       string   // "yaml" (default) or "json"
	CertName     string   // Default derived from first domain or "app"
	Domains      []string // Domains to include in sample certificate
	Email        string   // ACME registration contact email
	Directory    string   // Override CA directory URL (for Vault PKI ACME presets)
	VaultAddr    string   // Vault server address for vault-* presets
	DNSHost      string   // DNS server host (Infoblox / AD DNS)
	DNSZone      string   // DNS authoritative zone
	Webroot      string   // Webroot path for letsencrypt-http01
	DeployDir    string   // Optional directory for deployed certs
	PostHook     string   // Optional reload command
	VerifyTarget string   // Optional live verification host:port
}

// AvailablePresets lists all built-in configuration presets.
func AvailablePresets() []PresetInfo {
	return []PresetInfo{
		{Name: "vault-infoblox-tsig", Description: "HashiCorp Vault PKI ACME + Vault AppRole + Infoblox RFC 2136 TSIG (zero .ini files)"},
		{Name: "vault-infoblox-wapi", Description: "HashiCorp Vault PKI ACME + Vault AppRole + Infoblox WAPI REST"},
		{Name: "vault-msdns", Description: "HashiCorp Vault PKI ACME + Microsoft Active Directory DNS"},
		{Name: "letsencrypt-http01", Description: "Let's Encrypt production with HTTP-01 standalone or webroot"},
		{Name: "letsencrypt-cloudflare", Description: "Let's Encrypt production with Cloudflare DNS-01 (wildcard-ready)"},
		{Name: "letsencrypt-route53", Description: "Let's Encrypt production with AWS Route 53 DNS-01 (wildcard-ready)"},
	}
}

// GeneratePresetConfig builds a validated Config and well-commented YAML (or clean JSON)
// starter document for the requested preset.
func GeneratePresetConfig(preset string, opts PresetOptions) (*Config, string, error) {
	key := strings.ToLower(strings.TrimSpace(preset))
	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format == "" {
		format = "yaml"
	}
	if format != "yaml" && format != "yml" && format != "json" {
		return nil, "", fmt.Errorf("unsupported preset format %q (expected yaml or json)", opts.Format)
	}

	email := strings.TrimSpace(opts.Email)
	if email == "" {
		email = "pki-ops@example.com"
	}
	vaultAddr := strings.TrimSpace(opts.VaultAddr)
	if vaultAddr == "" {
		vaultAddr = "https://vault.internal:8200"
	}
	deployDir := strings.TrimSpace(opts.DeployDir)
	if deployDir == "" {
		deployDir = "/etc/ssl/peep"
	}
	postHook := strings.TrimSpace(opts.PostHook)
	if postHook == "" {
		postHook = "nginx -t && systemctl reload nginx"
	}
	verifyTarget := strings.TrimSpace(opts.VerifyTarget)
	if verifyTarget == "" {
		verifyTarget = "127.0.0.1:443"
	}

	domains := opts.Domains
	if len(domains) == 0 {
		switch key {
		case "letsencrypt-cloudflare", "letsencrypt-route53":
			domains = []string{"example.com", "*.example.com"}
		case "vault-infoblox-tsig", "vault-infoblox-wapi", "vault-msdns":
			domains = []string{"app.corp.example.com"}
		default:
			domains = []string{"app.example.com"}
		}
	}

	certName := strings.TrimSpace(opts.CertName)
	if certName == "" {
		certName = deriveCertName(domains[0])
	}
	if err := ValidateCertName(certName); err != nil {
		return nil, "", fmt.Errorf("invalid cert name %q: %w", certName, err)
	}

	dnsHost := strings.TrimSpace(opts.DNSHost)
	dnsZone := strings.TrimSpace(opts.DNSZone)

	var (
		cfg    *Config
		header string
	)

	switch key {
	case "vault-infoblox-tsig":
		dir := strings.TrimSpace(opts.Directory)
		if dir == "" {
			dir = strings.TrimRight(vaultAddr, "/") + "/v1/pki_int/acme/directory"
		}
		if dnsHost == "" {
			dnsHost = "infoblox-grid.corp.example.com"
		}
		if dnsZone == "" {
			dnsZone = "corp.example.com"
		}
		cfg = &Config{
			Version: CurrentConfigVersion,
			CA: CAConfig{
				Directory: dir,
				Email:     email,
				CABundle:  "/etc/pki/corp-root-ca.pem",
			},
			Vault: VaultSettings{
				Addr:         vaultAddr,
				Auth:         "approle",
				AppRoleMount: "approle",
				CABundle:     "/etc/pki/corp-root-ca.pem",
				RoleID:       "env://VAULT_ROLE_ID",
				SecretID:     "env://VAULT_SECRET_ID",
			},
			DNS: DNSConfig{
				Provider:           "rfc2136",
				Host:               dnsHost,
				Port:               53,
				Zone:               dnsZone,
				TSIGKeyName:        "peep-acme-tsig.",
				TSIGAlgorithm:      "hmac-sha256",
				TSIGSecret:         "vault://secret/data/dns/infoblox#tsig_secret",
				Resolvers:          normalizeResolvers([]string{dnsHost}),
				PropagationTimeout: "2m",
				PollingInterval:    "5s",
				TTL:                60,
			},
			Defaults: defaultCertDefaults(),
			Certificates: []ManagedCert{{
				Name:         certName,
				Domains:      domains,
				Challenge:    "dns-01",
				Deploy:       defaultDeployPaths(deployDir, certName),
				PostHook:     postHook,
				VerifyTarget: verifyTarget,
				VerifySNI:    firstNonWildcard(domains),
			}},
		}
		header = "# peep acme configuration: HashiCorp Vault PKI ACME + Infoblox RFC 2136 TSIG\n" +
			"# Secrets are resolved directly from Vault (vault://) — no static .ini files or external DNS scripts required.\n" +
			"# Run `peep acme test -c acme.yaml` to verify Vault, ACME directory, and DNS connectivity before issuing.\n\n"

	case "vault-infoblox-wapi":
		dir := strings.TrimSpace(opts.Directory)
		if dir == "" {
			dir = strings.TrimRight(vaultAddr, "/") + "/v1/pki_int/acme/directory"
		}
		if dnsHost == "" {
			dnsHost = "infoblox-gm.corp.example.com"
		}
		if dnsZone == "" {
			dnsZone = "corp.example.com"
		}
		cfg = &Config{
			Version: CurrentConfigVersion,
			CA: CAConfig{
				Directory: dir,
				Email:     email,
				CABundle:  "/etc/pki/corp-root-ca.pem",
			},
			Vault: VaultSettings{
				Addr:         vaultAddr,
				Auth:         "approle",
				AppRoleMount: "approle",
				CABundle:     "/etc/pki/corp-root-ca.pem",
				RoleID:       "env://VAULT_ROLE_ID",
				SecretID:     "env://VAULT_SECRET_ID",
			},
			DNS: DNSConfig{
				Provider:           "infoblox",
				Host:               dnsHost,
				Zone:               dnsZone,
				View:               "default",
				APIVersion:         "v2.12",
				Username:           "vault://secret/data/dns/infoblox-wapi#username",
				Password:           "vault://secret/data/dns/infoblox-wapi#password",
				CABundle:           "/etc/pki/corp-root-ca.pem",
				PropagationTimeout: "2m",
				PollingInterval:    "5s",
				TTL:                60,
			},
			Defaults: defaultCertDefaults(),
			Certificates: []ManagedCert{{
				Name:         certName,
				Domains:      domains,
				Challenge:    "dns-01",
				Deploy:       defaultDeployPaths(deployDir, certName),
				PostHook:     postHook,
				VerifyTarget: verifyTarget,
				VerifySNI:    firstNonWildcard(domains),
			}},
		}
		header = "# peep acme configuration: HashiCorp Vault PKI ACME + Infoblox WAPI REST\n" +
			"# WAPI credentials are fetched dynamically from Vault via AppRole authentication.\n" +
			"# Run `peep acme test -c acme.yaml` to validate all endpoints and permissions.\n\n"

	case "vault-msdns":
		dir := strings.TrimSpace(opts.Directory)
		if dir == "" {
			dir = strings.TrimRight(vaultAddr, "/") + "/v1/pki_int/acme/directory"
		}
		if dnsHost == "" {
			dnsHost = "dc01.corp.example.com"
		}
		if dnsZone == "" {
			dnsZone = "corp.example.com"
		}
		cfg = &Config{
			Version: CurrentConfigVersion,
			CA: CAConfig{
				Directory: dir,
				Email:     email,
				CABundle:  "/etc/pki/corp-root-ca.pem",
			},
			Vault: VaultSettings{
				Addr:         vaultAddr,
				Auth:         "approle",
				AppRoleMount: "approle",
				CABundle:     "/etc/pki/corp-root-ca.pem",
				RoleID:       "env://VAULT_ROLE_ID",
				SecretID:     "env://VAULT_SECRET_ID",
			},
			DNS: DNSConfig{
				Provider:           "msdns",
				Host:               dnsHost,
				Zone:               dnsZone,
				MSDNSMode:          "auto",
				Username:           "vault://secret/data/dns/msdns#username",
				Password:           "vault://secret/data/dns/msdns#password",
				UseHTTPS:           true,
				CABundle:           "/etc/pki/corp-root-ca.pem",
				Resolvers:          normalizeResolvers([]string{dnsHost}),
				PropagationTimeout: "2m",
				PollingInterval:    "5s",
				TTL:                60,
			},
			Defaults: defaultCertDefaults(),
			Certificates: []ManagedCert{{
				Name:         certName,
				Domains:      domains,
				Challenge:    "dns-01",
				Deploy:       defaultDeployPaths(deployDir, certName),
				PostHook:     postHook,
				VerifyTarget: verifyTarget,
				VerifySNI:    firstNonWildcard(domains),
			}},
		}
		header = "# peep acme configuration: HashiCorp Vault PKI ACME + Microsoft Active Directory DNS\n" +
			"# msdns_mode: auto uses native PowerShell/Kerberos on Windows and WinRM over HTTPS (or RFC 2136) on Linux/AIX.\n" +
			"# Run `peep acme test -c acme.yaml` to verify connectivity before issuing.\n\n"

	case "letsencrypt-http01":
		challenge := "http-01"
		webroot := strings.TrimSpace(opts.Webroot)
		httpAddr := ":80"
		if webroot != "" {
			challenge = "webroot"
			httpAddr = ""
		}
		cfg = &Config{
			Version: CurrentConfigVersion,
			CA: CAConfig{
				Preset: "letsencrypt",
				Email:  email,
			},
			Defaults: defaultCertDefaults(),
			Certificates: []ManagedCert{{
				Name:         certName,
				Domains:      domains,
				Challenge:    challenge,
				HTTPAddr:     httpAddr,
				Webroot:      webroot,
				Deploy:       defaultDeployPaths(deployDir, certName),
				PostHook:     postHook,
				VerifyTarget: verifyTarget,
				VerifySNI:    firstNonWildcard(domains),
			}},
		}
		header = "# peep acme configuration: Let's Encrypt Production (HTTP-01)\n" +
			"# Switch ca.preset to \"letsencrypt-staging\" while testing to avoid production rate limits.\n" +
			"# To use an existing web server instead of binding :80, set challenge: webroot and webroot: /var/www/html.\n\n"

	case "letsencrypt-cloudflare":
		cfg = &Config{
			Version: CurrentConfigVersion,
			CA: CAConfig{
				Preset: "letsencrypt",
				Email:  email,
			},
			DNS: DNSConfig{
				Provider:           "cloudflare",
				APIToken:           "env://CLOUDFLARE_API_TOKEN",
				PropagationTimeout: "2m",
				PollingInterval:    "5s",
				TTL:                120,
			},
			Defaults: defaultCertDefaults(),
			Certificates: []ManagedCert{{
				Name:         certName,
				Domains:      domains,
				Challenge:    "dns-01",
				Deploy:       defaultDeployPaths(deployDir, certName),
				PostHook:     postHook,
				VerifyTarget: verifyTarget,
				VerifySNI:    firstNonWildcard(domains),
			}},
		}
		header = "# peep acme configuration: Let's Encrypt Production + Cloudflare DNS-01 (wildcard-ready)\n" +
			"# Export CLOUDFLARE_API_TOKEN with Zone:DNS:Edit permission before running `peep acme test` or `peep acme renew`.\n\n"

	case "letsencrypt-route53":
		cfg = &Config{
			Version: CurrentConfigVersion,
			CA: CAConfig{
				Preset: "letsencrypt",
				Email:  email,
			},
			DNS: DNSConfig{
				Provider:           "route53",
				AWSRegion:          "us-east-1",
				AWSAccessKeyID:     "env://AWS_ACCESS_KEY_ID",
				AWSSecretAccessKey: "env://AWS_SECRET_ACCESS_KEY",
				PropagationTimeout: "3m",
				PollingInterval:    "5s",
				TTL:                60,
			},
			Defaults: defaultCertDefaults(),
			Certificates: []ManagedCert{{
				Name:         certName,
				Domains:      domains,
				Challenge:    "dns-01",
				Deploy:       defaultDeployPaths(deployDir, certName),
				PostHook:     postHook,
				VerifyTarget: verifyTarget,
				VerifySNI:    firstNonWildcard(domains),
			}},
		}
		header = "# peep acme configuration: Let's Encrypt Production + AWS Route 53 DNS-01 (wildcard-ready)\n" +
			"# Uses AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (plus optional AWS_SESSION_TOKEN) or vault:// references.\n\n"

	default:
		names := make([]string, 0, len(AvailablePresets()))
		for _, p := range AvailablePresets() {
			names = append(names, p.Name)
		}
		return nil, "", fmt.Errorf("unknown preset %q (available: %s)", preset, strings.Join(names, ", "))
	}

	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, "", fmt.Errorf("generated preset %q failed validation: %w", key, err)
	}

	if format == "json" {
		raw, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return nil, "", fmt.Errorf("marshal preset JSON: %w", err)
		}
		return cfg, string(raw) + "\n", nil
	}

	var buf bytes.Buffer
	header = strings.TrimRight(header, "\n") + "\n" +
		"# Audit log: defaults to <state_dir>/peep_acme.log (override via defaults.log_file, PEEP_ACME_LOG_FILE, or --log-file; set \"off\" to disable).\n\n"
	buf.WriteString(header)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		_ = enc.Close()
		return nil, "", fmt.Errorf("marshal preset YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, "", fmt.Errorf("finalize preset YAML: %w", err)
	}
	rendered := strings.Replace(
		buf.String(),
		"defaults:\n",
		"defaults:\n  # log_file: /var/log/peep/peep_acme.log  # default: <state_dir>/peep_acme.log (or \"off\")\n  # log_format: text                       # text or json\n",
		1,
	)
	return cfg, rendered, nil
}

func defaultCertDefaults() CertDefaults {
	return CertDefaults{
		KeyAlg:         "ecdsa-p256",
		RenewBefore:    "33%",
		KeepBackups:    5,
		RollbackOnFail: BoolPtr(true),
		VerifyRetries:  3,
		VerifyDelay:    "2s",
		HookTimeout:    "60s",
	}
}

func defaultDeployPaths(baseDir, certName string) DeployConfig {
	return DeployConfig{
		CertPath:      filepath.ToSlash(filepath.Join(baseDir, certName+".crt")),
		FullchainPath: filepath.ToSlash(filepath.Join(baseDir, certName+".fullchain.pem")),
		KeyPath:       filepath.ToSlash(filepath.Join(baseDir, certName+".key")),
	}
}

func deriveCertName(domain string) string {
	d := strings.TrimSpace(domain)
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "app"
	}
	var b strings.Builder
	for _, r := range d {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), ".-")
	if out == "" || out == "." || out == ".." {
		return "app"
	}
	return out
}

func firstNonWildcard(domains []string) string {
	for _, d := range domains {
		d = strings.TrimSpace(d)
		if d != "" && !strings.HasPrefix(d, "*.") {
			return d
		}
	}
	if len(domains) > 0 {
		return strings.TrimPrefix(strings.TrimSpace(domains[0]), "*.")
	}
	return ""
}
