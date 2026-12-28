package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"
	xacme "golang.org/x/crypto/acme"
	"gopkg.in/yaml.v3"

	"github.com/thexsa/peep/internal/acme"
	acmedns "github.com/thexsa/peep/internal/acme/dns"
	"github.com/thexsa/peep/internal/acme/secrets"
	"github.com/thexsa/peep/internal/analyzer"
	"github.com/thexsa/peep/internal/ui"
)

// ─────────────────────────────────────────────────────────────────────────────
// Shared ACME flags & subcommand flag holders
// ─────────────────────────────────────────────────────────────────────────────

var (
	// Shared persistent flags on `peep acme`
	acmeFlagConfig    string
	acmeFlagStateDir  string
	acmeFlagLogFile   string
	acmeFlagLogFormat string
	acmeFlagNoLog     bool

	// `peep acme init` flags
	acmeInitPreset       string
	acmeInitFormat       string
	acmeInitOut          string
	acmeInitDomains      []string
	acmeInitEmail        string
	acmeInitDirectory    string
	acmeInitVaultAddr    string
	acmeInitDNSHost      string
	acmeInitCABundle     string
	acmeInitDeployHook   string
	acmeInitVerifyTarget string
	acmeInitOverwrite    bool

	// `peep acme register` flags
	acmeRegCA                string
	acmeRegDirectory         string
	acmeRegEmail             string
	acmeRegCABundle          string
	acmeRegEABKID            string
	acmeRegEABHMAC           string
	acmeRegAllowInsecureACME bool

	// `peep acme issue` flags
	acmeIssueName                 string
	acmeIssueCA                   string
	acmeIssueStaging              bool
	acmeIssueDirectory            string
	acmeIssueEmail                string
	acmeIssueCABundle             string
	acmeIssueEABKID               string
	acmeIssueEABHMAC              string
	acmeIssuePreferredChain       string
	acmeIssueAllowInsecureACME    bool
	acmeIssueChallenge            string
	acmeIssueHTTPAddr             string
	acmeIssueWebroot              string
	acmeIssueALPNAddr             string
	acmeIssueDNS                  string
	acmeIssueDNSHost              string
	acmeIssueDNSZone              string
	acmeIssueDNSView              string
	acmeIssueDNSHook              string
	acmeIssueDNSAlias             string
	acmeIssueMSDNSMode            string
	acmeIssueTSIGKeyName          string
	acmeIssueTSIGSecret           string
	acmeIssueTSIGAlg              string
	acmeIssueSkipPropagationCheck bool
	acmeIssueVaultAddr            string
	acmeIssueVaultAuth            string
	acmeIssueVaultNamespace       string
	acmeIssueVaultCABundle        string
	acmeIssueAlg                  string
	acmeIssueReuseKey             bool
	acmeIssueDeployCert           string
	acmeIssueDeployChain          string
	acmeIssueDeployFullchain      string
	acmeIssueDeployKey            string
	acmeIssueDeployCombined       string
	acmeIssueDeployP12            string
	acmeIssueDeployP12SecretURI   string
	acmeIssueDeployP12Legacy      bool
	acmeIssuePostHook             string
	acmeIssueDeployHook           string
	acmeIssueVerifyTarget         string
	acmeIssueVerifySNI            string
	acmeIssueVerifyProto          string
	acmeIssueVerifyRetries        int
	acmeIssueVerifyDelay          string
	acmeIssueNoRollback           bool
	acmeIssueForce                bool
	acmeIssueDryRun               bool
	acmeIssueNoSave               bool

	// `peep acme renew` flags
	acmeRenewName              string
	acmeRenewForce             bool
	acmeRenewDryRun            bool
	acmeRenewJitter            string
	acmeRenewNoARI             bool
	acmeRenewAllowInsecureACME bool

	// `peep acme status` flags
	acmeStatusLive bool

	// `peep acme revoke` flags
	acmeRevokeReason string

	// `peep acme daemon` flags
	acmeDaemonInterval    string
	acmeDaemonJitter      string
	acmeDaemonMetricsAddr string
	acmeDaemonWebhookURL  string
	acmeDaemonRunOnce     bool

	// `peep acme schedule` flags
	acmeScheduleInterval     string
	acmeScheduleJitter       string
	acmeScheduleUser         bool
	acmeScheduleDryRun       bool
	acmeScheduleServiceUser  string
	acmeScheduleServiceGroup string
)

// ─────────────────────────────────────────────────────────────────────────────
// Concrete Adapter Layer (secrets.Resolver & dns.Provider -> internal/acme)
// ─────────────────────────────────────────────────────────────────────────────

func newACMESecretResolver(v acme.VaultSettings) (*secrets.Resolver, error) {
	return secrets.NewResolver(secrets.VaultConfig{
		Addr:                   v.Addr,
		Auth:                   v.Auth,
		Namespace:              v.Namespace,
		CABundle:               v.CABundle,
		InsecureSkipVerify:     v.InsecureSkipVerify,
		FollowStandbyRedirects: v.FollowStandbyRedirects,
		RoleID:                 v.RoleID,
		SecretID:               v.SecretID,
		AppRoleMount:           v.AppRoleMount,
		Token:                  v.Token,
		TokenFile:              v.TokenFile,
		K8sRole:                v.K8sRole,
		K8sMount:               v.K8sMount,
		K8sJWTPath:             v.K8sJWTPath,
	})
}

func mapDNSConfigToProviderConfig(cfg acme.DNSConfig) (acmedns.ProviderConfig, error) {
	var propTimeout time.Duration
	if strings.TrimSpace(cfg.PropagationTimeout) != "" {
		d, err := acme.ParseHumanDuration(cfg.PropagationTimeout)
		if err != nil {
			return acmedns.ProviderConfig{}, fmt.Errorf("invalid dns.propagation_timeout %q: %w", cfg.PropagationTimeout, err)
		}
		propTimeout = d
	}

	var pollInterval time.Duration
	if strings.TrimSpace(cfg.PollingInterval) != "" {
		d, err := acme.ParseHumanDuration(cfg.PollingInterval)
		if err != nil {
			return acmedns.ProviderConfig{}, fmt.Errorf("invalid dns.polling_interval %q: %w", cfg.PollingInterval, err)
		}
		pollInterval = d
	}

	return acmedns.ProviderConfig{
		Provider:              cfg.Provider,
		Host:                  cfg.Host,
		Port:                  cfg.Port,
		Zone:                  cfg.Zone,
		View:                  cfg.View,
		APIVersion:            cfg.APIVersion,
		Username:              cfg.Username,
		Password:              cfg.Password,
		APIToken:              cfg.APIToken,
		TSIGKeyName:           cfg.TSIGKeyName,
		TSIGSecret:            cfg.TSIGSecret,
		TSIGAlgorithm:         cfg.TSIGAlgorithm,
		AWSAccessKeyID:        cfg.AWSAccessKeyID,
		AWSSecretAccessKey:    cfg.AWSSecretAccessKey,
		AWSSessionToken:       cfg.AWSSessionToken,
		AWSRegion:             cfg.AWSRegion,
		HostedZoneID:          cfg.HostedZoneID,
		GCPProject:            cfg.GCPProject,
		GCPServiceAccountJSON: cfg.GCPServiceAccountJSON,
		HookCommand:           cfg.HookCommand,
		MSDNSMode:             cfg.MSDNSMode,
		UseHTTPS:              cfg.UseHTTPS,
		AllowInsecureHTTP:     cfg.AllowInsecureHTTP,
		InsecureSkipVerify:    cfg.InsecureSkipVerify,
		CABundle:              cfg.CABundle,
		CNAMEAlias:            cfg.CNAMEAlias,
		Resolvers:             append([]string(nil), cfg.Resolvers...),
		PropagationTimeout:    propTimeout,
		PollingInterval:       pollInterval,
		SkipPropagationCheck:  cfg.SkipPropagationCheck,
		TTL:                   cfg.TTL,
	}, nil
}

func newACMEDNSProviderFactory(sr *secrets.Resolver) acme.DNSProviderFactory {
	return func(cfg acme.DNSConfig, _ acme.SecretResolver) (acme.DNSChallenger, error) {
		pcfg, err := mapDNSConfigToProviderConfig(cfg)
		if err != nil {
			return nil, err
		}
		return acmedns.NewProvider(pcfg, sr)
	}
}

func effectiveDNSForDomain(cfg *acme.Config, domain string) acme.DNSConfig {
	if cfg == nil {
		return acme.DNSConfig{}
	}
	target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	for _, cert := range cfg.Certificates {
		for _, d := range cert.Domains {
			clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			if clean == target || strings.TrimPrefix(clean, "*.") == target {
				return cfg.EffectiveDNS(cert)
			}
		}
	}
	return cfg.DNS
}

func newACMEManager(cfg *acme.Config, sr *secrets.Resolver, auditLog *acme.AuditLogger, cmdName string) (*acme.Manager, error) {
	return acme.NewManager(acme.ManagerOptions{
		Config:             cfg,
		SecretResolver:     sr,
		DNSProviderFactory: newACMEDNSProviderFactory(sr),
		AuditLog:           auditLog,
		Command:            cmdName,
		ChallengeFQDNFunc: func(ctx context.Context, domain, cnameAlias string) (string, error) {
			effDNS := effectiveDNSForDomain(cfg, domain)
			return acmedns.ResolveChallengeFQDN(ctx, domain, cnameAlias, effDNS.Resolvers)
		},
		DNSPropagationFunc: func(ctx context.Context, domain, cnameAlias, expectedValue string) (string, error) {
			effDNS := effectiveDNSForDomain(cfg, domain)
			fqdn, err := acmedns.ResolveChallengeFQDN(ctx, domain, cnameAlias, effDNS.Resolvers)
			if err != nil {
				return "", err
			}
			timeout := 2 * time.Minute
			if strings.TrimSpace(effDNS.PropagationTimeout) != "" {
				if d, pErr := acme.ParseHumanDuration(effDNS.PropagationTimeout); pErr == nil && d > 0 {
					timeout = d
				}
			}
			interval := 5 * time.Second
			if strings.TrimSpace(effDNS.PollingInterval) != "" {
				if d, pErr := acme.ParseHumanDuration(effDNS.PollingInterval); pErr == nil && d > 0 {
					interval = d
				}
			}
			if err := acmedns.WaitForPropagation(ctx, fqdn, expectedValue, effDNS.Resolvers, timeout, interval); err != nil {
				return fqdn, err
			}
			return fqdn, nil
		},
	})
}

// ─────────────────────────────────────────────────────────────────────────────
// Command Tree Definitions
// ─────────────────────────────────────────────────────────────────────────────

var acmeCmd = &cobra.Command{
	Use:   "acme",
	Short: "[beta] Enterprise ACME certificate automation (issue, renew, verify, rollback)",
	Long: `peep acme -- Closed-loop enterprise ACME certificate lifecycle automation.

Status: Beta -- validate with 'peep acme test', '--staging', and '--dry-run' before production cutover.

Automates issuance, RFC 9773 ARI renewal, HashiCorp Vault secret resolution,
native DNS-01 providers (Infoblox, RFC 2136 TSIG, Microsoft AD DNS, Cloudflare,
Route 53, DigitalOcean, Google Cloud DNS), offline pre-audit, atomic deployment,
live TLS wire verification, and automatic rollback on failure.

Subcommands:
  init       Generate a ready-to-use YAML or JSON config from a preset
  test       Pre-flight connectivity, Vault auth, ACME directory, and DNS doctor
  register   Register or verify an ACME account (with optional EAB)
  issue      Issue certificates from config or direct CLI flags
  renew      Renew managed certificates (ARI-aware, jitter-capable)
  status     Inspect on-disk, ARI, and optional --live TLS wire status
  rollback   Revert a certificate to its previous archived generation
  revoke     Revoke a managed or local certificate with the ACME CA
  daemon     Foreground renewal daemon with optional Prometheus /metrics
  schedule   Install, inspect, or remove OS-native renewal schedules

Run 'peep acme --examples' for enterprise and public CA recipes.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if flagExamples {
			if flagPlainText {
				ui.EnablePlainText()
			}
			renderExamples(acmeExamples())
			return nil
		}
		return cmd.Help()
	},
}

var acmeInitCmd = &cobra.Command{
	Use:   "init",
	Short: "Generate a ready-to-use ACME YAML or JSON config from a preset",
	Long: `Generate a starter peep acme configuration file (acme.yaml or acme.json)
tailored to enterprise Vault PKI + Infoblox/AD DNS or public Let's Encrypt setups.`,
	Args: cobra.NoArgs,
	RunE: runACMEInit,
}

var acmeTestCmd = &cobra.Command{
	Use:   "test",
	Short: "Pre-flight enterprise connectivity, Vault auth, ACME, and DNS doctor",
	Long: `Run non-destructive pre-flight checks against an ACME configuration:
  - Config schema validation
  - HashiCorp Vault authentication & token lookup (when Vault is configured)
  - ACME directory reachability & RFC 9773 ARI capability discovery
  - Secret reference resolution (zero secret values printed)
  - DNS-01 provider connectivity & credentials check
  - Deploy hook executability and state/deploy directory writability

Exits 0 when all required checks pass, 2 if any required check fails.`,
	Args: cobra.NoArgs,
	RunE: runACMETest,
}

var acmeRegisterCmd = &cobra.Command{
	Use:   "register",
	Short: "Register or verify an ACME account with the CA",
	Long: `Register or verify the persisted ACME account key against the configured CA,
optionally binding External Account Binding (EAB) credentials resolved via
vault://, env://, or file:// references.`,
	Args: cobra.NoArgs,
	RunE: runACMERegister,
}

var acmeIssueCmd = &cobra.Command{
	Use:   "issue [domain...]",
	Short: "Issue certificates via config file or direct CLI flags",
	Long: `Execute the 7-stage closed-loop ACME issuance pipeline:
  1. Pre-flight (local state, SAN drift, ARI, renewal window)
  2. Acquire (ACME order, challenge solve, CSR finalization, preferred chain)
  3. Offline Pre-Audit (chain order, trust store, SANs, private key match)
  4. Atomic Swap + Archive Backup + Deploy (PEM, combined PEM, PKCS#12)
  5. Reload Hook (timeout-bounded command with PEEP_* env vars)
  6. Live Wire Verification (confirm exact new serial on verify_target)
  7. Commit + Prune + Webhook (or Automatic Rollback on Stage 5/6 failure)

Works both config-backed ('peep acme issue -c ./acme.yaml') and imperatively
('peep acme issue example.com --email ops@example.com --challenge http-01').`,
	Args: cobra.ArbitraryArgs,
	RunE: runACMEIssue,
}

var acmeRenewCmd = &cobra.Command{
	Use:   "renew",
	Short: "Renew managed certificates with ARI awareness and closed-loop verification",
	Long: `Evaluate and renew all managed certificates in config (or a single --name).
Supports RFC 9773 ARI renewal windows, optional randomized --jitter for cron/launchd,
--dry-run inspection, and automatic rollback if reload or live verification fails.`,
	Args: cobra.NoArgs,
	RunE: runACMERenew,
}

var acmeStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show on-disk, ARI, and optional live TLS wire status for managed certs",
	Long: `Inspect all managed certificates in config, displaying remaining validity,
RFC 9773 ARI window status, on-disk serial, and optional --live wire serial match.
Honors global --fail and --min-days flags (exiting 2 on failure/drift/threshold).`,
	Args: cobra.NoArgs,
	RunE: runACMEStatus,
}

var acmeRollbackCmd = &cobra.Command{
	Use:   "rollback <name>",
	Short: "Revert a managed certificate to its previous archived generation",
	Long: `Restore the previous archived generation for <name>, re-deploy configured
certificate files, re-run post_hook, and re-verify live verify_target if set.`,
	Args: cobra.MaximumNArgs(1),
	RunE: runACMERollback,
}

var acmeRevokeCmd = &cobra.Command{
	Use:   "revoke <name-or-cert-path>",
	Short: "Revoke a managed certificate or local certificate PEM/DER file",
	Long: `Revoke an active managed certificate (by name) or a local certificate file
at the configured ACME CA using the persisted ACME account key.`,
	Args: cobra.MaximumNArgs(1),
	RunE: runACMERevoke,
}

var acmeDaemonCmd = &cobra.Command{
	Use:   "daemon",
	Short: "Run foreground ACME renewal daemon with optional Prometheus /metrics",
	Long: `Run a foreground renewal loop with randomized jitter, clean SIGINT/SIGTERM
shutdown, webhook notifications, and an optional Prometheus /metrics + /healthz server.`,
	Args: cobra.NoArgs,
	RunE: runACMEDaemon,
}

var acmeScheduleCmd = &cobra.Command{
	Use:   "schedule",
	Short: "Manage OS-native scheduled ACME renewals (systemd, launchd, schtasks, cron)",
	Long: `Plan, install, inspect, or remove OS-native periodic ACME renewal schedules
(systemd timers on Linux, launchd plists on macOS, Task Scheduler on Windows,
and POSIX crontab on AIX/BSD/non-systemd Unix).`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if flagExamples {
			if flagPlainText {
				ui.EnablePlainText()
			}
			renderExamples(acmeExamples())
			return nil
		}
		return cmd.Help()
	},
}

var acmeScheduleInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install (or preview with --dry-run) the OS-native renewal schedule",
	Args:  cobra.NoArgs,
	RunE:  runACMEScheduleInstall,
}

var acmeScheduleStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show whether the OS-native renewal schedule is installed and active",
	Args:  cobra.NoArgs,
	RunE:  runACMEScheduleStatus,
}

var acmeScheduleRemoveCmd = &cobra.Command{
	Use:   "remove",
	Short: "Disable and remove the OS-native renewal schedule",
	Args:  cobra.NoArgs,
	RunE:  runACMEScheduleRemove,
}

func init() {
	// Shadow rootCmd's persistent `--connect` (-c) without a shorthand on `acmeCmd`
	// so `-c` / `--config` binds cleanly across `peep acme` and all subcommands
	// without colliding with `rootCmd`'s `-c` shorthand in pflag.
	acmeCmd.PersistentFlags().Bool("connect", false, "")
	_ = acmeCmd.PersistentFlags().MarkHidden("connect")

	acmeCmd.PersistentFlags().StringVarP(&acmeFlagConfig, "config", "c", "", "Path to ACME config `file` (acme.yaml or acme.json)")
	acmeCmd.PersistentFlags().StringVar(&acmeFlagStateDir, "state-dir", "", "Override ACME state directory (`path`)")
	acmeCmd.PersistentFlags().StringVar(&acmeFlagLogFile, "log-file", "", "ACME audit log file or directory (default: <state-dir>/peep_acme.log; 'off' to disable)")
	acmeCmd.PersistentFlags().StringVar(&acmeFlagLogFormat, "log-format", "", "ACME audit log format: text or json (default: text)")
	acmeCmd.PersistentFlags().BoolVar(&acmeFlagNoLog, "no-log", false, "Disable writing ACME audit log entries for this run")

	// `peep acme init` flags
	acmeInitCmd.Flags().StringVar(&acmeInitPreset, "preset", "letsencrypt-http01", "Config preset: vault-infoblox-tsig, vault-infoblox-wapi, vault-msdns, letsencrypt-http01, letsencrypt-cloudflare, letsencrypt-route53")
	acmeInitCmd.Flags().StringVar(&acmeInitFormat, "format", "", "Output format: yaml or json (auto-detected from --out extension)")
	acmeInitCmd.Flags().StringVarP(&acmeInitOut, "out", "o", "", "Output config file `path` (default: ./acme.yaml or ./acme.json)")
	acmeInitCmd.Flags().StringSliceVar(&acmeInitDomains, "domain", nil, "Domain(s) to include in starter config (repeatable)")
	acmeInitCmd.Flags().StringVar(&acmeInitEmail, "email", "", "ACME account contact email")
	acmeInitCmd.Flags().StringVar(&acmeInitDirectory, "directory", "", "Custom ACME directory URL (e.g. Vault PKI ACME endpoint)")
	acmeInitCmd.Flags().StringVar(&acmeInitVaultAddr, "vault-addr", "", "HashiCorp Vault server URL for vault-* presets")
	acmeInitCmd.Flags().StringVar(&acmeInitDNSHost, "dns-host", "", "DNS server host (Infoblox Grid / AD DNS server)")
	acmeInitCmd.Flags().StringVar(&acmeInitCABundle, "ca-bundle", "", "Custom private CA root bundle `path`")
	acmeInitCmd.Flags().StringVar(&acmeInitDeployHook, "deploy-hook", "", "Post-deploy reload command (e.g. 'nginx -t && systemctl reload nginx')")
	acmeInitCmd.Flags().StringVar(&acmeInitVerifyTarget, "verify-target", "", "Live TLS verification target host:port (e.g. 127.0.0.1:443)")
	acmeInitCmd.Flags().BoolVar(&acmeInitOverwrite, "overwrite", false, "Overwrite output file if it already exists")

	// `peep acme register` flags
	acmeRegisterCmd.Flags().StringVar(&acmeRegCA, "ca", "", "CA preset: letsencrypt, letsencrypt-staging, zerossl, google, google-staging, buypass")
	acmeRegisterCmd.Flags().StringVar(&acmeRegDirectory, "directory", "", "Custom ACME directory URL")
	acmeRegisterCmd.Flags().StringVar(&acmeRegEmail, "email", "", "ACME account contact email")
	acmeRegisterCmd.Flags().StringVar(&acmeRegCABundle, "ca-bundle", "", "Custom CA trust bundle `path` for ACME directory HTTPS")
	acmeRegisterCmd.Flags().StringVar(&acmeRegEABKID, "eab-kid", "", "External Account Binding Key ID (supports vault://, env://, file://)")
	acmeRegisterCmd.Flags().StringVar(&acmeRegEABHMAC, "eab-hmac", "", "External Account Binding HMAC key (supports vault://, env://, file://)")
	acmeRegisterCmd.Flags().BoolVar(&acmeRegAllowInsecureACME, "allow-insecure-acme", false, "Allow plain http:// ACME directory URL (local testing only)")

	// `peep acme issue` flags
	acmeIssueCmd.Flags().StringVar(&acmeIssueName, "name", "", "Certificate name in config or state store")
	acmeIssueCmd.Flags().StringVar(&acmeIssueCA, "ca", "", "CA preset: letsencrypt, letsencrypt-staging, zerossl, google, google-staging, buypass")
	acmeIssueCmd.Flags().BoolVar(&acmeIssueStaging, "staging", false, "Shortcut for --ca letsencrypt-staging")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDirectory, "directory", "", "Custom ACME directory URL")
	acmeIssueCmd.Flags().StringVar(&acmeIssueEmail, "email", "", "ACME account contact email")
	acmeIssueCmd.Flags().StringVar(&acmeIssueCABundle, "ca-bundle", "", "Custom CA trust bundle `path`")
	acmeIssueCmd.Flags().StringVar(&acmeIssueEABKID, "eab-kid", "", "EAB Key ID (supports vault://, env://, file://)")
	acmeIssueCmd.Flags().StringVar(&acmeIssueEABHMAC, "eab-hmac", "", "EAB HMAC key (supports vault://, env://, file://)")
	acmeIssueCmd.Flags().StringVar(&acmeIssuePreferredChain, "preferred-chain", "", "Preferred issuing CA Common Name when CA offers alternate chains")
	acmeIssueCmd.Flags().BoolVar(&acmeIssueAllowInsecureACME, "allow-insecure-acme", false, "Allow plain http:// ACME directory URL (local testing only)")
	acmeIssueCmd.Flags().StringVar(&acmeIssueChallenge, "challenge", "http-01", "ACME challenge type: http-01, webroot, tls-alpn-01, dns-01")
	acmeIssueCmd.Flags().StringVar(&acmeIssueHTTPAddr, "http-addr", "", "Listen address for standalone HTTP-01 challenge (default :80)")
	acmeIssueCmd.Flags().StringVar(&acmeIssueWebroot, "webroot", "", "Webroot directory for HTTP-01 webroot challenge")
	acmeIssueCmd.Flags().StringVar(&acmeIssueALPNAddr, "alpn-addr", "", "Listen address for standalone TLS-ALPN-01 challenge (default :443)")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDNS, "dns", "", "DNS-01 provider: infoblox, rfc2136, msdns, cloudflare, route53, digitalocean, gcloud, hook, manual")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDNSHost, "dns-host", "", "DNS provider server host or URL")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDNSZone, "dns-zone", "", "Authoritative DNS zone")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDNSView, "dns-view", "", "DNS view name (e.g. Infoblox DNS view)")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDNSHook, "dns-hook", "", "External executable command for --dns hook")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDNSAlias, "dns-alias", "", "Explicit CNAME delegation target FQDN for DNS-01")
	acmeIssueCmd.Flags().StringVar(&acmeIssueMSDNSMode, "msdns-mode", "", "Microsoft DNS transport mode: auto, powershell, winrm, rfc2136")
	acmeIssueCmd.Flags().StringVar(&acmeIssueTSIGKeyName, "tsig-key-name", "", "RFC 8945 TSIG key name for RFC 2136 updates")
	acmeIssueCmd.Flags().StringVar(&acmeIssueTSIGSecret, "tsig-secret", "", "RFC 8945 TSIG secret (supports vault://, env://, file://)")
	acmeIssueCmd.Flags().StringVar(&acmeIssueTSIGAlg, "tsig-alg", "", "TSIG HMAC algorithm: hmac-sha256, hmac-sha512, hmac-sha1, hmac-md5")
	acmeIssueCmd.Flags().BoolVar(&acmeIssueSkipPropagationCheck, "skip-propagation-check", false, "Skip local DNS TXT propagation polling before ACME validation")
	acmeIssueCmd.Flags().StringVar(&acmeIssueVaultAddr, "vault-addr", "", "HashiCorp Vault server URL")
	acmeIssueCmd.Flags().StringVar(&acmeIssueVaultAuth, "vault-auth", "", "HashiCorp Vault auth method: auto, approle, token, kubernetes")
	acmeIssueCmd.Flags().StringVar(&acmeIssueVaultNamespace, "vault-namespace", "", "HashiCorp Vault Enterprise namespace")
	acmeIssueCmd.Flags().StringVar(&acmeIssueVaultCABundle, "vault-ca-bundle", "", "Custom CA bundle `path` for HashiCorp Vault TLS")
	acmeIssueCmd.Flags().StringVar(&acmeIssueAlg, "alg", "ecdsa-p256", "Certificate private key algorithm: ecdsa-p256, ecdsa-p384, rsa-2048, rsa-4096")
	acmeIssueCmd.Flags().BoolVar(&acmeIssueReuseKey, "reuse-key", false, "Reuse existing private key on renewal (for DANE TLSA / pinning)")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDeployCert, "deploy-cert", "", "Deploy leaf certificate PEM to `path`")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDeployChain, "deploy-chain", "", "Deploy intermediate chain PEM to `path`")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDeployFullchain, "deploy-fullchain", "", "Deploy fullchain PEM to `path`")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDeployKey, "deploy-key", "", "Deploy private key PEM (0600) to `path`")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDeployCombined, "deploy-combined", "", "Deploy HAProxy-style combined fullchain+key PEM (0600) to `path`")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDeployP12, "deploy-p12", "", "Deploy PKCS#12 (.p12/.pfx) bundle to `path`")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDeployP12SecretURI, "deploy-p12-password", "", "PKCS#12 encryption password (supports vault://, env://, file://)")
	acmeIssueCmd.Flags().BoolVar(&acmeIssueDeployP12Legacy, "deploy-p12-legacy", false, "Use legacy RC2/3DES PKCS#12 encoding for older Java/Windows/IIS")
	acmeIssueCmd.Flags().StringVar(&acmeIssuePostHook, "post-hook", "", "Reload command to execute after atomic deploy")
	acmeIssueCmd.Flags().StringVar(&acmeIssueDeployHook, "deploy-hook", "", "Alias for --post-hook")
	acmeIssueCmd.Flags().StringVar(&acmeIssueVerifyTarget, "verify-target", "", "Live TLS endpoint host:port to verify newly issued serial")
	acmeIssueCmd.Flags().StringVar(&acmeIssueVerifySNI, "verify-sni", "", "TLS SNI hostname override for --verify-target")
	acmeIssueCmd.Flags().StringVar(&acmeIssueVerifyProto, "verify-proto", "", "Protocol override for --verify-target (tls, smtp, ldap, rdp, etc.)")
	acmeIssueCmd.Flags().IntVar(&acmeIssueVerifyRetries, "verify-retries", 0, "Live wire verification retry count (default 3)")
	acmeIssueCmd.Flags().StringVar(&acmeIssueVerifyDelay, "verify-delay", "", "Delay between live verification retries (default 2s)")
	acmeIssueCmd.Flags().BoolVar(&acmeIssueNoRollback, "no-rollback", false, "Disable automatic rollback on reload hook or live verification failure")
	acmeIssueCmd.Flags().BoolVar(&acmeIssueForce, "force", false, "Force issuance/renewal regardless of remaining validity")
	acmeIssueCmd.Flags().BoolVar(&acmeIssueDryRun, "dry-run", false, "Evaluate pre-flight stage only without contacting CA order endpoint")
	acmeIssueCmd.Flags().BoolVar(&acmeIssueNoSave, "no-save", false, "Do not persist imperative issue config into state directory")

	// `peep acme renew` flags
	acmeRenewCmd.Flags().StringVar(&acmeRenewName, "name", "", "Renew only the named certificate from config")
	acmeRenewCmd.Flags().BoolVar(&acmeRenewForce, "force", false, "Force renewal regardless of remaining validity or ARI window")
	acmeRenewCmd.Flags().BoolVar(&acmeRenewDryRun, "dry-run", false, "Evaluate renewal eligibility without modifying disk or ordering certs")
	acmeRenewCmd.Flags().StringVar(&acmeRenewJitter, "jitter", "", "Random startup delay up to `duration` (e.g. 45m) for cron/launchd")
	acmeRenewCmd.Flags().BoolVar(&acmeRenewNoARI, "no-ari", false, "Disable RFC 9773 ARI early-renewal evaluation")
	acmeRenewCmd.Flags().BoolVar(&acmeRenewAllowInsecureACME, "allow-insecure-acme", false, "Allow plain http:// ACME directory URL (local testing only)")

	// `peep acme status` flags
	acmeStatusCmd.Flags().BoolVar(&acmeStatusLive, "live", false, "Actively probe each cert's verify_target to detect live-vs-disk drift")

	// `peep acme revoke` flags
	acmeRevokeCmd.Flags().StringVar(&acmeRevokeReason, "reason", "unspecified", "CRL revocation reason: unspecified, key-compromise, affiliation-changed, superseded, cessation-of-operation")

	// `peep acme daemon` flags
	acmeDaemonCmd.Flags().StringVar(&acmeDaemonInterval, "interval", "12h", "Base interval between renewal cycles (e.g. 12h)")
	acmeDaemonCmd.Flags().StringVar(&acmeDaemonJitter, "jitter", "30m", "Maximum randomized jitter added per cycle (e.g. 30m, 0s to disable)")
	acmeDaemonCmd.Flags().StringVar(&acmeDaemonMetricsAddr, "metrics-addr", "", "Optional Prometheus /metrics listen address (e.g. 127.0.0.1:9108)")
	acmeDaemonCmd.Flags().StringVar(&acmeDaemonWebhookURL, "webhook-url", "", "Override webhook URL for lifecycle notifications")
	acmeDaemonCmd.Flags().BoolVar(&acmeDaemonRunOnce, "run-once", false, "Execute a single renewal cycle and exit")

	// `peep acme schedule` flags
	acmeScheduleCmd.PersistentFlags().StringVar(&acmeScheduleInterval, "interval", "12h", "Renewal check interval (e.g. 12h)")
	acmeScheduleCmd.PersistentFlags().StringVar(&acmeScheduleJitter, "jitter", "45m", "Randomized renewal jitter window (e.g. 45m)")
	acmeScheduleCmd.PersistentFlags().BoolVar(&acmeScheduleUser, "user", false, "Install per-user schedule (systemd --user / ~/Library/LaunchAgents / user crontab)")
	acmeScheduleCmd.PersistentFlags().BoolVar(&acmeScheduleDryRun, "dry-run", false, "Print the OS schedule plan without modifying the system")
	acmeScheduleInstallCmd.Flags().StringVar(&acmeScheduleServiceUser, "service-user", "", "Non-root POSIX user for system-wide systemd unit (emits User= and NoNewPrivileges=true)")
	acmeScheduleInstallCmd.Flags().StringVar(&acmeScheduleServiceGroup, "service-group", "", "Optional POSIX group for system-wide systemd unit (emits Group=)")

	// Wire subcommand hierarchy
	acmeScheduleCmd.AddCommand(acmeScheduleInstallCmd, acmeScheduleStatusCmd, acmeScheduleRemoveCmd)
	acmeCmd.AddCommand(
		acmeInitCmd,
		acmeTestCmd,
		acmeRegisterCmd,
		acmeIssueCmd,
		acmeRenewCmd,
		acmeStatusCmd,
		acmeRollbackCmd,
		acmeRevokeCmd,
		acmeDaemonCmd,
		acmeScheduleCmd,
	)

	registerACMECompletions()
	rootCmd.AddCommand(acmeCmd)
}

func registerACMECompletions() {
	_ = acmeCmd.MarkPersistentFlagFilename("config", "yaml", "yml", "json")
	_ = acmeInitCmd.MarkFlagFilename("out", "yaml", "yml", "json")
	_ = acmeInitCmd.MarkFlagFilename("ca-bundle", "pem", "crt", "cer", "der")
	_ = acmeRegisterCmd.MarkFlagFilename("ca-bundle", "pem", "crt", "cer", "der")
	_ = acmeIssueCmd.MarkFlagFilename("ca-bundle", "pem", "crt", "cer", "der")
	_ = acmeIssueCmd.MarkFlagFilename("vault-ca-bundle", "pem", "crt", "cer", "der")

	presetComp := func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		presets := acme.AvailablePresets()
		out := make([]string, 0, len(presets))
		for _, p := range presets {
			out = append(out, p.Name+"\t"+p.Description)
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
	formatComp := func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"yaml\tCommented YAML configuration (acme.yaml)",
			"json\tStrict JSON configuration (acme.json)",
		}, cobra.ShellCompDirectiveNoFileComp
	}
	challengeComp := func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"http-01\tStandalone ephemeral HTTP listener on port 80",
			"webroot\tWrite challenge token to an existing web server root",
			"tls-alpn-01\tStandalone TLS-ALPN-01 listener on port 443",
			"dns-01\tAutomated DNS TXT validation (wildcard-capable)",
		}, cobra.ShellCompDirectiveNoFileComp
	}
	dnsComp := func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		descs := map[string]string{
			"infoblox":     "Infoblox NIOS WAPI REST API",
			"rfc2136":      "RFC 2136 Dynamic DNS with RFC 8945 TSIG (Infoblox, BIND, PowerDNS)",
			"msdns":        "Microsoft Active Directory DNS (PowerShell/Kerberos, WinRM, or RFC 2136)",
			"cloudflare":   "Cloudflare DNS API v4",
			"route53":      "AWS Route 53 (SigV4)",
			"digitalocean": "DigitalOcean DNS API",
			"gcloud":       "Google Cloud DNS (service account JWT)",
			"hook":         "External executable hook (no shell interpolation)",
			"manual":       "Interactive manual TXT record prompt",
		}
		providers := acmedns.SupportedProviders()
		out := make([]string, 0, len(providers))
		for _, name := range providers {
			if desc, ok := descs[name]; ok {
				out = append(out, name+"\t"+desc)
			} else {
				out = append(out, name)
			}
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
	caComp := func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"letsencrypt\tLet's Encrypt production CA",
			"letsencrypt-staging\tLet's Encrypt staging CA (testing)",
			"staging\tAlias for letsencrypt-staging",
			"zerossl\tZeroSSL production CA (requires EAB)",
			"google\tGoogle Trust Services production CA (requires EAB)",
			"google-staging\tGoogle Trust Services staging CA",
			"buypass\tBuypass Go SSL production CA",
		}, cobra.ShellCompDirectiveNoFileComp
	}
	reasonComp := func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"unspecified\tNo specific revocation reason (code 0)",
			"key-compromise\tPrivate key was compromised (code 1)",
			"affiliation-changed\tSubject affiliation changed (code 3)",
			"superseded\tCertificate replaced by a newer cert (code 4)",
			"cessation-of-operation\tService decommissioned (code 5)",
		}, cobra.ShellCompDirectiveNoFileComp
	}
	algComp := func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"ecdsa-p256\tECDSA NIST P-256 (recommended default)",
			"ecdsa-p384\tECDSA NIST P-384",
			"rsa-2048\tRSA 2048-bit",
			"rsa-4096\tRSA 4096-bit",
		}, cobra.ShellCompDirectiveNoFileComp
	}
	vaultAuthComp := func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"auto\tAuto-detect AppRole, Kubernetes, or Token auth",
			"approle\tHashiCorp Vault AppRole (role_id + secret_id)",
			"token\tVault token (env/file)",
			"kubernetes\tKubernetes ServiceAccount JWT auth",
		}, cobra.ShellCompDirectiveNoFileComp
	}
	tsigAlgComp := func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"hmac-sha256\tHMAC-SHA256 (recommended default)",
			"hmac-sha512\tHMAC-SHA512",
			"hmac-sha1\tHMAC-SHA1 (legacy)",
			"hmac-md5\tHMAC-MD5 (legacy)",
		}, cobra.ShellCompDirectiveNoFileComp
	}
	msdnsModeComp := func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"auto\tAuto-select PowerShell on Windows or WinRM/RFC 2136 on Unix",
			"powershell\tNative Windows PowerShell DnsServer module",
			"winrm\tRemote WinRM over HTTPS/HTTP",
			"rfc2136\tRFC 2136 Dynamic DNS update",
		}, cobra.ShellCompDirectiveNoFileComp
	}

	logFormatComp := func(_ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		return []string{
			"text\tSingle-line logfmt text audit log (default)",
			"json\tSingle-line JSONL structured audit log",
		}, cobra.ShellCompDirectiveNoFileComp
	}

	_ = acmeCmd.RegisterFlagCompletionFunc("log-format", logFormatComp)
	_ = acmeInitCmd.RegisterFlagCompletionFunc("preset", presetComp)
	_ = acmeInitCmd.RegisterFlagCompletionFunc("format", formatComp)
	_ = acmeRegisterCmd.RegisterFlagCompletionFunc("ca", caComp)
	_ = acmeIssueCmd.RegisterFlagCompletionFunc("ca", caComp)
	_ = acmeIssueCmd.RegisterFlagCompletionFunc("challenge", challengeComp)
	_ = acmeIssueCmd.RegisterFlagCompletionFunc("dns", dnsComp)
	_ = acmeIssueCmd.RegisterFlagCompletionFunc("alg", algComp)
	_ = acmeIssueCmd.RegisterFlagCompletionFunc("vault-auth", vaultAuthComp)
	_ = acmeIssueCmd.RegisterFlagCompletionFunc("tsig-alg", tsigAlgComp)
	_ = acmeIssueCmd.RegisterFlagCompletionFunc("msdns-mode", msdnsModeComp)
	_ = acmeRevokeCmd.RegisterFlagCompletionFunc("reason", reasonComp)
}

// ─────────────────────────────────────────────────────────────────────────────
// Examples
// ─────────────────────────────────────────────────────────────────────────────

func showACMEExamples() bool {
	if !flagExamples {
		return false
	}
	if flagPlainText {
		ui.EnablePlainText()
	}
	renderExamples(acmeExamples())
	return true
}

func acmeExamples() exampleSet {
	return exampleSet{
		heading: "peep acme (Beta) -- Enterprise ACME Certificate Automation",
		jqTip:   true,
		examples: []example{
			{
				description: "Generate a Vault PKI ACME + Infoblox RFC 2136 TSIG starter config:",
				command:     "peep acme init --preset vault-infoblox-tsig --domain app.corp.example.com -o ./acme.yaml",
			},
			{
				description: "Generate a Let's Encrypt + Cloudflare wildcard config in JSON format:",
				command:     "peep acme init --preset letsencrypt-cloudflare --domain example.com --domain '*.example.com' -o ./acme.json",
			},
			{
				description: "Run pre-flight Vault, ACME directory, DNS, and deploy doctor checks:",
				command:     "peep acme test -c ./acme.yaml",
			},
			{
				description: "Pre-flight doctor check with machine-readable JSON (zero secrets emitted):",
				command:     "peep acme test -c ./acme.yaml --json | jq '{ok, checks: [.checks[] | {component, name, status}]}'",
			},
			{
				description: "Register an ACME account with Vault-resolved EAB credentials:",
				command:     "peep acme register -c ./acme.yaml",
			},
			{
				description: "Issue certificates from config (7-stage closed-loop pipeline with live verification):",
				command:     "peep acme issue -c ./acme.yaml",
			},
			{
				description: "Imperative one-liner issuance with HTTP-01, reload hook, and live verify:",
				command:     "peep acme issue example.com www.example.com --email ops@example.com --challenge http-01 --post-hook 'systemctl reload nginx' --verify-target 127.0.0.1:443",
			},
			{
				description: "Renew all managed certificates with randomized jitter (for cron/launchd):",
				command:     "peep acme renew -c ./acme.yaml --jitter 30m --json | jq '.[] | {name, action, new_serial, live_verified}'",
			},
			{
				description: "Check certificate status and actively probe live TLS endpoints for drift:",
				command:     "peep acme status -c ./acme.yaml --live --fail --min-days 30",
			},
			{
				description: "Roll back a certificate to its previous archived generation and reload:",
				command:     "peep acme rollback app-prod -c ./acme.yaml",
			},
			{
				description: "Revoke a compromised certificate with the ACME CA:",
				command:     "peep acme revoke app-prod -c ./acme.yaml --reason key-compromise",
			},
			{
				description: "Run foreground renewal daemon with Prometheus /metrics endpoint:",
				command:     "peep acme daemon -c ./acme.yaml --interval 12h --jitter 30m --metrics-addr 127.0.0.1:9108",
			},
			{
				description: "Preview OS-native renewal schedule (systemd, launchd, schtasks, or cron):",
				command:     "peep acme schedule install -c ./acme.yaml --user --dry-run",
			},
			{
				description: "Preview a non-root system-wide systemd unit with --service-user and --service-group:",
				command:     "peep acme schedule install -c ./acme.yaml --service-user peep --service-group peep --dry-run",
			},
			{
				description: "Write structured JSONL audit logs to a custom directory (or pass --no-log to disable):",
				command:     "peep acme renew -c ./acme.yaml --log-file /var/log/peep/ --log-format json",
			},
			{
				description: "Run a one-off renewal check with audit logging disabled:",
				command:     "peep acme renew -c ./acme.yaml --dry-run --no-log",
			},
		},
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. peep acme init
// ─────────────────────────────────────────────────────────────────────────────

type acmeInitOutput struct {
	Path      string   `json:"path"`
	Preset    string   `json:"preset"`
	Format    string   `json:"format"`
	Domains   []string `json:"domains"`
	NextSteps []string `json:"next_steps"`
}

func runACMEInit(cmd *cobra.Command, _ []string) error {
	if showACMEExamples() {
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	outPath := strings.TrimSpace(acmeInitOut)
	format := strings.ToLower(strings.TrimSpace(acmeInitFormat))

	if format == "yml" {
		format = "yaml"
	}
	if format == "" {
		if outPath != "" && strings.EqualFold(filepath.Ext(outPath), ".json") {
			format = "json"
		} else {
			format = "yaml"
		}
	}
	if format != "yaml" && format != "json" {
		return emitCLIError(fmt.Sprintf("unsupported --format %q (expected yaml or json)", acmeInitFormat))
	}

	if outPath == "" {
		if format == "json" {
			outPath = "./acme.json"
		} else {
			outPath = "./acme.yaml"
		}
	}
	expandedOut := expandTildePath(outPath)

	if !acmeInitOverwrite {
		if _, err := os.Stat(expandedOut); err == nil {
			return emitCLIError(fmt.Sprintf("output file %q already exists (pass --overwrite to replace it)", outPath))
		}
	}

	cfg, rendered, err := acme.GeneratePresetConfig(acmeInitPreset, acme.PresetOptions{
		Format:       format,
		Domains:      acmeInitDomains,
		Email:        acmeInitEmail,
		Directory:    acmeInitDirectory,
		VaultAddr:    acmeInitVaultAddr,
		DNSHost:      acmeInitDNSHost,
		PostHook:     acmeInitDeployHook,
		VerifyTarget: acmeInitVerifyTarget,
	})
	if err != nil {
		return emitCLIError(err.Error())
	}

	// Apply optional --ca-bundle override cleanly across CA/Vault/DNS sections
	caBundle := acmeFirstNonEmpty(acmeInitCABundle, flagCABundle)
	if caBundle != "" {
		cfg.CA.CABundle = caBundle
		if strings.TrimSpace(cfg.Vault.Addr) != "" {
			cfg.Vault.CABundle = caBundle
		}
		if strings.TrimSpace(cfg.DNS.CABundle) != "" {
			cfg.DNS.CABundle = caBundle
		}
		if err := cfg.Validate(); err != nil {
			return emitCLIError(err.Error())
		}
		rendered, err = rerenderPresetWithHeader(cfg, rendered, format)
		if err != nil {
			return emitCLIError(err.Error())
		}
	}

	if err := acme.WriteFileAtomic(expandedOut, []byte(rendered), 0600); err != nil {
		return emitCLIError(fmt.Sprintf("write config file %q: %v", outPath, err))
	}

	var domains []string
	if len(cfg.Certificates) > 0 {
		domains = append([]string(nil), cfg.Certificates[0].Domains...)
	}
	steps := acmeInitNextSteps(acmeInitPreset, outPath)

	if flagJSON {
		out := acmeInitOutput{
			Path:      outPath,
			Preset:    strings.ToLower(strings.TrimSpace(acmeInitPreset)),
			Format:    format,
			Domains:   domains,
			NextSteps: steps,
		}
		data, mErr := marshalReportJSON(out)
		if mErr != nil {
			return emitCLIError("failed to marshal JSON: " + mErr.Error())
		}
		fmt.Println(string(data))
		return nil
	}

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("ACME CONFIGURATION INITIALIZED"))
	lines = append(lines, "")
	lines = append(lines, ui.Theme.SuccessStyle.Render(fmt.Sprintf("[PASS] Wrote %s (%s preset, %s)", outPath, strings.ToLower(strings.TrimSpace(acmeInitPreset)), format)))
	if len(domains) > 0 {
		lines = append(lines, fmt.Sprintf("Domains:  %s", strings.Join(domains, ", ")))
	}
	lines = append(lines, "")
	lines = append(lines, ui.Theme.BoldStyle.Render("Next Steps:"))
	for i, step := range steps {
		lines = append(lines, fmt.Sprintf("  %d. %s", i+1, step))
	}
	fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
	return nil
}

func rerenderPresetWithHeader(cfg *acme.Config, prevRendered, format string) (string, error) {
	if format == "json" {
		raw, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return "", err
		}
		return string(raw) + "\n", nil
	}
	var header strings.Builder
	for _, line := range strings.Split(prevRendered, "\n") {
		if strings.HasPrefix(line, "#") {
			header.WriteString(line)
			header.WriteByte('\n')
		} else if strings.TrimSpace(line) == "" && header.Len() > 0 {
			header.WriteByte('\n')
			break
		} else {
			break
		}
	}
	var buf bytes.Buffer
	buf.WriteString(header.String())
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		_ = enc.Close()
		return "", err
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func acmeInitNextSteps(preset, outPath string) []string {
	key := strings.ToLower(strings.TrimSpace(preset))
	switch key {
	case "vault-infoblox-tsig", "vault-infoblox-wapi", "vault-msdns":
		return []string{
			"Set VAULT_ROLE_ID and VAULT_SECRET_ID in your environment (or update vault settings in " + outPath + ")",
			"Run pre-flight doctor: peep acme test -c " + outPath,
			"Issue & live-verify certificates: peep acme issue -c " + outPath,
			"Install OS-native renewal schedule: peep acme schedule install -c " + outPath + " --dry-run",
		}
	case "letsencrypt-cloudflare":
		return []string{
			"Export CLOUDFLARE_API_TOKEN with Zone:DNS:Edit permission",
			"Run pre-flight doctor: peep acme test -c " + outPath,
			"Issue & live-verify certificates: peep acme issue -c " + outPath,
		}
	case "letsencrypt-route53":
		return []string{
			"Export AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (plus optional AWS_SESSION_TOKEN, or use vault:// references)",
			"Run pre-flight doctor: peep acme test -c " + outPath,
			"Issue & live-verify certificates: peep acme issue -c " + outPath,
		}
	default:
		return []string{
			"Review domains, deploy paths, and reload hook in " + outPath,
			"Run pre-flight doctor: peep acme test -c " + outPath,
			"Issue & live-verify certificates: peep acme issue -c " + outPath,
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. peep acme test
// ─────────────────────────────────────────────────────────────────────────────

type acmePreflightCheck struct {
	Component string `json:"component"`
	Name      string `json:"name"`
	Status    string `json:"status"` // "pass", "warn", "fail"
	OK        bool   `json:"ok"`
	Detail    string `json:"detail,omitempty"`
	Error     string `json:"error,omitempty"`
}

type acmePreflightReport struct {
	OK        bool                 `json:"ok"`
	Config    string               `json:"config,omitempty"`
	LogFile   string               `json:"log_file,omitempty"`
	Directory *acme.DirectoryInfo  `json:"directory,omitempty"`
	Vault     *secrets.VaultStatus `json:"vault,omitempty"`
	Checks    []acmePreflightCheck `json:"checks"`
}

func runACMETest(_ *cobra.Command, _ []string) error {
	if showACMEExamples() {
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	startTime := time.Now()
	cfg, cfgPath, err := loadACMEConfigRequired()
	if err != nil {
		return emitCLIError(err.Error())
	}
	if err := applyCLIAuditLogOverrides(cfg); err != nil {
		return emitCLIError(err.Error())
	}

	sr, err := newACMESecretResolver(cfg.Vault)
	if err != nil {
		return emitCLIError(fmt.Sprintf("initialize secret resolver: %v", err))
	}
	defer sr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	report := acmePreflightReport{
		OK:     true,
		Config: cfgPath,
	}

	// 1. Vault connectivity & auth check (when Vault is configured or referenced)
	if configUsesVault(cfg) {
		vs, vErr := sr.TestVault(ctx)
		if vErr != nil {
			report.OK = false
			report.Checks = append(report.Checks, acmePreflightCheck{
				Component: "vault",
				Name:      "auth",
				Status:    "fail",
				OK:        false,
				Error:     vErr.Error(),
			})
		} else {
			report.Vault = vs
			detail := fmt.Sprintf("authenticated to %s via %s (token TTL %ds)", vs.Addr, vs.AuthMethod, vs.TokenTTLSeconds)
			if vs.Namespace != "" {
				detail += fmt.Sprintf(" [ns=%s]", vs.Namespace)
			}
			report.Checks = append(report.Checks, acmePreflightCheck{
				Component: "vault",
				Name:      "auth",
				Status:    "pass",
				OK:        true,
				Detail:    detail,
			})
		}
	}

	// 2. Core ACME preflight (config validation, directory reachability, secrets, DNS CheckConfig)
	coreRep, err := acme.TestConfig(ctx, cfg, sr, newACMEDNSProviderFactory(sr))
	if err != nil {
		return emitCLIError(fmt.Sprintf("preflight check failed: %v", err))
	}
	report.Directory = coreRep.Directory
	if !coreRep.OK {
		report.OK = false
	}
	for _, ch := range coreRep.Checks {
		status := "pass"
		if !ch.OK {
			status = "fail"
		}
		report.Checks = append(report.Checks, acmePreflightCheck{
			Component: ch.Component,
			Name:      ch.Name,
			Status:    status,
			OK:        ch.OK,
			Detail:    ch.Detail,
			Error:     ch.Error,
		})
	}

	if cfg.CA.AllowInsecureACME {
		report.Checks = append(report.Checks, acmePreflightCheck{
			Component: "ca",
			Name:      "tls",
			Status:    "warn",
			OK:        true,
			Detail:    "allow_insecure_acme is enabled (plain http:// ACME directory; local testing only)",
		})
	}

	// 3. State directory writability check
	stateCheck := checkDirWritable("storage", "state_dir", cfg.StateDir, true)
	if !stateCheck.OK {
		report.OK = false
	}
	report.Checks = append(report.Checks, stateCheck)

	// 4. Deploy path writability, webroot writability, and deploy hook executability checks per cert
	for _, cert := range cfg.Certificates {
		if strings.EqualFold(cert.Challenge, "webroot") && strings.TrimSpace(cert.Webroot) != "" {
			chk := checkDirWritable("webroot", cert.Name, cert.Webroot, false)
			if !chk.OK {
				report.OK = false
			}
			report.Checks = append(report.Checks, chk)
		}
		for _, dp := range collectDeployTargetDirs(cert.Deploy) {
			chk := checkDirWritable("deploy", cert.Name+" ("+dp.label+")", dp.dir, false)
			if !chk.OK {
				report.OK = false
			}
			report.Checks = append(report.Checks, chk)
		}
		if hookCmd := strings.TrimSpace(cert.PostHook); hookCmd != "" {
			chk := checkPostHookExecutable(cert.Name, hookCmd)
			if !chk.OK {
				report.OK = false
			}
			report.Checks = append(report.Checks, chk)
		}
	}

	// Record pre-flight completion to ACME audit log when enabled and writable
	if logPath, disabled := cfg.EffectiveLogFile(); !disabled && logPath != "" {
		report.LogFile = logPath
		if auditLog, lErr := acme.OpenAuditLogger(logPath, cfg.EffectiveLogFormat()); lErr == nil {
			defer func() { _ = auditLog.Close() }()
			var passCount, warnCount, failCount int
			var firstFail string
			for _, ch := range report.Checks {
				switch ch.Status {
				case "pass":
					passCount++
				case "warn":
					warnCount++
				default:
					failCount++
					if firstFail == "" {
						firstFail = fmt.Sprintf("%s/%s: %s", ch.Component, ch.Name, ch.Error)
					}
				}
			}
			lvl := "INFO"
			outcome := "pass"
			if !report.OK {
				lvl = "ERROR"
				outcome = "fail"
			}
			auditLog.Log(acme.AuditEvent{
				Level:      lvl,
				Command:    "test",
				Outcome:    outcome,
				DurationMs: time.Since(startTime).Milliseconds(),
				Detail:     fmt.Sprintf("passed=%d warned=%d failed=%d", passCount, warnCount, failCount),
				Error:      firstFail,
			})
		}
	}

	if flagJSON {
		data, mErr := marshalReportJSON(report)
		if mErr != nil {
			return emitCLIError("failed to marshal JSON: " + mErr.Error())
		}
		fmt.Println(string(data))
	} else {
		renderACMEPreflightReport(report)
	}

	if !report.OK {
		return newThresholdExitError("one or more ACME pre-flight checks failed")
	}
	return nil
}

func configUsesVault(cfg *acme.Config) bool {
	if cfg == nil {
		return false
	}
	v := cfg.Vault
	if strings.TrimSpace(v.Addr) != "" ||
		strings.TrimSpace(v.Auth) != "" ||
		strings.TrimSpace(v.RoleID) != "" ||
		strings.TrimSpace(v.SecretID) != "" ||
		strings.TrimSpace(v.Token) != "" ||
		strings.TrimSpace(v.TokenFile) != "" ||
		strings.TrimSpace(v.K8sRole) != "" {
		return true
	}
	refs := []string{
		cfg.CA.EABKID,
		cfg.CA.EABHMAC,
		cfg.DNS.Username,
		cfg.DNS.Password,
		cfg.DNS.APIToken,
		cfg.DNS.TSIGSecret,
		cfg.DNS.AWSAccessKeyID,
		cfg.DNS.AWSSecretAccessKey,
		cfg.DNS.AWSSessionToken,
		cfg.DNS.GCPServiceAccountJSON,
	}
	for _, hv := range cfg.Defaults.WebhookHeaders {
		refs = append(refs, hv)
	}
	for _, cert := range cfg.Certificates {
		refs = append(refs, cert.Deploy.P12Password)
		if cert.DNS != nil {
			refs = append(refs,
				cert.DNS.Username,
				cert.DNS.Password,
				cert.DNS.APIToken,
				cert.DNS.TSIGSecret,
				cert.DNS.AWSAccessKeyID,
				cert.DNS.AWSSecretAccessKey,
				cert.DNS.AWSSessionToken,
				cert.DNS.GCPServiceAccountJSON,
			)
		}
	}
	for _, ref := range refs {
		if strings.HasPrefix(strings.TrimSpace(ref), "vault://") {
			return true
		}
	}
	return false
}

type namedDeployDir struct {
	label string
	dir   string
}

func collectDeployTargetDirs(d acme.DeployConfig) []namedDeployDir {
	candidates := []struct {
		label string
		path  string
	}{
		{"cert_path", d.CertPath},
		{"chain_path", d.ChainPath},
		{"fullchain_path", d.FullchainPath},
		{"key_path", d.KeyPath},
		{"combined_path", d.CombinedPath},
		{"p12_path", d.P12Path},
	}
	seenDir := make(map[string]bool)
	var out []namedDeployDir
	for _, c := range candidates {
		p := strings.TrimSpace(c.path)
		if p == "" {
			continue
		}
		dir := filepath.Clean(filepath.Dir(expandTildePath(p)))
		if seenDir[dir] {
			continue
		}
		seenDir[dir] = true
		out = append(out, namedDeployDir{label: dir, dir: dir})
	}
	return out
}

func checkDirWritable(component, name, dir string, failIfMissingParent bool) acmePreflightCheck {
	cleaned := filepath.Clean(expandTildePath(dir))
	info, err := os.Stat(cleaned)
	if err == nil {
		if !info.IsDir() {
			return acmePreflightCheck{
				Component: component,
				Name:      name,
				Status:    "fail",
				OK:        false,
				Error:     fmt.Sprintf("%q exists but is not a directory", cleaned),
			}
		}
		if wErr := probeDirWrite(cleaned); wErr != nil {
			return acmePreflightCheck{
				Component: component,
				Name:      name,
				Status:    "fail",
				OK:        false,
				Error:     fmt.Sprintf("directory %q is not writable: %v", cleaned, wErr),
			}
		}
		return acmePreflightCheck{
			Component: component,
			Name:      name,
			Status:    "pass",
			OK:        true,
			Detail:    fmt.Sprintf("writable (%s)", cleaned),
		}
	}
	if !os.IsNotExist(err) {
		return acmePreflightCheck{
			Component: component,
			Name:      name,
			Status:    "fail",
			OK:        false,
			Error:     fmt.Sprintf("cannot access %q: %v", cleaned, err),
		}
	}

	// Walk up to nearest existing ancestor directory to verify it can be created
	ancestor := cleaned
	for {
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			break
		}
		ancestor = parent
		if st, sErr := os.Stat(ancestor); sErr == nil && st.IsDir() {
			if wErr := probeDirWrite(ancestor); wErr != nil {
				return acmePreflightCheck{
					Component: component,
					Name:      name,
					Status:    "fail",
					OK:        false,
					Error:     fmt.Sprintf("directory %q does not exist and parent %q is not writable: %v", cleaned, ancestor, wErr),
				}
			}
			if failIfMissingParent {
				return acmePreflightCheck{
					Component: component,
					Name:      name,
					Status:    "pass",
					OK:        true,
					Detail:    fmt.Sprintf("creatable under %s (%s)", ancestor, cleaned),
				}
			}
			return acmePreflightCheck{
				Component: component,
				Name:      name,
				Status:    "warn",
				OK:        true,
				Detail:    fmt.Sprintf("directory %s does not exist yet (parent %s is writable)", cleaned, ancestor),
			}
		}
	}

	return acmePreflightCheck{
		Component: component,
		Name:      name,
		Status:    "fail",
		OK:        false,
		Error:     fmt.Sprintf("cannot verify parent directory for %q", cleaned),
	}
}

func probeDirWrite(dir string) error {
	f, err := os.CreateTemp(dir, ".peep-acme-check-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	_ = f.Close()
	_ = os.Remove(tmpPath)
	return nil
}

func checkPostHookExecutable(certName, hookCmd string) acmePreflightCheck {
	bins, err := extractHookBinaries(hookCmd)
	if err != nil {
		return acmePreflightCheck{
			Component: "hook",
			Name:      certName,
			Status:    "fail",
			OK:        false,
			Error:     err.Error(),
		}
	}
	if len(bins) == 0 {
		return acmePreflightCheck{
			Component: "hook",
			Name:      certName,
			Status:    "pass",
			OK:        true,
			Detail:    "shell builtin hook command",
		}
	}
	var resolved []string
	for _, bin := range bins {
		if err := verifyExecutableBinary(bin); err != nil {
			return acmePreflightCheck{
				Component: "hook",
				Name:      certName,
				Status:    "fail",
				OK:        false,
				Error:     err.Error(),
			}
		}
		resolved = append(resolved, bin)
	}
	return acmePreflightCheck{
		Component: "hook",
		Name:      certName,
		Status:    "pass",
		OK:        true,
		Detail:    fmt.Sprintf("executable verified (%s)", strings.Join(resolved, ", ")),
	}
}

func extractHookBinaries(cmdStr string) ([]string, error) {
	return extractHookBinariesForOS(cmdStr, runtime.GOOS)
}

func extractHookBinariesForOS(cmdStr, goos string) ([]string, error) {
	trimmed := strings.TrimSpace(cmdStr)
	if trimmed == "" {
		return nil, fmt.Errorf("post_hook command is empty")
	}
	// Direct file path (handles spaces in path)
	if info, err := os.Stat(trimmed); err == nil && !info.IsDir() {
		return []string{trimmed}, nil
	}

	// Split compound shell commands (&&, ||, ;, |) respecting quotes and POSIX backslash escapes
	var segments []string
	var cur strings.Builder
	var quote rune
	for i := 0; i < len(trimmed); {
		r, width := utf8.DecodeRuneInString(trimmed[i:])
		if r == utf8.RuneError && width == 1 {
			cur.WriteByte(trimmed[i])
			i++
			continue
		}
		if goos != "windows" && r == '\\' && i+width < len(trimmed) {
			if quote == 0 {
				nextR, nextW := utf8.DecodeRuneInString(trimmed[i+width:])
				cur.WriteRune(r)
				if nextR == utf8.RuneError && nextW == 1 {
					cur.WriteByte(trimmed[i+width])
				} else {
					cur.WriteRune(nextR)
				}
				i += width + nextW
				continue
			}
			if quote == '"' {
				nextR, nextW := utf8.DecodeRuneInString(trimmed[i+width:])
				if nextR == '"' || nextR == '\\' {
					cur.WriteRune(r)
					cur.WriteRune(nextR)
					i += width + nextW
					continue
				}
			}
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			}
			cur.WriteRune(r)
			i += width
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			cur.WriteRune(r)
			i += width
			continue
		}
		if r == ';' {
			segments = append(segments, cur.String())
			cur.Reset()
			i += width
			continue
		}
		if (r == '&' || r == '|') && i+width < len(trimmed) {
			nextR, nextW := utf8.DecodeRuneInString(trimmed[i+width:])
			if nextR == r {
				segments = append(segments, cur.String())
				cur.Reset()
				i += width + nextW
				continue
			}
		}
		if r == '|' {
			segments = append(segments, cur.String())
			cur.Reset()
			i += width
			continue
		}
		cur.WriteRune(r)
		i += width
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote in post_hook")
	}
	if cur.Len() > 0 {
		segments = append(segments, cur.String())
	}

	shellBuiltins := map[string]bool{
		"true": true, "false": true, "echo": true, "exit": true,
		":": true, "test": true, "[": true, "cd": true, "export": true,
		"printf": true, "set": true, "unset": true, "command": true,
	}
	// Keywords that precede an executable command within the same segment.
	shellPrefixKeywords := map[string]bool{
		"!": true, "if": true, "elif": true, "else": true, "then": true,
		"do": true, "while": true, "until": true, "exec": true, "{": true,
	}
	// Keywords whose segment does not begin with an executable binary (e.g. "for x in ...", "done", "fi").
	shellSkipSegmentKeywords := map[string]bool{
		"for": true, "case": true, "done": true, "fi": true, "esac": true, "}": true,
	}

	var bins []string
	seen := make(map[string]bool)
	for _, seg := range segments {
		tokens := splitSimpleShellTokensForOS(seg, goos)
		for _, tok := range tokens {
			// Skip leading ENV=VAL assignments
			if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "/") && !strings.HasPrefix(tok, "./") && !strings.HasPrefix(tok, "../") {
				continue
			}
			if shellPrefixKeywords[tok] {
				continue
			}
			if shellSkipSegmentKeywords[tok] || shellBuiltins[tok] {
				break
			}
			if !seen[tok] {
				seen[tok] = true
				bins = append(bins, tok)
			}
			break
		}
	}
	return bins, nil
}

func splitSimpleShellTokens(seg string) []string {
	return splitSimpleShellTokensForOS(seg, runtime.GOOS)
}

func splitSimpleShellTokensForOS(seg, goos string) []string {
	var tokens []string
	var cur strings.Builder
	var quote rune
	inTok := false
	for i := 0; i < len(seg); {
		r, width := utf8.DecodeRuneInString(seg[i:])
		if r == utf8.RuneError && width == 1 {
			cur.WriteByte(seg[i])
			inTok = true
			i++
			continue
		}
		if goos != "windows" && r == '\\' && i+width < len(seg) {
			if quote == 0 {
				nextR, nextW := utf8.DecodeRuneInString(seg[i+width:])
				if nextR == utf8.RuneError && nextW == 1 {
					cur.WriteByte(seg[i+width])
				} else {
					cur.WriteRune(nextR)
				}
				inTok = true
				i += width + nextW
				continue
			}
			if quote == '"' {
				nextR, nextW := utf8.DecodeRuneInString(seg[i+width:])
				if nextR == '"' || nextR == '\\' || nextR == '$' || nextR == '`' {
					cur.WriteRune(nextR)
					inTok = true
					i += width + nextW
					continue
				}
			}
		}
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			inTok = true
		case r == ' ' || r == '\t' || r == '\n':
			if inTok {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteRune(r)
			inTok = true
		}
		i += width
	}
	if inTok {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func verifyExecutableBinary(bin string) error {
	if strings.ContainsAny(bin, `/\`) {
		expanded := expandTildePath(bin)
		info, err := os.Stat(expanded)
		if err != nil {
			return fmt.Errorf("post_hook executable %q not found: %w", bin, err)
		}
		if info.IsDir() {
			return fmt.Errorf("post_hook path %q is a directory", bin)
		}
		if runtime.GOOS != "windows" && info.Mode()&0111 == 0 {
			return fmt.Errorf("post_hook file %q is not executable (chmod +x required)", bin)
		}
		return nil
	}
	if _, err := exec.LookPath(bin); err != nil {
		return fmt.Errorf("post_hook command %q not found in PATH", bin)
	}
	return nil
}

func renderACMEPreflightReport(rep acmePreflightReport) {
	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("ACME PRE-FLIGHT DIAGNOSTICS"))
	if rep.Config != "" {
		lines = append(lines, ui.Theme.MutedStyle.Render("Config: "+ui.SanitizeUntrusted(rep.Config)))
	}
	lines = append(lines, "")

	header := fmt.Sprintf("%-7s %-10s %-26s %s", "STATUS", "COMPONENT", "CHECK", "DETAIL")
	lines = append(lines, ui.Theme.BoldStyle.Render(header))
	lines = append(lines, ui.Theme.MutedStyle.Render(strings.Repeat("-", 96)))

	var passCount, warnCount, failCount int
	for _, ch := range rep.Checks {
		var badge string
		switch ch.Status {
		case "pass":
			passCount++
			badge = ui.Theme.SuccessStyle.Render(fmt.Sprintf("%-7s", "[PASS]"))
		case "warn":
			warnCount++
			badge = ui.Theme.WarningStyle.Render(fmt.Sprintf("%-7s", "[WARN]"))
		default:
			failCount++
			badge = ui.Theme.ErrorStyle.Render(fmt.Sprintf("%-7s", "[FAIL]"))
		}

		msg := ch.Detail
		if ch.Error != "" {
			msg = ch.Error
		}
		comp := acmePadTruncate(ui.SanitizeUntrusted(ch.Component), 10)
		name := acmePadTruncate(ui.SanitizeUntrusted(ch.Name), 26)
		detail := ui.SanitizeUntrusted(msg)
		if ch.Status == "fail" {
			detail = ui.Theme.ErrorStyle.Render(detail)
		} else if ch.Status == "warn" {
			detail = ui.Theme.WarningStyle.Render(detail)
		} else {
			detail = ui.Theme.MutedStyle.Render(detail)
		}
		lines = append(lines, fmt.Sprintf("%s %s %s %s", badge, comp, name, detail))
	}

	lines = append(lines, "")
	summary := fmt.Sprintf("Summary: %d passed, %d warned, %d failed", passCount, warnCount, failCount)
	if rep.OK {
		lines = append(lines, ui.Theme.SuccessStyle.Render("[PASS] "+summary))
	} else {
		lines = append(lines, ui.Theme.ErrorStyle.Render("[FAIL] "+summary))
	}
	if rep.LogFile != "" {
		lines = append(lines, ui.Theme.MutedStyle.Render("Audit Log: "+ui.SanitizeUntrusted(rep.LogFile)))
	}
	fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. peep acme register
// ─────────────────────────────────────────────────────────────────────────────

type acmeRegisterOutput struct {
	URI          string    `json:"uri"`
	DirectoryURL string    `json:"directory_url"`
	Email        string    `json:"email,omitempty"`
	Status       string    `json:"status,omitempty"`
	KeyCreated   bool      `json:"key_created"`
	StateDir     string    `json:"state_dir"`
	LogFile      string    `json:"log_file,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

func runACMERegister(cmd *cobra.Command, _ []string) error {
	if showACMEExamples() {
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	startTime := time.Now()
	var (
		caCfg        acme.CAConfig
		vaultCfg     acme.VaultSettings
		stateDir     string
		cfgLogFile   string
		cfgLogFormat string
	)

	if strings.TrimSpace(acmeFlagConfig) != "" {
		cfg, err := acme.LoadConfigRaw(expandTildePath(strings.TrimSpace(acmeFlagConfig)))
		if err != nil {
			return emitCLIError(err.Error())
		}
		caCfg = cfg.CA
		vaultCfg = cfg.Vault
		stateDir = cfg.StateDir
		cfgLogFile = cfg.Defaults.LogFile
		cfgLogFormat = cfg.Defaults.LogFormat
	} else if acmeRegCA == "" && acmeRegDirectory == "" {
		// Try auto-discovering config if no explicit CA flags were supplied
		cfg, _, err := tryLoadDefaultACMEConfigRaw()
		if err != nil && !errors.Is(err, errNoDefaultACMEConfig) {
			return emitCLIError(err.Error())
		}
		if cfg != nil {
			caCfg = cfg.CA
			vaultCfg = cfg.Vault
			stateDir = cfg.StateDir
			cfgLogFile = cfg.Defaults.LogFile
			cfgLogFormat = cfg.Defaults.LogFormat
		}
	}

	if cmd.Flags().Changed("ca") {
		caCfg.Preset = acmeRegCA
	}
	if cmd.Flags().Changed("directory") {
		caCfg.Directory = acmeRegDirectory
	}
	if cmd.Flags().Changed("email") {
		caCfg.Email = acmeRegEmail
	}
	if cb := acmeFirstNonEmpty(acmeRegCABundle, flagCABundle); cb != "" {
		caCfg.CABundle = expandTildePath(cb)
	}
	if cmd.Flags().Changed("eab-kid") {
		caCfg.EABKID = acmeRegEABKID
	}
	if cmd.Flags().Changed("eab-hmac") {
		caCfg.EABHMAC = acmeRegEABHMAC
	}
	if cmd.Flags().Changed("allow-insecure-acme") {
		caCfg.AllowInsecureACME = acmeRegAllowInsecureACME
	}

	if strings.TrimSpace(caCfg.Preset) == "" && strings.TrimSpace(caCfg.Directory) == "" {
		caCfg.Preset = "letsencrypt"
	}

	dirURL, err := acme.ResolveDirectoryURL(caCfg.Preset, caCfg.Directory)
	if err != nil {
		return emitCLIError(err.Error())
	}
	if err := acme.ValidateDirectoryURL(dirURL, caCfg.AllowInsecureACME); err != nil {
		return emitCLIError(err.Error())
	}

	stateDir = acmeResolveStateDir(stateDir)
	auditLog, err := openCLIAuditLog(cfgLogFile, cfgLogFormat, stateDir)
	if err != nil {
		return emitCLIError(fmt.Sprintf("open ACME audit log: %v", err))
	}
	defer func() { _ = auditLog.Close() }()

	store, err := acme.NewStore(stateDir)
	if err != nil {
		return emitCLIError(err.Error())
	}
	lock, err := store.Lock(15 * time.Second)
	if err != nil {
		return emitCLIError(fmt.Sprintf("acquire ACME state lock: %v", err))
	}
	defer func() { _ = lock.Release() }()

	acctKey, created, err := store.LoadOrCreateAccountKey(dirURL)
	if err != nil {
		auditLog.Log(acme.AuditEvent{
			Level:      "ERROR",
			Command:    "register",
			Outcome:    "failed",
			Target:     dirURL,
			DurationMs: time.Since(startTime).Milliseconds(),
			Error:      err.Error(),
		})
		return emitCLIError(err.Error())
	}

	sr, err := newACMESecretResolver(vaultCfg)
	if err != nil {
		auditLog.Log(acme.AuditEvent{
			Level:      "ERROR",
			Command:    "register",
			Outcome:    "failed",
			Target:     dirURL,
			DurationMs: time.Since(startTime).Milliseconds(),
			Error:      err.Error(),
		})
		return emitCLIError(fmt.Sprintf("initialize secret resolver: %v", err))
	}
	defer sr.Close()

	client, err := acme.NewClient(caCfg, acctKey)
	if err != nil {
		auditLog.Log(acme.AuditEvent{
			Level:      "ERROR",
			Command:    "register",
			Outcome:    "failed",
			Target:     dirURL,
			DurationMs: time.Since(startTime).Milliseconds(),
			Error:      err.Error(),
		})
		return emitCLIError(err.Error())
	}

	existingURI := ""
	if rec, loadErr := store.LoadAccountRecord(dirURL); loadErr == nil && rec != nil {
		existingURI = rec.URI
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	rec, err := client.Register(ctx, caCfg, sr, existingURI)
	if err != nil {
		auditLog.Log(acme.AuditEvent{
			Level:      "ERROR",
			Command:    "register",
			Outcome:    "failed",
			Target:     dirURL,
			DurationMs: time.Since(startTime).Milliseconds(),
			Error:      err.Error(),
		})
		return emitCLIError(err.Error())
	}
	if err := store.SaveAccountRecord(dirURL, rec); err != nil {
		auditLog.Log(acme.AuditEvent{
			Level:      "ERROR",
			Command:    "register",
			Outcome:    "failed",
			Target:     dirURL,
			DurationMs: time.Since(startTime).Milliseconds(),
			Error:      err.Error(),
		})
		return emitCLIError(fmt.Sprintf("persist ACME account record: %v", err))
	}

	auditLog.Log(acme.AuditEvent{
		Level:      "INFO",
		Command:    "register",
		Status:     rec.Status,
		Outcome:    "registered",
		Target:     rec.DirectoryURL,
		DurationMs: time.Since(startTime).Milliseconds(),
		Detail:     fmt.Sprintf("account=%s key_created=%t", rec.URI, created),
	})

	out := acmeRegisterOutput{
		URI:          rec.URI,
		DirectoryURL: rec.DirectoryURL,
		Email:        rec.Email,
		Status:       rec.Status,
		KeyCreated:   created,
		StateDir:     stateDir,
		LogFile:      auditLog.Path(),
		CreatedAt:    rec.CreatedAt,
	}

	if flagJSON {
		data, mErr := marshalReportJSON(out)
		if mErr != nil {
			return emitCLIError("failed to marshal JSON: " + mErr.Error())
		}
		fmt.Println(string(data))
		return nil
	}

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("ACME ACCOUNT REGISTERED"))
	lines = append(lines, "")
	lines = append(lines, ui.Theme.SuccessStyle.Render("[PASS] Account ready"))
	lines = append(lines, fmt.Sprintf("Directory:  %s", ui.SanitizeUntrusted(out.DirectoryURL)))
	lines = append(lines, fmt.Sprintf("Account:    %s", ui.SanitizeUntrusted(out.URI)))
	if out.Email != "" {
		lines = append(lines, fmt.Sprintf("Email:      %s", ui.SanitizeUntrusted(out.Email)))
	}
	if out.Status != "" {
		lines = append(lines, fmt.Sprintf("Status:     %s", ui.SanitizeUntrusted(out.Status)))
	}
	keyState := "reused existing account key"
	if out.KeyCreated {
		keyState = "generated new ECDSA P-256 account key"
	}
	lines = append(lines, fmt.Sprintf("Key:        %s", keyState))
	lines = append(lines, fmt.Sprintf("State Dir:  %s", ui.SanitizeUntrusted(out.StateDir)))
	if out.LogFile != "" {
		lines = append(lines, fmt.Sprintf("Audit Log:  %s", ui.SanitizeUntrusted(out.LogFile)))
	}
	fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
	return nil
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. peep acme issue [domain...]
// ─────────────────────────────────────────────────────────────────────────────

func runACMEIssue(cmd *cobra.Command, args []string) error {
	if showACMEExamples() {
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	var (
		cfg             *acme.Config
		certNamesFilter []string
		imperativeSave  bool
		saveConfigPath  string
		err             error
	)

	if strings.TrimSpace(acmeFlagConfig) != "" && len(args) == 0 {
		// Config-backed issuance (parse raw first so CLI overrides apply prior to Validate)
		cfg, err = acme.LoadConfigRaw(expandTildePath(strings.TrimSpace(acmeFlagConfig)))
		if err != nil {
			return emitCLIError(err.Error())
		}
		applyIssueOverrides(cmd, cfg)
		if strings.TrimSpace(acmeIssueName) != "" {
			certNamesFilter = []string{strings.TrimSpace(acmeIssueName)}
		}
	} else if len(args) > 0 {
		// Direct imperative issuance (optionally layered onto -c or persisted state config)
		stateDir := acmeResolveStateDir("")
		if strings.TrimSpace(acmeFlagConfig) != "" {
			cfg, err = acme.LoadConfigRaw(expandTildePath(strings.TrimSpace(acmeFlagConfig)))
			if err != nil {
				return emitCLIError(err.Error())
			}
		} else {
			saveConfigPath = filepath.Join(stateDir, "acme.yaml")
			if existing, lErr := acme.LoadConfigRaw(saveConfigPath); lErr == nil {
				cfg = existing
			} else {
				cfg = &acme.Config{
					Version:  acme.CurrentConfigVersion,
					StateDir: stateDir,
				}
			}
			imperativeSave = !acmeIssueNoSave
		}

		applyIssueOverrides(cmd, cfg)
		if strings.TrimSpace(cfg.CA.Preset) == "" && strings.TrimSpace(cfg.CA.Directory) == "" {
			cfg.CA.Preset = "letsencrypt"
		}

		cert := buildManagedCertFromIssueFlags(cmd, args)
		upsertManagedCert(cfg, cert)
		certNamesFilter = []string{cert.Name}
	} else {
		// Neither -c nor positional domains: try default config file
		cfg, _, err = tryLoadDefaultACMEConfigRaw()
		if err != nil {
			if errors.Is(err, errNoDefaultACMEConfig) {
				return emitCLIError("specify domains (`peep acme issue example.com ...`) or a config file (`-c ./acme.yaml`)")
			}
			return emitCLIError(err.Error())
		}
		applyIssueOverrides(cmd, cfg)
		if strings.TrimSpace(acmeIssueName) != "" {
			certNamesFilter = []string{strings.TrimSpace(acmeIssueName)}
		}
	}

	if strings.TrimSpace(acmeFlagStateDir) != "" {
		cfg.StateDir = expandTildePath(strings.TrimSpace(acmeFlagStateDir))
	}
	origLogFile := cfg.Defaults.LogFile
	origLogFormat := cfg.Defaults.LogFormat
	if err := applyCLIAuditLogOverrides(cfg); err != nil {
		return emitCLIError(err.Error())
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return emitCLIError(err.Error())
	}

	auditLog, err := openCLIAuditLog(cfg.Defaults.LogFile, cfg.Defaults.LogFormat, cfg.StateDir)
	if err != nil {
		return emitCLIError(fmt.Sprintf("open ACME audit log: %v", err))
	}
	defer func() { _ = auditLog.Close() }()

	sr, err := newACMESecretResolver(cfg.Vault)
	if err != nil {
		return emitCLIError(fmt.Sprintf("initialize secret resolver: %v", err))
	}
	defer sr.Close()

	mgr, err := newACMEManager(cfg, sr, auditLog, "issue")
	if err != nil {
		return emitCLIError(err.Error())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	results, err := mgr.Run(ctx, acme.RunOptions{
		CertNames: certNamesFilter,
		Force:     acmeIssueForce,
		DryRun:    acmeIssueDryRun,
	})
	if err != nil {
		return emitCLIError(err.Error())
	}

	// Persist imperative config into state directory on clean completion unless --no-save or --dry-run
	if imperativeSave && !acmeIssueDryRun && saveConfigPath != "" && allPipelineOK(results) {
		saveCfg := *cfg
		if acmeFlagNoLog {
			saveCfg.Defaults.LogFile = origLogFile
			saveCfg.Defaults.LogFormat = origLogFormat
		}
		_ = acme.SaveConfig(saveConfigPath, &saveCfg)
	}

	if flagJSON {
		data, mErr := marshalReportJSON(results)
		if mErr != nil {
			return emitCLIError("failed to marshal JSON: " + mErr.Error())
		}
		fmt.Println(string(data))
	} else {
		renderACMEIssueResults(results, auditLog.Path())
	}

	return pipelineExitError(results, true)
}

func applyIssueOverrides(cmd *cobra.Command, cfg *acme.Config) {
	if acmeIssueStaging {
		cfg.CA.Preset = "letsencrypt-staging"
		if !cmd.Flags().Changed("directory") {
			cfg.CA.Directory = ""
		}
	}
	if cmd.Flags().Changed("ca") {
		cfg.CA.Preset = acmeIssueCA
	}
	if cmd.Flags().Changed("directory") {
		cfg.CA.Directory = acmeIssueDirectory
	}
	if cmd.Flags().Changed("email") {
		cfg.CA.Email = acmeIssueEmail
	}
	if cb := acmeFirstNonEmpty(acmeIssueCABundle, flagCABundle); cb != "" {
		cfg.CA.CABundle = expandTildePath(cb)
	}
	if cmd.Flags().Changed("eab-kid") {
		cfg.CA.EABKID = acmeIssueEABKID
	}
	if cmd.Flags().Changed("eab-hmac") {
		cfg.CA.EABHMAC = acmeIssueEABHMAC
	}
	if cmd.Flags().Changed("preferred-chain") {
		cfg.CA.PreferredChain = acmeIssuePreferredChain
	}
	if cmd.Flags().Changed("allow-insecure-acme") {
		cfg.CA.AllowInsecureACME = acmeIssueAllowInsecureACME
	}
	if cmd.Flags().Changed("vault-addr") {
		cfg.Vault.Addr = acmeIssueVaultAddr
	}
	if cmd.Flags().Changed("vault-auth") {
		cfg.Vault.Auth = acmeIssueVaultAuth
	}
	if cmd.Flags().Changed("vault-namespace") {
		cfg.Vault.Namespace = acmeIssueVaultNamespace
	}
	if cmd.Flags().Changed("vault-ca-bundle") {
		cfg.Vault.CABundle = expandTildePath(acmeIssueVaultCABundle)
	}
	if cmd.Flags().Changed("verify-retries") && acmeIssueVerifyRetries > 0 {
		cfg.Defaults.VerifyRetries = acmeIssueVerifyRetries
	}
	if cmd.Flags().Changed("verify-delay") {
		cfg.Defaults.VerifyDelay = acmeIssueVerifyDelay
	}
	if cmd.Flags().Changed("no-rollback") && acmeIssueNoRollback {
		cfg.Defaults.RollbackOnFail = acme.BoolPtr(false)
		for i := range cfg.Certificates {
			cfg.Certificates[i].RollbackOnFail = acme.BoolPtr(false)
		}
	}
}

func buildManagedCertFromIssueFlags(cmd *cobra.Command, domains []string) acme.ManagedCert {
	name := strings.TrimSpace(acmeIssueName)
	if name == "" {
		name = acmeDeriveCertName(domains[0])
	}

	challenge := strings.ToLower(strings.TrimSpace(acmeIssueChallenge))
	if !cmd.Flags().Changed("challenge") {
		switch {
		case strings.TrimSpace(acmeIssueDNS) != "":
			challenge = "dns-01"
		case strings.TrimSpace(acmeIssueWebroot) != "":
			challenge = "webroot"
		default:
			challenge = "http-01"
		}
	}

	postHook := acmeFirstNonEmpty(acmeIssuePostHook, acmeIssueDeployHook)

	cert := acme.ManagedCert{
		Name:           name,
		Domains:        append([]string(nil), domains...),
		Challenge:      challenge,
		HTTPAddr:       acmeIssueHTTPAddr,
		Webroot:        expandTildePath(acmeIssueWebroot),
		ALPNAddr:       acmeIssueALPNAddr,
		KeyAlg:         acmeIssueAlg,
		ReuseKey:       acmeIssueReuseKey,
		PreferredChain: acmeIssuePreferredChain,
		Deploy: acme.DeployConfig{
			CertPath:      expandTildePath(acmeIssueDeployCert),
			ChainPath:     expandTildePath(acmeIssueDeployChain),
			FullchainPath: expandTildePath(acmeIssueDeployFullchain),
			KeyPath:       expandTildePath(acmeIssueDeployKey),
			CombinedPath:  expandTildePath(acmeIssueDeployCombined),
			P12Path:       expandTildePath(acmeIssueDeployP12),
			P12Password:   acmeIssueDeployP12SecretURI,
			P12Legacy:     acmeIssueDeployP12Legacy,
		},
		PostHook:     postHook,
		VerifyTarget: acmeIssueVerifyTarget,
		VerifySNI:    acmeIssueVerifySNI,
		VerifyProto:  acmeIssueVerifyProto,
	}

	if acmeIssueNoRollback {
		cert.RollbackOnFail = acme.BoolPtr(false)
	}

	if acmeIssueDNS != "" || acmeIssueDNSHost != "" || acmeIssueDNSZone != "" ||
		acmeIssueDNSView != "" || acmeIssueDNSHook != "" || acmeIssueDNSAlias != "" ||
		acmeIssueMSDNSMode != "" || acmeIssueTSIGKeyName != "" || acmeIssueTSIGSecret != "" ||
		acmeIssueTSIGAlg != "" || acmeIssueSkipPropagationCheck {
		cert.DNS = &acme.DNSConfig{
			Provider:             acmeIssueDNS,
			Host:                 acmeIssueDNSHost,
			Zone:                 acmeIssueDNSZone,
			View:                 acmeIssueDNSView,
			HookCommand:          acmeIssueDNSHook,
			CNAMEAlias:           acmeIssueDNSAlias,
			MSDNSMode:            acmeIssueMSDNSMode,
			TSIGKeyName:          acmeIssueTSIGKeyName,
			TSIGSecret:           acmeIssueTSIGSecret,
			TSIGAlgorithm:        acmeIssueTSIGAlg,
			SkipPropagationCheck: acmeIssueSkipPropagationCheck,
		}
	}

	return cert
}

func upsertManagedCert(cfg *acme.Config, cert acme.ManagedCert) {
	for i := range cfg.Certificates {
		if cfg.Certificates[i].Name == cert.Name {
			cfg.Certificates[i] = cert
			return
		}
	}
	cfg.Certificates = append(cfg.Certificates, cert)
}

func acmeDeriveCertName(domain string) string {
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
	if len(out) > 128 {
		out = out[:128]
	}
	return out
}

func renderACMEIssueResults(results []acme.PipelineResult, auditLogPath string) {
	for idx, r := range results {
		if idx > 0 {
			fmt.Println()
		}
		var lines []string
		lines = append(lines, ui.Theme.BoldStyle.Render(fmt.Sprintf("ACME PIPELINE: %s", ui.SanitizeUntrusted(r.Name))))
		lines = append(lines, fmt.Sprintf("Domains:  %s", ui.SanitizeUntrusted(strings.Join(r.Domains, ", "))))
		lines = append(lines, fmt.Sprintf("Outcome:  %s", renderActionBadge(r.Action)))
		if r.Reason != "" {
			lines = append(lines, fmt.Sprintf("Reason:   %s", ui.Theme.MutedStyle.Render(ui.SanitizeUntrusted(r.Reason))))
		}
		if r.OldSerial != "" {
			lines = append(lines, fmt.Sprintf("Old Ser:  %s", ui.SanitizeUntrusted(r.OldSerial)))
		}
		if r.NewSerial != "" {
			lines = append(lines, fmt.Sprintf("New Ser:  %s", ui.SanitizeUntrusted(r.NewSerial)))
		}
		if r.NotAfter != nil {
			lines = append(lines, fmt.Sprintf("Expires:  %s (%d days remaining)", r.NotAfter.UTC().Format("2006-01-02 15:04 UTC"), r.DaysRemaining))
		}
		if r.LiveTarget != "" {
			lv := "[FAIL]"
			if r.LiveVerified && r.LiveSerialMatch {
				lv = ui.Theme.SuccessStyle.Render("[PASS] verified serial match on " + ui.SanitizeUntrusted(r.LiveTarget))
			} else {
				lv = ui.Theme.ErrorStyle.Render("[FAIL] mismatch or probe failure on " + ui.SanitizeUntrusted(r.LiveTarget))
			}
			lines = append(lines, fmt.Sprintf("Live:     %s", lv))
		}
		if r.RolledBack {
			lines = append(lines, fmt.Sprintf("Rollback: %s", ui.Theme.WarningStyle.Render("[ROLLBACK] reverted to previous generation")))
		}
		if r.Error != "" {
			lines = append(lines, fmt.Sprintf("Error:    %s", ui.Theme.ErrorStyle.Render(ui.SanitizeUntrusted(r.Error))))
		}

		if len(r.Stages) > 0 {
			lines = append(lines, "")
			lines = append(lines, ui.Theme.BoldStyle.Render(fmt.Sprintf("%-5s %-13s %-10s %-8s %s", "STAGE", "NAME", "STATUS", "TIME", "DETAIL")))
			lines = append(lines, ui.Theme.MutedStyle.Render(strings.Repeat("-", 92)))
			for _, st := range r.Stages {
				stBadge := renderStageStatusBadge(st.Status)
				lines = append(lines, fmt.Sprintf("%-5d %-13s %s %-8s %s",
					st.Stage,
					acmePadTruncate(ui.SanitizeUntrusted(st.Name), 13),
					stBadge,
					fmt.Sprintf("%dms", st.DurationMs),
					ui.Theme.MutedStyle.Render(ui.SanitizeUntrusted(st.Detail)),
				))
			}
		}
		if idx == len(results)-1 && auditLogPath != "" {
			lines = append(lines, "")
			lines = append(lines, ui.Theme.MutedStyle.Render("Audit Log: "+ui.SanitizeUntrusted(auditLogPath)))
		}
		fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
	}
}

func renderActionBadge(action string) string {
	switch action {
	case "issued":
		return ui.Theme.SuccessStyle.Render("[PASS] issued")
	case "renewed":
		return ui.Theme.SuccessStyle.Render("[PASS] renewed")
	case "skipped":
		return ui.Theme.InfoStyle.Render("[OK] skipped (valid)")
	case "dry_run":
		return ui.Theme.InfoStyle.Render("[INFO] dry-run (would renew)")
	case "rolled_back":
		return ui.Theme.WarningStyle.Render("[ROLLBACK] rolled back")
	default:
		return ui.Theme.ErrorStyle.Render("[FAIL] " + ui.SanitizeUntrusted(action))
	}
}

func renderStageStatusBadge(status string) string {
	switch status {
	case "ok":
		return ui.Theme.SuccessStyle.Render(fmt.Sprintf("%-10s", "[OK]"))
	case "skipped":
		return ui.Theme.MutedStyle.Render(fmt.Sprintf("%-10s", "[SKIP]"))
	case "rolled_back":
		return ui.Theme.WarningStyle.Render(fmt.Sprintf("%-10s", "[ROLLBACK]"))
	default:
		return ui.Theme.ErrorStyle.Render(fmt.Sprintf("%-10s", "[FAIL]"))
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. peep acme renew
// ─────────────────────────────────────────────────────────────────────────────

func runACMERenew(_ *cobra.Command, _ []string) error {
	if showACMEExamples() {
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	cfg, _, err := loadACMEConfigRawRequired()
	if err != nil {
		return emitCLIError(err.Error())
	}
	if acmeRenewAllowInsecureACME {
		cfg.CA.AllowInsecureACME = true
	}
	if err := applyCLIAuditLogOverrides(cfg); err != nil {
		return emitCLIError(err.Error())
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return emitCLIError(err.Error())
	}

	var maxJitter time.Duration
	if strings.TrimSpace(acmeRenewJitter) != "" {
		maxJitter, err = acme.ParseHumanDuration(acmeRenewJitter)
		if err != nil {
			return emitCLIError(fmt.Sprintf("invalid --jitter %q: %v", acmeRenewJitter, err))
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if maxJitter > 0 && !acmeRenewDryRun {
		delay := acmeCryptoRandDuration(maxJitter)
		if delay > 0 {
			if !flagJSON {
				fmt.Println(ui.StripEmoji(ui.Theme.MutedStyle.Render(
					fmt.Sprintf("  Waiting randomized jitter delay (%s) before renewal...", delay.Round(time.Millisecond)),
				)))
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return emitCLIError("renewal cancelled during jitter wait")
			case <-timer.C:
			}
		}
	}

	auditLog, err := openCLIAuditLog(cfg.Defaults.LogFile, cfg.Defaults.LogFormat, cfg.StateDir)
	if err != nil {
		return emitCLIError(fmt.Sprintf("open ACME audit log: %v", err))
	}
	defer func() { _ = auditLog.Close() }()

	sr, err := newACMESecretResolver(cfg.Vault)
	if err != nil {
		return emitCLIError(fmt.Sprintf("initialize secret resolver: %v", err))
	}
	defer sr.Close()

	mgr, err := newACMEManager(cfg, sr, auditLog, "renew")
	if err != nil {
		return emitCLIError(err.Error())
	}

	var certNames []string
	if strings.TrimSpace(acmeRenewName) != "" {
		certNames = []string{strings.TrimSpace(acmeRenewName)}
	}

	results, err := mgr.Run(ctx, acme.RunOptions{
		CertNames: certNames,
		Force:     acmeRenewForce,
		DryRun:    acmeRenewDryRun,
		NoARI:     acmeRenewNoARI,
	})
	if err != nil {
		return emitCLIError(err.Error())
	}

	if flagJSON {
		data, mErr := marshalReportJSON(results)
		if mErr != nil {
			return emitCLIError("failed to marshal JSON: " + mErr.Error())
		}
		fmt.Println(string(data))
	} else {
		renderACMERenewSummary(results, auditLog.Path())
	}

	return pipelineExitError(results, true)
}

func selectManagedCerts(cfg *acme.Config, names []string) ([]acme.ManagedCert, error) {
	if len(names) == 0 {
		return append([]acme.ManagedCert(nil), cfg.Certificates...), nil
	}
	byName := make(map[string]acme.ManagedCert, len(cfg.Certificates))
	for _, c := range cfg.Certificates {
		byName[c.Name] = c
	}
	var out []acme.ManagedCert
	for _, n := range names {
		c, ok := byName[n]
		if !ok {
			return nil, fmt.Errorf("certificate %q not found in ACME configuration", n)
		}
		out = append(out, c)
	}
	return out, nil
}

func renderACMERenewSummary(results []acme.PipelineResult, auditLogPath string) {
	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render(fmt.Sprintf("ACME RENEWAL SUMMARY (%d certificate(s))", len(results))))
	lines = append(lines, "")

	header := fmt.Sprintf("%-20s %-12s %-14s %-14s %-10s %-12s %s",
		"NAME", "ACTION", "OLD SERIAL", "NEW SERIAL", "DAYS LEFT", "LIVE VERIFY", "ROLLBACK")
	lines = append(lines, ui.Theme.BoldStyle.Render(header))
	lines = append(lines, ui.Theme.MutedStyle.Render(strings.Repeat("-", 100)))

	var errNotes []string
	for _, r := range results {
		name := acmePadTruncate(ui.SanitizeUntrusted(r.Name), 20)
		oldSer := acmePadTruncate(acmeOrDash(r.OldSerial), 14)
		newSer := acmePadTruncate(acmeOrDash(r.NewSerial), 14)
		daysStr := "-"
		if r.NotAfter != nil {
			daysStr = fmt.Sprintf("%dd", r.DaysRemaining)
		}
		daysCol := acmePadTruncate(daysStr, 10)

		var actionStyled string
		rawAction := fmt.Sprintf("%-12s", r.Action)
		switch r.Action {
		case "issued", "renewed":
			actionStyled = ui.Theme.SuccessStyle.Render(rawAction)
		case "skipped", "dry_run":
			actionStyled = ui.Theme.InfoStyle.Render(rawAction)
		case "rolled_back":
			actionStyled = ui.Theme.WarningStyle.Render(rawAction)
		default:
			actionStyled = ui.Theme.ErrorStyle.Render(rawAction)
		}

		liveCol := ui.Theme.MutedStyle.Render(fmt.Sprintf("%-12s", "-"))
		if r.LiveTarget != "" {
			if r.LiveVerified && r.LiveSerialMatch {
				liveCol = ui.Theme.SuccessStyle.Render(fmt.Sprintf("%-12s", "[PASS]"))
			} else {
				liveCol = ui.Theme.ErrorStyle.Render(fmt.Sprintf("%-12s", "[FAIL]"))
			}
		}

		rbCol := ui.Theme.MutedStyle.Render("-")
		if r.RolledBack {
			rbCol = ui.Theme.WarningStyle.Render("[ROLLBACK]")
		}

		lines = append(lines, fmt.Sprintf("%s %s %s %s %s %s %s",
			name, actionStyled, oldSer, newSer, daysCol, liveCol, rbCol))

		if r.Error != "" {
			errNotes = append(errNotes, fmt.Sprintf("  %s: %s", ui.SanitizeUntrusted(r.Name), ui.SanitizeUntrusted(r.Error)))
		}
	}

	if len(errNotes) > 0 {
		lines = append(lines, "")
		lines = append(lines, ui.Theme.ErrorStyle.Render("Errors:"))
		for _, n := range errNotes {
			lines = append(lines, ui.Theme.ErrorStyle.Render(n))
		}
	}
	if auditLogPath != "" {
		lines = append(lines, "")
		lines = append(lines, ui.Theme.MutedStyle.Render("Audit Log: "+ui.SanitizeUntrusted(auditLogPath)))
	}

	fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. peep acme status
// ─────────────────────────────────────────────────────────────────────────────

func runACMEStatus(_ *cobra.Command, _ []string) error {
	if showACMEExamples() {
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	cfg, _, err := loadACMEConfigRequired()
	if err != nil {
		return emitCLIError(err.Error())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	statuses, err := acme.CheckStatus(ctx, cfg, acmeStatusLive)
	if err != nil {
		return emitCLIError(err.Error())
	}

	if flagJSON {
		data, mErr := marshalReportJSON(statuses)
		if mErr != nil {
			return emitCLIError("failed to marshal JSON: " + mErr.Error())
		}
		fmt.Println(string(data))
	} else {
		renderACMEStatusDashboard(statuses)
	}

	now := time.Now()
	var thresholdFailed bool
	for _, st := range statuses {
		expired := st.Present && st.NotAfter != nil && !st.NotAfter.After(now)
		drifted := st.LiveChecked && (!st.LiveSerialMatch || st.LiveError != "")
		belowMin := flagMinDays > 0 && (!st.Present || st.DaysRemaining < flagMinDays)

		if belowMin {
			thresholdFailed = true
		}
		if flagFail && (!st.Present || expired || drifted) {
			thresholdFailed = true
		}
	}
	if thresholdFailed {
		return newThresholdExitError("one or more managed certificates failed status/drift/threshold checks")
	}
	return nil
}

func renderACMEStatusDashboard(statuses []acme.CertStatus) {
	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render(fmt.Sprintf("ACME CERTIFICATE STATUS (%d managed)", len(statuses))))
	lines = append(lines, "")

	header := fmt.Sprintf("%-18s %-26s %-10s %-18s %-14s %s",
		"NAME", "DOMAINS", "DAYS LEFT", "ARI STATUS", "DISK SERIAL", "LIVE MATCH")
	lines = append(lines, ui.Theme.BoldStyle.Render(header))
	lines = append(lines, ui.Theme.MutedStyle.Render(strings.Repeat("-", 104)))

	now := time.Now()
	var notes []string
	for _, st := range statuses {
		name := acmePadTruncate(ui.SanitizeUntrusted(st.Name), 18)
		doms := acmePadTruncate(ui.SanitizeUntrusted(strings.Join(st.Domains, ",")), 26)

		var daysCol string
		switch {
		case !st.Present:
			daysCol = ui.Theme.WarningStyle.Render(fmt.Sprintf("%-10s", "missing"))
		case st.NotAfter != nil && !st.NotAfter.After(now):
			daysCol = ui.Theme.ErrorStyle.Render(fmt.Sprintf("%-10s", "EXPIRED"))
		case flagMinDays > 0 && st.DaysRemaining < flagMinDays:
			daysCol = ui.Theme.ErrorStyle.Render(fmt.Sprintf("%-10s", fmt.Sprintf("%dd", st.DaysRemaining)))
		case st.NeedsRenewal:
			daysCol = ui.Theme.WarningStyle.Render(fmt.Sprintf("%-10s", fmt.Sprintf("%dd", st.DaysRemaining)))
		default:
			daysCol = ui.Theme.SuccessStyle.Render(fmt.Sprintf("%-10s", fmt.Sprintf("%dd", st.DaysRemaining)))
		}

		ariText := "-"
		switch {
		case st.ARIWindow != nil:
			if !now.Before(st.ARIWindow.Start) {
				ariText = "window active"
			} else {
				ariText = st.ARIWindow.Start.UTC().Format("2006-01-02")
			}
		case st.ARIError != "":
			ariText = "unavailable"
		}
		ariCol := acmePadTruncate(ariText, 18)
		serialCol := acmePadTruncate(acmeOrDash(st.DiskSerial), 14)

		liveCol := ui.Theme.MutedStyle.Render("-")
		if st.LiveChecked {
			switch {
			case st.LiveError != "":
				liveCol = ui.Theme.ErrorStyle.Render("[DRIFT] probe err")
				notes = append(notes, fmt.Sprintf("  %s live probe (%s): %s", ui.SanitizeUntrusted(st.Name), ui.SanitizeUntrusted(st.LiveTarget), ui.SanitizeUntrusted(st.LiveError)))
			case st.LiveSerialMatch:
				liveCol = ui.Theme.SuccessStyle.Render("[PASS]")
			default:
				liveCol = ui.Theme.ErrorStyle.Render("[DRIFT]")
				notes = append(notes, fmt.Sprintf("  %s drift on %s: disk=%s live=%s", ui.SanitizeUntrusted(st.Name), ui.SanitizeUntrusted(st.LiveTarget), acmeOrDash(st.DiskSerial), acmeOrDash(st.LiveSerial)))
			}
		}

		lines = append(lines, fmt.Sprintf("%s %s %s %s %s %s", name, doms, daysCol, ariCol, serialCol, liveCol))
		if st.NeedsRenewal && st.RenewalReason != "" {
			notes = append(notes, fmt.Sprintf("  %s: %s", ui.SanitizeUntrusted(st.Name), ui.SanitizeUntrusted(st.RenewalReason)))
		}
	}

	if len(notes) > 0 {
		lines = append(lines, "")
		lines = append(lines, ui.Theme.MutedStyle.Render("Notes:"))
		for _, n := range notes {
			lines = append(lines, ui.Theme.MutedStyle.Render(n))
		}
	}

	fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
}

// ─────────────────────────────────────────────────────────────────────────────
// 7. peep acme rollback <name>
// ─────────────────────────────────────────────────────────────────────────────

type acmeRollbackOutput struct {
	Name               string `json:"name"`
	RestoredGeneration string `json:"restored_generation"`
	RestoredSerial     string `json:"restored_serial,omitempty"`
	HookExecuted       bool   `json:"hook_executed"`
	LiveChecked        bool   `json:"live_checked"`
	LiveTarget         string `json:"live_target,omitempty"`
	LiveSerial         string `json:"live_serial,omitempty"`
	LiveSerialMatch    bool   `json:"live_serial_match"`
	LogFile            string `json:"log_file,omitempty"`
	Error              string `json:"error,omitempty"`
}

func runACMERollback(_ *cobra.Command, args []string) error {
	if showACMEExamples() {
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}
	if len(args) != 1 {
		return emitCLIError("rollback requires a certificate <name> argument (e.g. `peep acme rollback app-prod -c ./acme.yaml`)")
	}
	certName := strings.TrimSpace(args[0])

	cfg, _, err := loadACMEConfigRequired()
	if err != nil {
		return emitCLIError(err.Error())
	}
	if err := applyCLIAuditLogOverrides(cfg); err != nil {
		return emitCLIError(err.Error())
	}

	auditLog, err := openCLIAuditLog(cfg.Defaults.LogFile, cfg.Defaults.LogFormat, cfg.StateDir)
	if err != nil {
		return emitCLIError(fmt.Sprintf("open ACME audit log: %v", err))
	}
	defer func() { _ = auditLog.Close() }()

	sr, err := newACMESecretResolver(cfg.Vault)
	if err != nil {
		return emitCLIError(fmt.Sprintf("initialize secret resolver: %v", err))
	}
	defer sr.Close()

	mgr, err := newACMEManager(cfg, sr, auditLog, "rollback")
	if err != nil {
		return emitCLIError(err.Error())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	selected, selErr := selectManagedCerts(cfg, []string{certName})
	if selErr != nil {
		return emitCLIError(selErr.Error())
	}
	cert := selected[0]

	restoredGen, rbErr := mgr.RollbackCert(ctx, certName, true)
	if rbErr != nil && restoredGen == "" {
		return emitCLIError(rbErr.Error())
	}

	out := acmeRollbackOutput{
		Name:               certName,
		RestoredGeneration: restoredGen,
		HookExecuted:       strings.TrimSpace(cert.PostHook) != "",
		LogFile:            auditLog.Path(),
	}
	if rbErr != nil {
		out.Error = rbErr.Error()
	}

	if certs, lErr := mgr.Store().LoadLiveCert(certName); lErr == nil && len(certs) > 0 {
		out.RestoredSerial = formatX509SerialUpper(analyzer.FindLeafCert(certs))
	}

	// Re-verify live target when configured
	if strings.TrimSpace(cert.VerifyTarget) != "" {
		singleCfg := *cfg
		singleCfg.Certificates = []acme.ManagedCert{cert}
		if statuses, stErr := acme.CheckStatus(ctx, &singleCfg, true); stErr != nil || len(statuses) != 1 {
			errMsg := "status check returned no results"
			if stErr != nil {
				errMsg = stErr.Error()
			}
			if out.Error == "" {
				out.Error = "live verification failed after rollback: " + errMsg
			}
			lv := false
			auditLog.Log(acme.AuditEvent{
				Level:        "ERROR",
				Command:      "rollback",
				Cert:         certName,
				Stage:        "live_verify",
				Status:       "failed",
				Target:       cert.VerifyTarget,
				LiveVerified: &lv,
				Error:        errMsg,
			})
		} else {
			st := statuses[0]
			out.LiveChecked = st.LiveChecked
			out.LiveTarget = st.LiveTarget
			out.LiveSerial = st.LiveSerial
			out.LiveSerialMatch = st.LiveSerialMatch
			if st.LiveError != "" && out.Error == "" {
				out.Error = "live verification failed after rollback: " + st.LiveError
			} else if st.LiveChecked && !st.LiveSerialMatch && out.Error == "" {
				out.Error = fmt.Sprintf("live target %s serving serial %s (expected restored serial %s)", st.LiveTarget, st.LiveSerial, out.RestoredSerial)
			}
			lv := st.LiveChecked && st.LiveError == "" && st.LiveSerialMatch
			lsm := st.LiveSerialMatch
			lvl := "INFO"
			stStatus := "ok"
			if !lv {
				lvl = "ERROR"
				stStatus = "failed"
			}
			auditLog.Log(acme.AuditEvent{
				Level:           lvl,
				Command:         "rollback",
				Cert:            certName,
				Stage:           "live_verify",
				Status:          stStatus,
				Serial:          st.LiveSerial,
				Target:          st.LiveTarget,
				LiveVerified:    &lv,
				LiveSerialMatch: &lsm,
				Error:           st.LiveError,
			})
		}
	}

	if flagJSON {
		data, mErr := marshalReportJSON(out)
		if mErr != nil {
			return emitCLIError("failed to marshal JSON: " + mErr.Error())
		}
		fmt.Println(string(data))
	} else {
		var lines []string
		lines = append(lines, ui.Theme.BoldStyle.Render("ACME ROLLBACK"))
		lines = append(lines, "")
		if out.Error == "" {
			lines = append(lines, ui.Theme.SuccessStyle.Render(fmt.Sprintf("[PASS] Rolled back %s to generation %s", ui.SanitizeUntrusted(certName), ui.SanitizeUntrusted(restoredGen))))
		} else {
			lines = append(lines, ui.Theme.WarningStyle.Render(fmt.Sprintf("[WARN] Rolled back %s to generation %s with post-rollback error", ui.SanitizeUntrusted(certName), ui.SanitizeUntrusted(restoredGen))))
		}
		if out.RestoredSerial != "" {
			lines = append(lines, fmt.Sprintf("Serial:   %s", ui.SanitizeUntrusted(out.RestoredSerial)))
		}
		if out.LiveChecked {
			if out.LiveSerialMatch {
				lines = append(lines, fmt.Sprintf("Live:     %s", ui.Theme.SuccessStyle.Render("[PASS] "+ui.SanitizeUntrusted(out.LiveTarget)+" serves restored serial")))
			} else {
				lines = append(lines, fmt.Sprintf("Live:     %s", ui.Theme.ErrorStyle.Render("[FAIL] "+ui.SanitizeUntrusted(out.LiveTarget)+" serial mismatch")))
			}
		}
		if out.Error != "" {
			lines = append(lines, fmt.Sprintf("Error:    %s", ui.Theme.ErrorStyle.Render(ui.SanitizeUntrusted(out.Error))))
		}
		if out.LogFile != "" {
			lines = append(lines, ui.Theme.MutedStyle.Render("Audit Log: "+ui.SanitizeUntrusted(out.LogFile)))
		}
		fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
	}

	if out.Error != "" {
		return newThresholdExitError(out.Error)
	}
	return nil
}

// ─────────────────────────────────────────────────────────────────────────────
// 8. peep acme revoke <name-or-cert-path>
// ─────────────────────────────────────────────────────────────────────────────

type acmeRevokeOutput struct {
	Target  string `json:"target"`
	Reason  string `json:"reason"`
	Status  string `json:"status"`
	LogFile string `json:"log_file,omitempty"`
}

func runACMERevoke(_ *cobra.Command, args []string) error {
	if showACMEExamples() {
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}
	if len(args) != 1 {
		return emitCLIError("revoke requires a certificate name or file path (e.g. `peep acme revoke app-prod -c ./acme.yaml`)")
	}

	reasonCode, canonicalReason, err := parseCRLReason(acmeRevokeReason)
	if err != nil {
		return emitCLIError(err.Error())
	}

	cfg, _, err := loadACMEConfigRequired()
	if err != nil {
		return emitCLIError(err.Error())
	}
	if err := applyCLIAuditLogOverrides(cfg); err != nil {
		return emitCLIError(err.Error())
	}

	auditLog, err := openCLIAuditLog(cfg.Defaults.LogFile, cfg.Defaults.LogFormat, cfg.StateDir)
	if err != nil {
		return emitCLIError(fmt.Sprintf("open ACME audit log: %v", err))
	}
	defer func() { _ = auditLog.Close() }()

	sr, err := newACMESecretResolver(cfg.Vault)
	if err != nil {
		return emitCLIError(fmt.Sprintf("initialize secret resolver: %v", err))
	}
	defer sr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	target := strings.TrimSpace(args[0])
	expanded := expandTildePath(target)
	if info, statErr := os.Stat(expanded); statErr == nil && !info.IsDir() {
		startTime := time.Now()
		logLocalRevokeFail := func(serial string, rErr error) {
			auditLog.Log(acme.AuditEvent{
				Level:      "ERROR",
				Command:    "revoke",
				Cert:       filepath.Base(expanded),
				Outcome:    "failed",
				OldSerial:  serial,
				DurationMs: time.Since(startTime).Milliseconds(),
				Detail:     "reason=" + canonicalReason,
				Error:      rErr.Error(),
			})
		}
		// Revoke a local PEM/DER certificate file using the configured CA & account key
		certs, _, loadErr := analyzer.LoadLocalCertificates(expanded)
		if loadErr != nil {
			logLocalRevokeFail("", loadErr)
			return emitCLIError(fmt.Sprintf("load certificate %q: %v", target, loadErr))
		}
		if len(certs) == 0 {
			noCertErr := fmt.Errorf("no certificates found in %q", target)
			logLocalRevokeFail("", noCertErr)
			return emitCLIError(noCertErr.Error())
		}
		leaf := analyzer.FindLeafCert(certs)
		leafSerial := formatX509SerialUpper(leaf)
		dirURL, dErr := acme.ResolveDirectoryURL(cfg.CA.Preset, cfg.CA.Directory)
		if dErr != nil {
			logLocalRevokeFail(leafSerial, dErr)
			return emitCLIError(dErr.Error())
		}
		store, sErr := acme.NewStore(cfg.StateDir)
		if sErr != nil {
			logLocalRevokeFail(leafSerial, sErr)
			return emitCLIError(sErr.Error())
		}
		lock, lockErr := store.Lock(15 * time.Second)
		if lockErr != nil {
			wrapped := fmt.Errorf("acquire ACME state lock: %w", lockErr)
			logLocalRevokeFail(leafSerial, wrapped)
			return emitCLIError(wrapped.Error())
		}
		defer func() { _ = lock.Release() }()
		acctKey, _, kErr := store.LoadOrCreateAccountKey(dirURL)
		if kErr != nil {
			logLocalRevokeFail(leafSerial, kErr)
			return emitCLIError(kErr.Error())
		}
		client, cErr := acme.NewClient(cfg.CA, acctKey)
		if cErr != nil {
			logLocalRevokeFail(leafSerial, cErr)
			return emitCLIError(cErr.Error())
		}
		existingURI := ""
		if rec, rErr := store.LoadAccountRecord(dirURL); rErr == nil && rec != nil {
			existingURI = rec.URI
		}
		rec, regErr := client.Register(ctx, cfg.CA, sr, existingURI)
		if regErr != nil {
			logLocalRevokeFail(leafSerial, regErr)
			return emitCLIError(regErr.Error())
		}
		if saveErr := store.SaveAccountRecord(dirURL, rec); saveErr != nil {
			wrapped := fmt.Errorf("persist ACME account record: %w", saveErr)
			logLocalRevokeFail(leafSerial, wrapped)
			return emitCLIError(wrapped.Error())
		}
		if revErr := client.Revoke(ctx, leaf.Raw, nil, reasonCode); revErr != nil {
			logLocalRevokeFail(leafSerial, revErr)
			return emitCLIError(revErr.Error())
		}
		auditLog.Log(acme.AuditEvent{
			Level:      "INFO",
			Command:    "revoke",
			Cert:       filepath.Base(expanded),
			Outcome:    "revoked",
			OldSerial:  leafSerial,
			DurationMs: time.Since(startTime).Milliseconds(),
			Detail:     "reason=" + canonicalReason,
		})
	} else {
		mgr, mErr := newACMEManager(cfg, sr, auditLog, "revoke")
		if mErr != nil {
			return emitCLIError(mErr.Error())
		}
		if revErr := mgr.RevokeCert(ctx, target, reasonCode); revErr != nil {
			return emitCLIError(revErr.Error())
		}
	}

	out := acmeRevokeOutput{
		Target:  target,
		Reason:  canonicalReason,
		Status:  "revoked",
		LogFile: auditLog.Path(),
	}

	if flagJSON {
		data, mErr := marshalReportJSON(out)
		if mErr != nil {
			return emitCLIError("failed to marshal JSON: " + mErr.Error())
		}
		fmt.Println(string(data))
		return nil
	}

	lines := []string{
		ui.Theme.BoldStyle.Render("ACME REVOCATION"),
		"",
		ui.Theme.SuccessStyle.Render(fmt.Sprintf("[PASS] Revoked certificate %s (reason: %s)", ui.SanitizeUntrusted(target), canonicalReason)),
	}
	if out.LogFile != "" {
		lines = append(lines, ui.Theme.MutedStyle.Render("Audit Log: "+ui.SanitizeUntrusted(out.LogFile)))
	}
	fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
	return nil
}

func parseCRLReason(s string) (xacme.CRLReasonCode, string, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "unspecified":
		return xacme.CRLReasonUnspecified, "unspecified", nil
	case "key-compromise", "keycompromise":
		return xacme.CRLReasonKeyCompromise, "key-compromise", nil
	case "affiliation-changed", "affiliationchanged":
		return xacme.CRLReasonAffiliationChanged, "affiliation-changed", nil
	case "superseded":
		return xacme.CRLReasonSuperseded, "superseded", nil
	case "cessation-of-operation", "cessationofoperation":
		return xacme.CRLReasonCessationOfOperation, "cessation-of-operation", nil
	default:
		return 0, "", fmt.Errorf("invalid --reason %q (valid: unspecified, key-compromise, affiliation-changed, superseded, cessation-of-operation)", s)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// 9. peep acme daemon
// ─────────────────────────────────────────────────────────────────────────────

func runACMEDaemon(cmd *cobra.Command, _ []string) error {
	if showACMEExamples() {
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	cfg, _, err := loadACMEConfigRawRequired()
	if err != nil {
		return emitCLIError(err.Error())
	}
	if strings.TrimSpace(acmeDaemonWebhookURL) != "" {
		cfg.Defaults.WebhookURL = strings.TrimSpace(acmeDaemonWebhookURL)
	}
	if err := applyCLIAuditLogOverrides(cfg); err != nil {
		return emitCLIError(err.Error())
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return emitCLIError(err.Error())
	}

	interval, err := acme.ParseHumanDuration(acmeDaemonInterval)
	if err != nil || interval <= 0 {
		return emitCLIError(fmt.Sprintf("invalid --interval %q (expected positive duration such as 12h)", acmeDaemonInterval))
	}

	jitter, err := acme.ParseHumanDuration(acmeDaemonJitter)
	if err != nil {
		return emitCLIError(fmt.Sprintf("invalid --jitter %q (expected duration such as 30m or 0s)", acmeDaemonJitter))
	}
	if jitter == 0 && cmd.Flags().Changed("jitter") {
		// Explicit 0s disables jitter in acme.NewDaemon (negative disables, 0 falls back to 45m)
		jitter = -1
	}

	auditLog, err := openCLIAuditLog(cfg.Defaults.LogFile, cfg.Defaults.LogFormat, cfg.StateDir)
	if err != nil {
		return emitCLIError(fmt.Sprintf("open ACME audit log: %v", err))
	}
	defer func() { _ = auditLog.Close() }()

	sr, err := newACMESecretResolver(cfg.Vault)
	if err != nil {
		return emitCLIError(fmt.Sprintf("initialize secret resolver: %v", err))
	}
	defer sr.Close()

	mgr, err := newACMEManager(cfg, sr, auditLog, "daemon")
	if err != nil {
		return emitCLIError(err.Error())
	}

	logEvent := func(level, event, msg string) {
		ts := time.Now().UTC().Format(time.RFC3339)
		if flagJSON {
			payload := struct {
				Time    string `json:"time"`
				Level   string `json:"level"`
				Event   string `json:"event"`
				Message string `json:"message"`
			}{
				Time:    ts,
				Level:   level,
				Event:   event,
				Message: sanitizeReportString(msg, flagPlainText),
			}
			if raw, jErr := json.Marshal(payload); jErr == nil {
				fmt.Println(string(raw))
			}
			return
		}
		tag := "[INFO]"
		switch level {
		case "error":
			tag = "[FAIL]"
		case "warn":
			tag = "[WARN]"
		}
		fmt.Println(ui.StripEmoji(fmt.Sprintf("  %s %s %s: %s", ts, tag, event, ui.SanitizeUntrusted(msg))))
	}

	daemon, err := acme.NewDaemon(acme.DaemonOptions{
		Manager:     mgr,
		Interval:    interval,
		Jitter:      jitter,
		MetricsAddr: acmeDaemonMetricsAddr,
		AuditLog:    auditLog,
		OnMetricsListen: func(addr string) {
			logEvent("info", "metrics_listen", fmt.Sprintf("Prometheus /metrics listening on http://%s/metrics", addr))
		},
		LogFunc: func(format string, args ...any) {
			logEvent("warn", "daemon", fmt.Sprintf(format, args...))
		},
	})
	if err != nil {
		return emitCLIError(err.Error())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if acmeDaemonRunOnce {
		results, runErr := daemon.RunOnce(ctx)
		if runErr != nil {
			return emitCLIError(runErr.Error())
		}
		if flagJSON {
			data, mErr := marshalReportJSON(results)
			if mErr != nil {
				return emitCLIError("failed to marshal JSON: " + mErr.Error())
			}
			fmt.Println(string(data))
		} else {
			renderACMERenewSummary(results, auditLog.Path())
		}
		return pipelineExitError(results, true)
	}

	startDetail := fmt.Sprintf("managing %d certificate(s), interval=%s, jitter=%s", len(cfg.Certificates), interval, acmeDaemonJitter)
	if lp := auditLog.Path(); lp != "" {
		startDetail += fmt.Sprintf(", Audit Log: %s", lp)
	}
	logEvent("info", "daemon_start", startDetail)
	if err := daemon.Run(ctx); err != nil {
		return emitCLIError(err.Error())
	}
	logEvent("info", "daemon_stop", "received shutdown signal, exiting cleanly")
	return nil
}

// ─────────────────────────────────────────────────────────────────────────────
// 10. peep acme schedule <install|status|remove>
// ─────────────────────────────────────────────────────────────────────────────

type acmeScheduleInstallOutput struct {
	DryRun bool               `json:"dry_run"`
	Jitter string             `json:"jitter,omitempty"`
	Plan   *acme.SchedulePlan `json:"plan"`
}

type acmeScheduleRemoveOutput struct {
	DryRun   bool               `json:"dry_run"`
	Removed  bool               `json:"removed"`
	Backend  string             `json:"backend"`
	Platform string             `json:"platform"`
	UnitName string             `json:"unit_name"`
	Plan     *acme.SchedulePlan `json:"plan,omitempty"`
}

func buildACMEScheduleOptions() (acme.ScheduleOptions, error) {
	interval, err := acme.ParseHumanDuration(acmeScheduleInterval)
	if err != nil || interval <= 0 {
		return acme.ScheduleOptions{}, fmt.Errorf("invalid --interval %q (expected positive duration such as 12h)", acmeScheduleInterval)
	}
	var jitter time.Duration
	if strings.TrimSpace(acmeScheduleJitter) != "" {
		d, jErr := acme.ParseHumanDuration(acmeScheduleJitter)
		if jErr != nil {
			return acme.ScheduleOptions{}, fmt.Errorf("invalid --jitter %q: %w", acmeScheduleJitter, jErr)
		}
		if d == 0 {
			jitter = -1 // explicit 0s disables jitter
		} else {
			jitter = d
		}
	}

	serviceUser := strings.TrimSpace(acmeScheduleServiceUser)
	serviceGroup := strings.TrimSpace(acmeScheduleServiceGroup)
	if acmeScheduleUser && (serviceUser != "" || serviceGroup != "") {
		return acme.ScheduleOptions{}, fmt.Errorf("--service-user and --service-group cannot be combined with --user")
	}
	if serviceGroup != "" && serviceUser == "" {
		return acme.ScheduleOptions{}, fmt.Errorf("--service-group requires --service-user")
	}

	cfgPath := strings.TrimSpace(acmeFlagConfig)
	if cfgPath != "" {
		cfgPath = expandTildePath(cfgPath)
	} else if detected := findDefaultACMEConfigPath(); detected != "" {
		cfgPath = detected
	}

	stateDir := ""
	if s := strings.TrimSpace(acmeFlagStateDir); s != "" {
		stateDir = expandTildePath(s)
	}

	logFile := ""
	if acmeFlagNoLog {
		logFile = "off"
	} else if strings.TrimSpace(acmeFlagLogFile) != "" {
		logFile = expandACMELogPath(acmeFlagLogFile)
	}
	if strings.TrimSpace(acmeFlagLogFormat) != "" {
		return acme.ScheduleOptions{}, fmt.Errorf("--log-format is not supported by `peep acme schedule`; set defaults.log_format in acme.yaml instead")
	}

	systemWide := !acmeScheduleUser && (acme.IsPrivilegedUser() || serviceUser != "")
	userMode := acmeScheduleUser || !systemWide
	return acme.ScheduleOptions{
		ConfigPath:   cfgPath,
		StateDir:     stateDir,
		LogFile:      logFile,
		Interval:     interval,
		Jitter:       jitter,
		SystemWide:   systemWide,
		UserMode:     userMode,
		ServiceUser:  serviceUser,
		ServiceGroup: serviceGroup,
		DryRun:       acmeScheduleDryRun,
	}, nil
}

func runACMEScheduleInstall(_ *cobra.Command, _ []string) error {
	if showACMEExamples() {
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	opts, err := buildACMEScheduleOptions()
	if err != nil {
		return emitCLIError(err.Error())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var plan *acme.SchedulePlan
	if opts.DryRun {
		plan, err = acme.PlanSchedule(opts)
	} else {
		plan, err = acme.InstallSchedule(ctx, opts)
	}
	if err != nil {
		return emitCLIError(err.Error())
	}

	if flagJSON {
		out := acmeScheduleInstallOutput{
			DryRun: opts.DryRun,
			Jitter: acmeScheduleJitter,
			Plan:   plan,
		}
		data, mErr := marshalReportJSON(out)
		if mErr != nil {
			return emitCLIError("failed to marshal JSON: " + mErr.Error())
		}
		fmt.Println(string(data))
		return nil
	}

	renderACMESchedulePlan(plan, opts.DryRun)
	return nil
}

func runACMEScheduleStatus(_ *cobra.Command, _ []string) error {
	if showACMEExamples() {
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	opts, err := buildACMEScheduleOptions()
	if err != nil {
		return emitCLIError(err.Error())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	info, err := acme.ScheduleStatus(ctx, opts)
	if err != nil {
		return emitCLIError(err.Error())
	}

	if flagJSON {
		data, mErr := marshalReportJSON(info)
		if mErr != nil {
			return emitCLIError("failed to marshal JSON: " + mErr.Error())
		}
		fmt.Println(string(data))
		return nil
	}

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("ACME SCHEDULE STATUS"))
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("Backend:    %s (%s)", ui.SanitizeUntrusted(info.Backend), ui.SanitizeUntrusted(info.Platform)))
	lines = append(lines, fmt.Sprintf("Unit:       %s", ui.SanitizeUntrusted(info.UnitName)))
	if info.ConfigPath != "" {
		lines = append(lines, fmt.Sprintf("Config:     %s", ui.SanitizeUntrusted(info.ConfigPath)))
	}
	inst := ui.Theme.WarningStyle.Render("[WARN] not installed")
	if info.Installed {
		inst = ui.Theme.SuccessStyle.Render("[PASS] installed")
	}
	act := ui.Theme.WarningStyle.Render("[WARN] inactive")
	if info.Active {
		act = ui.Theme.SuccessStyle.Render("[PASS] active")
	}
	lines = append(lines, fmt.Sprintf("Installed:  %s", inst))
	lines = append(lines, fmt.Sprintf("Active:     %s", act))
	if info.Detail != "" {
		lines = append(lines, fmt.Sprintf("Detail:     %s", ui.Theme.MutedStyle.Render(ui.SanitizeUntrusted(info.Detail))))
	}
	fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
	return nil
}

func runACMEScheduleRemove(_ *cobra.Command, _ []string) error {
	if showACMEExamples() {
		return nil
	}
	if flagPlainText {
		ui.EnablePlainText()
	}

	opts, err := buildACMEScheduleOptions()
	if err != nil {
		return emitCLIError(err.Error())
	}

	plan, err := acme.PlanSchedule(opts)
	if err != nil {
		return emitCLIError(err.Error())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if !opts.DryRun {
		if err := acme.RemoveSchedule(ctx, opts); err != nil {
			return emitCLIError(err.Error())
		}
	}

	out := acmeScheduleRemoveOutput{
		DryRun:   opts.DryRun,
		Removed:  !opts.DryRun,
		Backend:  plan.Backend,
		Platform: plan.Platform,
		UnitName: plan.UnitName,
	}
	if opts.DryRun {
		out.Plan = plan
	}

	if flagJSON {
		data, mErr := marshalReportJSON(out)
		if mErr != nil {
			return emitCLIError("failed to marshal JSON: " + mErr.Error())
		}
		fmt.Println(string(data))
		return nil
	}

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("ACME SCHEDULE REMOVE"))
	lines = append(lines, "")
	if opts.DryRun {
		lines = append(lines, ui.Theme.InfoStyle.Render(fmt.Sprintf("[INFO] Dry-run: would remove %s schedule %s", plan.Backend, plan.UnitName)))
	} else {
		lines = append(lines, ui.Theme.SuccessStyle.Render(fmt.Sprintf("[PASS] Removed %s schedule %s", plan.Backend, plan.UnitName)))
	}
	fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
	return nil
}

func renderACMESchedulePlan(plan *acme.SchedulePlan, dryRun bool) {
	var lines []string
	title := "ACME SCHEDULE INSTALLED"
	if dryRun {
		title = "ACME SCHEDULE PLAN (DRY-RUN)"
	}
	lines = append(lines, ui.Theme.BoldStyle.Render(title))
	lines = append(lines, "")
	if dryRun {
		lines = append(lines, ui.Theme.InfoStyle.Render("[INFO] Preview only -- no system files or schedules were modified"))
	} else {
		lines = append(lines, ui.Theme.SuccessStyle.Render("[PASS] OS-native renewal schedule installed"))
	}
	lines = append(lines, fmt.Sprintf("Backend:     %s (%s)", ui.SanitizeUntrusted(plan.Backend), ui.SanitizeUntrusted(plan.Platform)))
	lines = append(lines, fmt.Sprintf("Unit:        %s", ui.SanitizeUntrusted(plan.UnitName)))
	if strings.TrimSpace(acmeScheduleJitter) != "" {
		lines = append(lines, fmt.Sprintf("Jitter:      %s", ui.SanitizeUntrusted(acmeScheduleJitter)))
	}
	lines = append(lines, fmt.Sprintf("Description: %s", ui.SanitizeUntrusted(plan.Description)))

	if len(plan.Files) > 0 {
		lines = append(lines, "")
		lines = append(lines, ui.Theme.BoldStyle.Render("Files:"))
		for _, f := range plan.Files {
			lines = append(lines, fmt.Sprintf("  %s (mode %04o)", ui.SanitizeUntrusted(f.Path), f.Mode))
			for _, contentLine := range strings.Split(strings.TrimRight(f.Content, "\n"), "\n") {
				lines = append(lines, "    "+ui.Theme.MutedStyle.Render(contentLine))
			}
		}
	}

	if len(plan.Commands) > 0 {
		lines = append(lines, "")
		lines = append(lines, ui.Theme.BoldStyle.Render("Commands:"))
		for _, argv := range plan.Commands {
			lines = append(lines, "  $ "+ui.Theme.InfoStyle.Render(strings.Join(argv, " ")))
		}
	}
	fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared Helpers
// ─────────────────────────────────────────────────────────────────────────────

func expandACMELogPath(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "off") || strings.EqualFold(trimmed, "none") || strings.EqualFold(trimmed, "/dev/null") {
		return trimmed
	}
	trailingSep := ""
	if strings.HasSuffix(trimmed, "/") {
		trailingSep = "/"
	} else if strings.HasSuffix(trimmed, `\`) {
		trailingSep = `\`
	}
	expanded := expandTildePath(trimmed)
	if trailingSep != "" && !strings.HasSuffix(expanded, "/") && !strings.HasSuffix(expanded, `\`) {
		expanded += trailingSep
	}
	return expanded
}

func applyCLIAuditLogOverrides(cfg *acme.Config) error {
	if cfg == nil {
		return nil
	}
	if strings.TrimSpace(acmeFlagLogFormat) != "" {
		f, err := acme.ParseAuditLogFormat(acmeFlagLogFormat)
		if err != nil {
			return err
		}
		cfg.Defaults.LogFormat = string(f)
	} else if strings.TrimSpace(cfg.Defaults.LogFormat) != "" {
		if _, err := acme.ParseAuditLogFormat(cfg.Defaults.LogFormat); err != nil {
			return err
		}
	}

	if acmeFlagNoLog {
		cfg.Defaults.LogFile = "off"
		return nil
	}
	if strings.TrimSpace(acmeFlagLogFile) != "" {
		cfg.Defaults.LogFile = expandACMELogPath(acmeFlagLogFile)
	} else if strings.TrimSpace(cfg.Defaults.LogFile) != "" {
		cfg.Defaults.LogFile = expandACMELogPath(cfg.Defaults.LogFile)
	}
	return nil
}

func openCLIAuditLog(cfgLogFile, cfgLogFormat, stateDir string) (*acme.AuditLogger, error) {
	fmtStr := strings.TrimSpace(cfgLogFormat)
	if strings.TrimSpace(acmeFlagLogFormat) != "" {
		fmtStr = strings.TrimSpace(acmeFlagLogFormat)
	}
	format, err := acme.ParseAuditLogFormat(fmtStr)
	if err != nil {
		return nil, err
	}
	if acmeFlagNoLog {
		return acme.OpenAuditLogger("", format)
	}
	rawLog := cfgLogFile
	if strings.TrimSpace(acmeFlagLogFile) != "" {
		rawLog = acmeFlagLogFile
	}
	rawLog = expandACMELogPath(rawLog)
	path, disabled := acme.ResolveAuditLogPath(rawLog, stateDir)
	if disabled {
		return acme.OpenAuditLogger("", format)
	}
	return acme.OpenAuditLogger(path, format)
}

func acmeResolveStateDir(cfgStateDir string) string {
	if s := strings.TrimSpace(acmeFlagStateDir); s != "" {
		return filepath.Clean(expandTildePath(s))
	}
	if s := strings.TrimSpace(cfgStateDir); s != "" {
		return filepath.Clean(expandTildePath(s))
	}
	return acme.DefaultStateDir()
}

func findDefaultACMEConfigPath() string {
	if envCfg := strings.TrimSpace(os.Getenv("PEEP_ACME_CONFIG")); envCfg != "" {
		return expandTildePath(envCfg)
	}
	stateDir := acmeResolveStateDir("")
	candidates := []string{
		"./acme.yaml",
		"./acme.yml",
		"./acme.json",
		filepath.Join(stateDir, "acme.yaml"),
		filepath.Join(stateDir, "acme.yml"),
		filepath.Join(stateDir, "acme.json"),
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

var errNoDefaultACMEConfig = errors.New("no default ACME config file found")

func tryLoadDefaultACMEConfig() (*acme.Config, string, error) {
	p := findDefaultACMEConfigPath()
	if p == "" {
		return nil, "", errNoDefaultACMEConfig
	}
	cfg, err := acme.LoadConfig(p)
	if err != nil {
		return nil, p, err
	}
	if s := strings.TrimSpace(acmeFlagStateDir); s != "" {
		cfg.StateDir = filepath.Clean(expandTildePath(s))
	}
	return cfg, p, nil
}

func tryLoadDefaultACMEConfigRaw() (*acme.Config, string, error) {
	p := findDefaultACMEConfigPath()
	if p == "" {
		return nil, "", errNoDefaultACMEConfig
	}
	cfg, err := acme.LoadConfigRaw(p)
	if err != nil {
		return nil, p, err
	}
	if s := strings.TrimSpace(acmeFlagStateDir); s != "" {
		cfg.StateDir = filepath.Clean(expandTildePath(s))
	}
	return cfg, p, nil
}

func loadACMEConfigRequired() (*acme.Config, string, error) {
	if raw := strings.TrimSpace(acmeFlagConfig); raw != "" {
		expanded := expandTildePath(raw)
		cfg, err := acme.LoadConfig(expanded)
		if err != nil {
			return nil, expanded, err
		}
		if s := strings.TrimSpace(acmeFlagStateDir); s != "" {
			cfg.StateDir = filepath.Clean(expandTildePath(s))
		}
		return cfg, expanded, nil
	}
	cfg, p, err := tryLoadDefaultACMEConfig()
	if err != nil {
		if errors.Is(err, errNoDefaultACMEConfig) {
			return nil, "", fmt.Errorf("no ACME config file specified or found (pass -c ./acme.yaml or generate one with `peep acme init`)")
		}
		return nil, p, err
	}
	return cfg, p, nil
}

func loadACMEConfigRawRequired() (*acme.Config, string, error) {
	if raw := strings.TrimSpace(acmeFlagConfig); raw != "" {
		expanded := expandTildePath(raw)
		cfg, err := acme.LoadConfigRaw(expanded)
		if err != nil {
			return nil, expanded, err
		}
		if s := strings.TrimSpace(acmeFlagStateDir); s != "" {
			cfg.StateDir = filepath.Clean(expandTildePath(s))
		}
		return cfg, expanded, nil
	}
	cfg, p, err := tryLoadDefaultACMEConfigRaw()
	if err != nil {
		if errors.Is(err, errNoDefaultACMEConfig) {
			return nil, "", fmt.Errorf("no ACME config file specified or found (pass -c ./acme.yaml or generate one with `peep acme init`)")
		}
		return nil, p, err
	}
	return cfg, p, nil
}

func allPipelineOK(results []acme.PipelineResult) bool {
	for _, r := range results {
		if r.RolledBack || r.Action == "failed" || r.Action == "rolled_back" || r.Error != "" {
			return false
		}
	}
	return true
}

func pipelineExitError(results []acme.PipelineResult, distinguishOperational bool) error {
	var hasRollbackOrVerifyFail bool
	var hasOperationalFail bool
	var firstErr string

	for _, r := range results {
		if r.RolledBack || r.Action == "rolled_back" {
			hasRollbackOrVerifyFail = true
			if firstErr == "" {
				firstErr = r.Error
			}
			continue
		}
		if r.Action == "failed" || r.Error != "" {
			if firstErr == "" {
				firstErr = r.Error
			}
			stageFailedVerifyOrAudit := false
			for _, st := range r.Stages {
				if st.Status == "failed" && (st.Name == "live_verify" || st.Name == "pre_audit" || st.Name == "reload_hook") {
					stageFailedVerifyOrAudit = true
					break
				}
			}
			if stageFailedVerifyOrAudit || !distinguishOperational {
				hasRollbackOrVerifyFail = true
			} else {
				hasOperationalFail = true
			}
		}
	}

	if hasRollbackOrVerifyFail {
		if firstErr == "" {
			firstErr = "one or more ACME renewals failed or rolled back"
		}
		return newThresholdExitError(firstErr)
	}
	if hasOperationalFail {
		if firstErr == "" {
			firstErr = "one or more ACME operations failed"
		}
		return newSilentExitError(firstErr)
	}
	return nil
}

func formatX509SerialUpper(cert *x509.Certificate) string {
	if cert == nil || cert.SerialNumber == nil {
		return ""
	}
	return fmt.Sprintf("%X", cert.SerialNumber)
}

func acmeCryptoRandDuration(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 0
	}
	n := binary.BigEndian.Uint64(raw[:])
	return time.Duration(n % uint64(max))
}

func acmeFirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func acmeOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func acmePadTruncate(s string, width int) string {
	runes := []rune(s)
	if len(runes) > width {
		if width <= 3 {
			return string(runes[:width])
		}
		return string(runes[:width-3]) + "..."
	}
	if len(runes) < width {
		return s + strings.Repeat(" ", width-len(runes))
	}
	return s
}
