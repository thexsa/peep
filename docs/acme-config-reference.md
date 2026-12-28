# `peep acme` Configuration, Secret URI & Schema Reference (Beta)

> [!NOTE]
> **Beta Feature:** `peep acme` is currently in **Beta**; configuration fields and defaults may evolve based on feedback. Validate configurations with `peep acme test`, test issuance against `--staging`, and preview renewals and schedules with `--dry-run` before production cutover. Please share feedback or report bugs via [GitHub Issues](https://github.com/thexsa/peep/issues).

Complete schema reference for `acme.yaml` / `acme.json` (`version: 1`), `vault://` / `env://` / `file://` secret resolution, HashiCorp Vault auth precedence, environment variables, exit codes, and file permissions.

---

## Table of Contents

- [Config Auto-Discovery & Format Detection](#config-auto-discovery--format-detection)
- [Complete Annotated YAML Skeleton](#complete-annotated-yaml-skeleton)
- [Complete Matching JSON Skeleton](#complete-matching-json-skeleton)
- [Built-In CA Presets & `init` Presets](#built-in-ca-presets--init-presets)
- [Duration & Renewal Window Syntax](#duration--renewal-window-syntax)
- [Secret URI Specification (`vault://`, `env://`, `file://`)](#secret-uri-specification-vault-env-file)
- [HashiCorp Vault Auth Precedence](#hashicorp-vault-auth-precedence)
- [Environment Variables Reference](#environment-variables-reference)
- [Exit Codes Reference](#exit-codes-reference)
- [On-Disk State Layout & File Permissions](#on-disk-state-layout--file-permissions)

---

## Config Auto-Discovery & Format Detection

Pass `-c` / `--config <path>` explicitly, or let `peep acme` auto-discover the first existing file in this order:
1. `$PEEP_ACME_CONFIG`
2. `./acme.yaml`, `./acme.yml`, `./acme.json`
3. `<state_dir>/acme.yaml`, `<state_dir>/acme.yml`, `<state_dir>/acme.json`

Format is detected by extension (`.json` vs `.yaml`/`.yml`) or by peeking at the first non-whitespace byte (`{` parses as JSON; otherwise YAML). Maximum config file size is 10 MiB.

---

## Complete Annotated YAML Skeleton

Every valid key across `Config`, `CAConfig`, `VaultSettings`, `DNSConfig`, `CertDefaults`, `ManagedCert`, and `DeployConfig` is shown below. Only `version`, `ca` (`preset` or `directory`), and `certificates` (`name` + `domains`) are strictly required; omit unused sections or provider-specific DNS keys in production configs.

```yaml
# Root Config (version: 1 required)
version: 1

# Optional: override OS-default state directory (default: $PEEP_ACME_DIR,
# /etc/peep/acme when root on Unix, ~/.config/peep/acme for non-root Unix,
# or %LOCALAPPDATA%\peep\acme on Windows)
state_dir: /etc/peep/acme

# ---------------------------------------------------------------------------
# CAConfig: ACME Certificate Authority endpoint, account & trust settings
# ---------------------------------------------------------------------------
ca:
  preset: letsencrypt                     # letsencrypt | letsencrypt-staging | staging | zerossl | google | google-staging | buypass
  directory: https://vault.corp.example.com:8200/v1/pki_int/acme/directory # Takes precedence over preset when set
  email: pki-ops@example.com              # Account contact email (mailto: added automatically)
  ca_bundle: /etc/pki/corp-root-ca.pem    # Custom PEM/DER root CA bundle appended to system roots
  eab_kid: vault://secret/data/acme/eab#kid   # Optional External Account Binding Key ID (vault://, env://, file://)
  eab_hmac: vault://secret/data/acme/eab#hmac # Optional EAB HMAC key (base64/base64url; vault://, env://, file://)
  preferred_chain: "ISRG Root X1"         # Optional preferred issuing/root CN for RFC 8555 alternate chains
  allow_insecure_acme: false              # Allow plain http:// directory URL (local dev/testing ONLY)

# ---------------------------------------------------------------------------
# VaultSettings: In-memory HashiCorp Vault auth for vault:// secret refs
# ---------------------------------------------------------------------------
vault:
  addr: https://vault.corp.example.com:8200 # Fallback: $VAULT_ADDR
  auth: approle                           # auto | approle | token | kubernetes
  namespace: platform/prod                # Optional Vault Enterprise namespace (fallback: $VAULT_NAMESPACE)
  ca_bundle: /etc/pki/corp-root-ca.pem    # Custom Vault TLS CA bundle (fallback: $VAULT_CACERT)
  role_id: env://VAULT_ROLE_ID            # AppRole role_id (env://, file://, or literal; fallback: PEEP_VAULT_ROLE_ID / VAULT_ROLE_ID)
  secret_id: env://VAULT_SECRET_ID        # AppRole secret_id (env://, file://, or literal; fallback: PEEP_VAULT_SECRET_ID / VAULT_SECRET_ID)
  approle_mount: approle                  # AppRole auth mount path (default: approle)
  token: env://VAULT_TOKEN                # Static token (env://, file://, or literal; fallback: $VAULT_TOKEN)
  token_file: /run/secrets/vault-token    # Token file path (default fallback: ~/.vault-token)
  k8s_role: peep-acme-k8s                 # Kubernetes auth role (fallback: $PEEP_VAULT_K8S_ROLE)
  k8s_mount: kubernetes                   # Kubernetes auth mount path (default: kubernetes)
  k8s_jwt_path: /var/run/secrets/kubernetes.io/serviceaccount/token # Projected SA JWT path
  follow_standby_redirects: false         # Opt-in for cross-origin Vault HA standby 307/308 HTTPS redirects (non-307/308 & https->http downgrades always blocked)
  insecure_skip_verify: false             # Skip Vault TLS verification (NOT recommended in production)

# ---------------------------------------------------------------------------
# DNSConfig: Global DNS-01 provider settings (overridable per certificate)
# ---------------------------------------------------------------------------
dns:
  provider: rfc2136                       # infoblox | rfc2136 | msdns | cloudflare | route53 | digitalocean | gcloud | hook | manual
  host: infoblox-grid.corp.example.com    # DNS server / Infoblox GM / AD DC hostname or URL
  port: 53                                # Optional port override (53 for rfc2136; 5986/5985 for msdns winrm; 443 for infoblox)
  zone: corp.example.com                  # Authoritative DNS zone (auto-discovered via SOA/API when omitted)
  view: internal                          # Infoblox DNS view (default: default)
  api_version: v2.12                      # Infoblox WAPI version (default: v2.12)
  username: vault://secret/data/dns/creds#username # Infoblox WAPI or MSDNS WinRM username
  password: vault://secret/data/dns/creds#password # Infoblox WAPI or MSDNS WinRM password
  api_token: env://CLOUDFLARE_API_TOKEN   # Cloudflare or DigitalOcean API token
  tsig_key_name: peep-acme-tsig.          # RFC 8945 TSIG key name (rfc2136 / msdns rfc2136)
  tsig_secret: vault://secret/data/dns/infoblox#tsig_secret # Base64 TSIG shared secret
  tsig_algorithm: hmac-sha256             # hmac-sha256 (default) | hmac-sha512 | hmac-sha1 | hmac-md5
  aws_access_key_id: env://AWS_ACCESS_KEY_ID         # AWS Route 53 access key ID
  aws_secret_access_key: env://AWS_SECRET_ACCESS_KEY # AWS Route 53 secret access key
  aws_session_token: env://AWS_SESSION_TOKEN         # Optional AWS STS session token
  aws_region: us-east-1                   # AWS SigV4 region (default: us-east-1)
  hosted_zone_id: Z0123456789ABCDEFGH     # Optional AWS Route 53 hosted zone ID (skips ListHostedZonesByName)
  gcp_project: my-prod-project-123        # Google Cloud DNS project ID (fallback: SA JSON project_id / env)
  gcp_service_account_json: vault://secret/data/gcp/sa#json # Inline JSON or file path to GCP service account key
  hook_command: /usr/local/bin/dns-hook.sh # External executable for provider: hook (no shell interpolation)
  msdns_mode: auto                        # auto | powershell | winrm | rfc2136 (provider: msdns)
  use_https: true                         # WinRM HTTPS transport (port 5986; port 5985 HTTP also requires allow_insecure_http: true)
  allow_insecure_http: false              # Opt-in for cleartext WinRM HTTP on port 5985 (local testing ONLY)
  insecure_skip_verify: false             # Skip TLS verification for WAPI/WinRM/cloud HTTPS endpoints
  ca_bundle: /etc/pki/corp-root-ca.pem    # Custom CA bundle for DNS provider HTTPS endpoints
  cname_alias: app.acme-auth.corp.example.com # Explicit CNAME delegation target FQDN
  resolvers:                              # Custom DNS resolvers for propagation polling & CNAME/SOA lookup
    - infoblox-grid.corp.example.com:53
  propagation_timeout: 2m                 # Max wait for TXT propagation (default: 2m)
  polling_interval: 5s                    # Interval between TXT propagation polls (default: 5s)
  skip_propagation_check: false           # Skip local TXT propagation wait before calling ACME Accept
  ttl: 60                                 # Challenge TXT record TTL in seconds (default: 60; >= 60 for CF, >= 30 for DO)

# ---------------------------------------------------------------------------
# CertDefaults: Global certificate lifecycle, verification & webhook defaults
# ---------------------------------------------------------------------------
defaults:
  key_alg: ecdsa-p256                     # ecdsa-p256 (default) | ecdsa-p384 | rsa-2048 | rsa-4096
  renew_before: 33%                       # Percentage (1%-99%, default 33%) or duration (e.g. 30d, 2w, 720h)
  keep_backups: 5                         # Archived generations retained per certificate (default: 5)
  rollback_on_fail: true                  # Automatic rollback on Stage 4/5/6 failure (default: true)
  verify_retries: 3                       # Stage 6 live TLS probe attempts (default: 3)
  verify_delay: 2s                        # Delay between Stage 6 retries (default: 2s)
  webhook_url: https://alerts.corp.example.com/hooks/peep-acme # Optional JSON lifecycle webhook URL
  webhook_headers:                        # Optional HTTP headers (values support vault://, env://, file://)
    Authorization: vault://secret/data/webhooks/alerts#bearer_header
  hook_timeout: 60s                       # Max execution time for post_hook (default: 60s)
  log_file: /opt/peep-acme/logs/peep_acme.log # ACME-only audit log file or dir (default: <state_dir>/peep_acme.log; "off", "none", or "/dev/null" disables)
  log_format: text                        # text (single-line logfmt, default) | json (single-line JSONL for SIEM)

# ---------------------------------------------------------------------------
# ManagedCert: Per-certificate definitions
# ---------------------------------------------------------------------------
certificates:
  - name: app.corp.example.com            # Required; filesystem-safe ^[a-zA-Z0-9._-]+$ (max 128 chars, no "..")
    domains:                              # Required; DNS hostnames, wildcards (*.example.com), or IPs
      - app.corp.example.com
      - '*.app.corp.example.com'
    challenge: dns-01                     # http-01 (default) | webroot | tls-alpn-01 | dns-01 (required for wildcards)
    http_addr: ":80"                      # Listen address for standalone http-01 (default: :80)
    webroot: /var/www/html                # Document root for challenge: webroot (required when challenge is webroot)
    alpn_addr: ":443"                     # Listen address for standalone tls-alpn-01 (default: :443)
    dns:                                  # Optional per-cert DNSConfig override (merged onto global dns)
      cname_alias: app.acme-auth.corp.example.com
    key_alg: ecdsa-p256                   # Optional per-cert override of defaults.key_alg
    reuse_key: false                      # Reuse live private key on renewal (for DANE TLSA / pinning)
    renew_before: 14d                     # Optional per-cert override of defaults.renew_before
    preferred_chain: "ISRG Root X1"       # Optional per-cert override of ca.preferred_chain
    deploy:                               # DeployConfig: atomic target file outputs
      cert_path: /etc/ssl/peep/app.crt             # Leaf cert PEM (mode 0644)
      chain_path: /etc/ssl/peep/app.chain.pem      # Intermediate chain PEM (mode 0644)
      fullchain_path: /etc/ssl/peep/app.fullchain.pem # Leaf + intermediates PEM (mode 0644)
      key_path: /etc/ssl/peep/app.key              # Private key PKCS#8 PEM (mode 0600)
      combined_path: /etc/ssl/peep/app.haproxy.pem # HAProxy fullchain + key PEM (mode 0600)
      p12_path: /etc/ssl/peep/app.p12              # PKCS#12 (.p12/.pfx) bundle (mode 0600)
      p12_password: vault://secret/data/p12/app#password # Optional PKCS#12 password (vault://, env://, file://)
      p12_legacy: false                            # true = Legacy 3DES/RC2 PKCS#12 (older IIS/Java/F5)
    post_hook: "nginx -t && systemctl reload nginx" # Reload command (receives PEEP_* env vars)
    verify_target: 127.0.0.1:443          # Live endpoint host:port to verify exact new leaf serial
    verify_sni: app.corp.example.com      # Optional SNI override (defaults to first non-wildcard domain)
    verify_proto: tls                     # tls | smtp | rdp | ldap | ftp | pop3 | imap | mssql | mysql | postgres | xmpp
    verify_ca_bundle: /etc/pki/corp-root-ca.pem # Optional per-cert trust bundle override (defaults to ca.ca_bundle)
    rollback_on_fail: true                # Optional per-cert override of defaults.rollback_on_fail
```

---

## Complete Matching JSON Skeleton

`peep acme` accepts strict JSON (`.json`) with identical field names and semantics:

```json
{
  "version": 1,
  "state_dir": "/etc/peep/acme",
  "ca": {
    "preset": "letsencrypt",
    "directory": "https://vault.corp.example.com:8200/v1/pki_int/acme/directory",
    "email": "pki-ops@example.com",
    "ca_bundle": "/etc/pki/corp-root-ca.pem",
    "eab_kid": "vault://secret/data/acme/eab#kid",
    "eab_hmac": "vault://secret/data/acme/eab#hmac",
    "preferred_chain": "ISRG Root X1",
    "allow_insecure_acme": false
  },
  "vault": {
    "addr": "https://vault.corp.example.com:8200",
    "auth": "approle",
    "namespace": "platform/prod",
    "ca_bundle": "/etc/pki/corp-root-ca.pem",
    "role_id": "env://VAULT_ROLE_ID",
    "secret_id": "env://VAULT_SECRET_ID",
    "approle_mount": "approle",
    "token": "env://VAULT_TOKEN",
    "token_file": "/run/secrets/vault-token",
    "k8s_role": "peep-acme-k8s",
    "k8s_mount": "kubernetes",
    "k8s_jwt_path": "/var/run/secrets/kubernetes.io/serviceaccount/token",
    "follow_standby_redirects": false,
    "insecure_skip_verify": false
  },
  "dns": {
    "provider": "rfc2136",
    "host": "infoblox-grid.corp.example.com",
    "port": 53,
    "zone": "corp.example.com",
    "view": "internal",
    "api_version": "v2.12",
    "username": "vault://secret/data/dns/creds#username",
    "password": "vault://secret/data/dns/creds#password",
    "api_token": "env://CLOUDFLARE_API_TOKEN",
    "tsig_key_name": "peep-acme-tsig.",
    "tsig_secret": "vault://secret/data/dns/infoblox#tsig_secret",
    "tsig_algorithm": "hmac-sha256",
    "aws_access_key_id": "env://AWS_ACCESS_KEY_ID",
    "aws_secret_access_key": "env://AWS_SECRET_ACCESS_KEY",
    "aws_session_token": "env://AWS_SESSION_TOKEN",
    "aws_region": "us-east-1",
    "hosted_zone_id": "Z0123456789ABCDEFGH",
    "gcp_project": "my-prod-project-123",
    "gcp_service_account_json": "vault://secret/data/gcp/sa#json",
    "hook_command": "/usr/local/bin/dns-hook.sh",
    "msdns_mode": "auto",
    "use_https": true,
    "allow_insecure_http": false,
    "insecure_skip_verify": false,
    "ca_bundle": "/etc/pki/corp-root-ca.pem",
    "cname_alias": "app.acme-auth.corp.example.com",
    "resolvers": [
      "infoblox-grid.corp.example.com:53"
    ],
    "propagation_timeout": "2m",
    "polling_interval": "5s",
    "skip_propagation_check": false,
    "ttl": 60
  },
  "defaults": {
    "key_alg": "ecdsa-p256",
    "renew_before": "33%",
    "keep_backups": 5,
    "rollback_on_fail": true,
    "verify_retries": 3,
    "verify_delay": "2s",
    "webhook_url": "https://alerts.corp.example.com/hooks/peep-acme",
    "webhook_headers": {
      "Authorization": "vault://secret/data/webhooks/alerts#bearer_header"
    },
    "hook_timeout": "60s",
    "log_file": "/opt/peep-acme/logs/peep_acme.log",
    "log_format": "text"
  },
  "certificates": [
    {
      "name": "app.corp.example.com",
      "domains": [
        "app.corp.example.com",
        "*.app.corp.example.com"
      ],
      "challenge": "dns-01",
      "http_addr": ":80",
      "webroot": "/var/www/html",
      "alpn_addr": ":443",
      "dns": {
        "cname_alias": "app.acme-auth.corp.example.com"
      },
      "key_alg": "ecdsa-p256",
      "reuse_key": false,
      "renew_before": "14d",
      "preferred_chain": "ISRG Root X1",
      "deploy": {
        "cert_path": "/etc/ssl/peep/app.crt",
        "chain_path": "/etc/ssl/peep/app.chain.pem",
        "fullchain_path": "/etc/ssl/peep/app.fullchain.pem",
        "key_path": "/etc/ssl/peep/app.key",
        "combined_path": "/etc/ssl/peep/app.haproxy.pem",
        "p12_path": "/etc/ssl/peep/app.p12",
        "p12_password": "vault://secret/data/p12/app#password",
        "p12_legacy": false
      },
      "post_hook": "nginx -t && systemctl reload nginx",
      "verify_target": "127.0.0.1:443",
      "verify_sni": "app.corp.example.com",
      "verify_proto": "tls",
      "verify_ca_bundle": "/etc/pki/corp-root-ca.pem",
      "rollback_on_fail": true
    }
  ]
}
```

---

## Built-In CA Presets & `init` Presets

### `ca.preset` Values (`--ca`)

| `ca.preset` | ACME v2 Directory URL | EAB Required |
|-------------|-----------------------|--------------|
| `letsencrypt` | `https://acme-v02.api.letsencrypt.org/directory` | No |
| `letsencrypt-staging` _(alias: `staging`)_ | `https://acme-staging-v02.api.letsencrypt.org/directory` | No |
| `zerossl` | `https://acme.zerossl.com/v2/DV90` | Yes (`eab_kid`, `eab_hmac`) |
| `google` | `https://dv.acme-v02.api.pki.goog/directory` | Yes (`eab_kid`, `eab_hmac`) |
| `google-staging` | `https://dv.acme-v02.test-api.pki.goog/directory` | Yes (`eab_kid`, `eab_hmac`) |
| `buypass` | `https://api.buypass.com/acme/directory` | No |

### `peep acme init --preset` Values

| Preset Name | Target Architecture |
|-------------|---------------------|
| `vault-infoblox-tsig` | HashiCorp Vault PKI ACME + Vault AppRole + Infoblox RFC 2136 TSIG |
| `vault-infoblox-wapi` | HashiCorp Vault PKI ACME + Vault AppRole + Infoblox WAPI REST |
| `vault-msdns` | HashiCorp Vault PKI ACME + Microsoft Active Directory DNS (`msdns_mode: auto`) |
| `letsencrypt-http01` | Let's Encrypt production with HTTP-01 standalone (or webroot) |
| `letsencrypt-cloudflare` | Let's Encrypt production with Cloudflare DNS-01 (wildcard-ready) |
| `letsencrypt-route53` | Let's Encrypt production with AWS Route 53 DNS-01 (wildcard-ready) |

---

## Duration & Renewal Window Syntax

Duration fields (`renew_before`, `propagation_timeout`, `polling_interval`, `verify_delay`, `hook_timeout`, `--interval`, `--jitter`) accept standard Go durations (`5s`, `2m`, `12h`, `720h`) plus day (`d`) and week (`w`) suffixes (`30d`, `2w`, `0.5d`).

`renew_before` also accepts a lifetime percentage (`1%`–`99%`, default `33%`):
- On a 90-day cert, `33%` triggers renewal at ~29.7 days remaining.
- On a short-lived 72-hour Vault PKI cert, `33%` automatically adapts to ~24 hours remaining without manual tuning.
- When RFC 9773 ARI is advertised by the CA, an active ARI `suggestedWindow` always supersedes `renew_before` for earlier rotation.

---

## Secret URI Specification (`vault://`, `env://`, `file://`)

All credential fields (`ca.eab_kid`, `ca.eab_hmac`, `dns.username`, `dns.password`, `dns.api_token`, `dns.tsig_secret`, `dns.aws_access_key_id`, `dns.aws_secret_access_key`, `dns.aws_session_token`, `dns.gcp_service_account_json`, `deploy.p12_password`, and `defaults.webhook_headers` values) accept secret reference URIs resolved strictly in memory and zeroed after use:

| Scheme | Syntax | Behavior & Notes |
|--------|--------|------------------|
| **`vault://`** | `vault://<mount>/<path>#<field>` | Reads field `<field>` from HashiCorp Vault `/v1/<mount>/<path>`. Supports **KV v2 explicit** (`vault://secret/data/dns/infoblox#tsig_secret`), **KV v2 shorthand** (`vault://secret/dns/infoblox#tsig_secret` — automatically retries `/v1/secret/data/dns/infoblox` on HTTP 404), and **KV v1** (`vault://kv1/dns/infoblox#tsig_secret`). Scalar values (string, JSON number, bool) are supported. On HTTP 403 with dynamic `approle`/`kubernetes` auth, `peep` automatically re-authenticates once and retries. |
| **`env://`** | `env://VAR_NAME` | Reads environment variable `VAR_NAME`. Fails closed if unset or empty. |
| **`file://`** | `file:///absolute/path` or `file://~/path` | Reads bounded secret file (64 KiB cap) and trims trailing `\r\n`. Supports Windows drive paths (`file:///C:/ProgramData/peep/secret.txt`). |
| **Plain literal** | `raw-value` | Accepted for non-secret values or local tests; redacted to `[REDACTED]` in diagnostic helpers. Avoid storing literals in version-controlled configs. |

> **Vault auth credential safeguard:** `vault.role_id`, `vault.secret_id`, and `vault.token` support `env://`, `file://`, or plain values, but explicitly reject `vault://` to prevent recursive authentication loops.

---

## HashiCorp Vault Auth Precedence

When `vault.auth` is explicitly set to `approle`, `kubernetes`, or `token`, that method is used directly.

When `vault.auth` is omitted or set to `auto`, `peep` selects the first matching credential source in this exact precedence order:

1. **Explicit `vault.token`** in config -> `token`
2. **Explicit `vault.role_id` or `vault.secret_id`** in config -> `approle`
3. **Explicit `vault.k8s_role`** in config -> `kubernetes`
4. **Explicit `vault.token_file`** in config -> `token`
5. **AppRole environment variables** (`PEEP_VAULT_ROLE_ID` or `VAULT_ROLE_ID` **and** `PEEP_VAULT_SECRET_ID` or `VAULT_SECRET_ID`) -> `approle`
6. **Kubernetes role environment variable** (`PEEP_VAULT_K8S_ROLE`) **and** readable JWT file (`vault.k8s_jwt_path` or `/var/run/secrets/kubernetes.io/serviceaccount/token`) -> `kubernetes`
7. **`VAULT_TOKEN`** environment variable -> `token`
8. **`~/.vault-token`** file (if present) -> `token`

Dynamic `approle` and `kubernetes` tokens are cached in memory with a safety margin (`10%` of lease duration, capped at `30s`) and zeroed on `Resolver.Close()` / process exit.

**Vault HA standby redirects (`vault.follow_standby_redirects`):** By default (`false`), the Vault HTTP client blocks cross-origin HTTP redirects (same-origin redirects up to 3 hops are permitted) so `X-Vault-Token` and `X-Vault-Namespace` headers or AppRole/Kubernetes auth request bodies can never be forwarded to another host unexpectedly. Set `vault.follow_standby_redirects: true` only when pointing `vault.addr` at HashiCorp Vault HA standby nodes that return cross-origin HTTPS `307`/`308` redirects to the active node; non-307/308 cross-origin redirects and `https://` -> `http://` downgrades are always blocked.

> **Custom CA bundle note:** `vault.ca_bundle` and `dns.ca_bundle` append the configured PEM root certificate(s) to the host OS system root pool rather than replacing it (`ca.ca_bundle` also falls back to a single DER certificate; unlike `VAULT_CACERT` in the Vault CLI or `--ca-bundle` in `peep` diagnostics, which pin exclusively).

---

## Environment Variables Reference

### Config, State & General

| Variable | Purpose |
|----------|---------|
| `PEEP_ACME_CONFIG` | Default ACME config path when `-c` / `--config` is omitted |
| `PEEP_ACME_DIR` | Override ACME state directory (`state_dir`) |
| `PEEP_ACME_LOG_FILE` | Override ACME-only audit log file or directory when `--log-file` and `defaults.log_file` are unset (directories auto-append `peep_acme.log`; `off`, `none`, or `/dev/null` disables) |
| `SSL_CERT_FILE` | Path to a PEM CA certificate bundle honored consistently across all operating systems when `ca_bundle` / `--ca-bundle` is unset |
| `SSL_CERT_DIR` | OS path-list-separated directory (or directories) of CA certificates honored consistently across all operating systems when `ca_bundle` / `--ca-bundle` is unset |
| `XDG_CONFIG_HOME` | Base directory for default non-root Unix state dir (`$XDG_CONFIG_HOME/peep/acme`) |
| `LOCALAPPDATA` / `ProgramData` | Base directory for default Windows state dir |
| `PEEP_NO_UPDATE_CHECK` | Set to `1` to disable interactive GitHub update checks (`peep gen` and `peep acme` always skip update checks automatically) |

### HashiCorp Vault Authentication & Transport

| Variable | Fallback For |
|----------|--------------|
| `VAULT_ADDR` | `vault.addr` |
| `VAULT_NAMESPACE` | `vault.namespace` |
| `VAULT_CACERT` | `vault.ca_bundle` |
| `PEEP_VAULT_ROLE_ID`, `VAULT_ROLE_ID` | `vault.role_id` (`PEEP_` checked first) |
| `PEEP_VAULT_SECRET_ID`, `VAULT_SECRET_ID` | `vault.secret_id` (`PEEP_` checked first) |
| `PEEP_VAULT_K8S_ROLE` | `vault.k8s_role` |
| `VAULT_TOKEN` | `vault.token` |

### DNS-01 Provider Credential Fallbacks (Used When Config Field Is Omitted)

| Provider | Environment Variables (Checked in Order) | Config Field Equivalent |
|----------|------------------------------------------|-------------------------|
| `infoblox` | `PEEP_DNS_INFOBLOX_USERNAME`, `INFOBLOX_USERNAME` | `dns.username` |
| `infoblox` | `PEEP_DNS_INFOBLOX_PASSWORD`, `INFOBLOX_PASSWORD` | `dns.password` |
| `rfc2136` | `PEEP_DNS_TSIG_KEY_NAME`, `RFC2136_TSIG_KEY` | `dns.tsig_key_name` |
| `rfc2136` | `PEEP_DNS_TSIG_SECRET`, `RFC2136_TSIG_SECRET` | `dns.tsig_secret` |
| `rfc2136` | `PEEP_DNS_TSIG_ALGORITHM`, `RFC2136_TSIG_ALGORITHM` | `dns.tsig_algorithm` |
| `msdns` (WinRM) | `PEEP_DNS_MSDNS_USERNAME` | `dns.username` |
| `msdns` (WinRM) | `PEEP_DNS_MSDNS_PASSWORD` | `dns.password` |
| `cloudflare` | `PEEP_DNS_CF_TOKEN`, `CF_DNS_API_TOKEN` _(preset uses `env://CLOUDFLARE_API_TOKEN`)_ | `dns.api_token` |
| `route53` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | `dns.aws_access_key_id`, `dns.aws_secret_access_key`, `dns.aws_session_token` |
| `digitalocean` | `PEEP_DNS_DO_TOKEN`, `DO_AUTH_TOKEN` | `dns.api_token` |
| `gcloud` | `PEEP_DNS_GCP_SA_JSON`, `GOOGLE_APPLICATION_CREDENTIALS` | `dns.gcp_service_account_json` |
| `gcloud` | `PEEP_DNS_GCP_PROJECT`, `GCP_PROJECT` | `dns.gcp_project` |

### Variables Passed Outbound by `peep acme` to Hooks

| Hook Type | Variable | Description |
|-----------|----------|-------------|
| `provider: hook` | `PEEP_DNS_ACTION` | `present` or `cleanup` (also passed as `$1`) |
| `provider: hook` | `PEEP_DNS_FQDN` | Normalized FQDN without trailing dot (also passed as `$2`) |
| `provider: hook` | `PEEP_DNS_VALUE` | Challenge TXT record value (also passed as `$3`) |
| `post_hook` | `PEEP_CERT_NAME` | Managed certificate `name` |
| `post_hook` | `PEEP_CERT_PATH` | Leaf certificate PEM path |
| `post_hook` | `PEEP_CHAIN_PATH` | Intermediate chain PEM path |
| `post_hook` | `PEEP_FULLCHAIN_PATH` | Fullchain PEM path |
| `post_hook` | `PEEP_KEY_PATH` | Private key PEM path |
| `post_hook` | `PEEP_SERIAL` | Uppercase hex serial of the active (or rolled-back) leaf cert |
| `post_hook` | `PEEP_DOMAINS` | Comma-separated list of certificate domains |
| `post_hook` | `PEEP_ACTION` | `issued`, `renewed`, or `rollback` |
| `post_hook` | `PEEP_COMBINED_PATH` | Set when `deploy.combined_path` is configured |
| `post_hook` | `PEEP_P12_PATH` | Set when `deploy.p12_path` is configured |

---

## Exit Codes Reference

| Exit Code | Meaning | Triggered By |
|----------:|---------|--------------|
| **`0`** | Success | All operations, pre-flight checks, issuances/renewals, or status checks succeeded |
| **`1`** | Operational / CLI / Acquisition Error | Invalid flags or config schema, missing files, Vault/ACME/DNS network or challenge solve errors during `issue`, `renew`, or `daemon --run-once`, state lock contention, or revocation errors |
| **`2`** | Verification, Rollback, Pre-Flight, or Health Gate Failure | `peep acme test` check failed; Stage 3 `pre_audit`, Stage 5 `reload_hook`, Stage 6 `live_verify`, or automatic rollback tripped during `issue`, `renew`, or `daemon --run-once`; post-rollback reload or live verification error in `rollback`; `peep acme status` tripped `--fail` (missing/expired/live `[DRIFT]`) or `--min-days <N>` |

Full human-readable or `--json` output is always written to stdout cleanly before exiting with code `2`.

---

## On-Disk State Layout & File Permissions

Atomic state, config, and deployed certificate files use same-directory temp-file creation (`os.CreateTemp`, `O_CREATE|O_EXCL` mode `0600`), `chmod` to target mode (`0600`/`0644`) prior to writing payload bytes, `fsync`, and atomic `rename` (the append-only audit log `peep_acme.log` is opened directly with `O_CREATE|O_WRONLY|O_APPEND` mode `0640`). On Windows, restricted files and directories (`0600`/`0700`/`0640`/`0750`) receive an explicit Owner, `SYSTEM`, and `Administrators`-only NTFS DACL.

```text
<state_dir>/                                  (0700)
├── .peep-acme.lock                           (0600)  Exclusive cross-process state lock
├── acme.yaml                                 (0600)  Persisted imperative config (unless --no-save)
├── peep_acme.log                             (0640)  Default ACME-only audit log (append-only, sanitized ASCII; zero secrets)
├── accounts/
│   └── <ca-host-slug>-<hash>/                (0700)
│       ├── account.key                       (0600)  ECDSA P-256 ACME account key
│       └── account.json                      (0600)  Account URI, email, status (never EAB HMAC)
└── certs/
    └── <cert-name>/                          (0700)
        ├── state.json                        (0600)  Serial, NotBefore/NotAfter, Active/Previous gen, ARI window
        ├── live/                             (0700)
        │   ├── privkey.pem                   (0600)  Active leaf private key (PKCS#8)
        │   ├── cert.pem                      (0644)  Active leaf certificate
        │   ├── chain.pem                     (0644)  Active intermediate chain
        │   └── fullchain.pem                 (0644)  Active wire-order fullchain
        └── archive/                          (0700)
            └── <UTC-timestamp>-<rand>/       (0700)  Immutable archived generations (keep_backups)
```

### Deployed Artifact & Scheduler File Permissions

| Artifact | Permission Mode | Parent Dir Mode |
|----------|-----------------|-----------------|
| `acme.yaml` / `acme.json` (written by `init` / `SaveConfig`) | `0600` | `0700` / `0755` |
| `deploy.key_path` (`privkey.pem`) | `0600` | `0700` |
| `deploy.combined_path` (HAProxy fullchain + key) | `0600` | `0700` |
| `deploy.p12_path` (PKCS#12 `.p12`/`.pfx`) | `0600` | `0700` |
| `deploy.cert_path`, `deploy.chain_path`, `deploy.fullchain_path` | `0644` | `0755` |
| `peep_acme.log` (ACME-only audit log, default `<state_dir>/peep_acme.log`) | `0640` | `0750` |
| `systemd` `.service`/`.timer` units & macOS `launchd` `.plist` | `0644` | `0755` |

---

## See Also

- [Enterprise & Cloud ACME Auto-Rotation Playbook (`peep acme`)](acme-automation.md)
- [Certificate Generation & Offline CSR Playbook (`peep gen`)](certificate-generation.md)
- Online Guides: [peepcli.com/guides/](https://peepcli.com/guides/)
