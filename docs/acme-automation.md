# ACME Auto-Rotation Playbook (`peep acme` — Beta)

> [!NOTE]
> **Beta Feature:** `peep acme` is currently in **Beta**. Before production cutover, validate your configuration with `peep acme test`, test issuance against a non-production CA with `--staging` (or `ca.preset: letsencrypt-staging`), and preview renewals and OS schedules with `--dry-run`. Please share feedback or report bugs via [GitHub Issues](https://github.com/thexsa/peep/issues).

Single-file YAML or JSON ACME automation with in-memory secret resolution, a 7-stage pre-audit and live wire verification pipeline, and automatic rollback on failure.

`peep acme` consolidates multi-script Certbot, temporary `.ini` credential files, and separate reload/verify cron scripts into a single pure-Go binary that automates public and enterprise challenges, audits certificate chains offline before swapping, reloads services, confirms the exact new serial live on the TLS wire, and rolls back automatically if reload or verification fails.

---

## Table of Contents

- [Workflow Comparison: Multi-Script Certbot vs. `peep acme`](#workflow-comparison-multi-script-certbot-vs-peep-acme)
- [The 7-Stage Closed-Loop Pipeline](#the-7-stage-closed-loop-pipeline)
- [Scenario 1 — Quickstart: Let's Encrypt HTTP-01, Webroot & TLS-ALPN-01](#scenario-1--quickstart-lets-encrypt-http-01-webroot--tls-alpn-01)
- [Scenario 2 — Cloud DNS-01 & Public CAs (Wildcards & Pure-Go Providers)](#scenario-2--cloud-dns-01--public-cas-wildcards--pure-go-providers)
- [Scenario 3 — Enterprise PKI: HashiCorp Vault PKI ACME + Infoblox RFC 2136 TSIG](#scenario-3--enterprise-pki-hashicorp-vault-pki-acme--infoblox-rfc-2136-tsig)
- [Scenario 4 — Enterprise PKI: HashiCorp Vault PKI ACME + Infoblox NIOS WAPI REST API](#scenario-4--enterprise-pki-hashicorp-vault-pki-acme--infoblox-nios-wapi-rest-api)
- [Scenario 5 — Enterprise PKI: Microsoft DNS / Active Directory Domain Controllers (`provider: msdns`)](#scenario-5--enterprise-pki-microsoft-dns--active-directory-domain-controllers-provider-msdns)
- [Scenario 6 — Multi-Protocol Closed-Loop Verification & Automatic Rollback](#scenario-6--multi-protocol-closed-loop-verification--automatic-rollback)
- [Scenario 7 — RFC 9773 ARI, OS-Native Schedules, Daemon / Prometheus & Containers](#scenario-7--rfc-9773-ari-os-native-schedules-daemon--prometheus--containers)
- [Scenario 8 — Non-Root Centralized Certificate Hub & ACME Audit Logging (`peep_acme.log`)](#scenario-8--non-root-centralized-certificate-hub--acme-audit-logging-peep_acmelog)

---

## Workflow Comparison: Multi-Script Certbot vs. `peep acme`

Traditional enterprise ACME setups often combine five separate pieces — writing temporary DNS `.ini` files before renewal and relying on `systemctl reload nginx` exit codes without checking the live TLS handshake:

| Aspect | Multi-Script Certbot + Vault + Infoblox Workflow | Single-File `peep acme` |
|--------|--------------------------------------------------|-------------------------|
| **Configuration & Scripts** | 1) `certbot` CLI / `cli.ini` + 2) `vault-fetch.sh` (`--pre-hook`) + 3) temp `/run/infoblox.ini` + 4) `vault-cleanup.sh` (`--post-hook`) + 5) `reload-and-check.sh` | **1 single `acme.yaml` (or `acme.json`) file** generated via `peep acme init --preset ...` |
| **Credential Hygiene** | Temp `.ini` file on disk (can remain on crash/OOM) + Vault CLI / `jq` dependencies | Built-in in-memory `vault://` resolution (AppRole / K8s / Token), bytes zeroed after use, **no secret `.ini` files on disk or secrets in stdout/JSON** |
| **DNS-01 Plugins** | Python `pip` / OS package plugin installs (`certbot-dns-rfc2136`, custom Infoblox/AD scripts) | Pure-Go built-in `cloudflare`, `route53` (SigV4), `digitalocean`, `gcloud`, `rfc2136` (RFC 8945 TSIG), `infoblox` (WAPI), `msdns` (Kerberos PowerShell / WinRM / RFC 2136), `hook`, `manual` |
| **Pre-Swap Verification** | Writes renewed files directly without checking chain order or key match | **Stage 3 Offline Pre-Audit** checks wire order, trust store, SAN coverage, and private-key match before touching live files |
| **Post-Reload Proof** | Relies on reload command exit `0` without probing the running service | **Stage 6 Live Wire Verification** dials `verify_target` (HTTPS, SMTP, Postgres, RDP, etc.) and confirms the **exact new serial** on the wire |
| **Failure Recovery** | Manual detection and recovery if a service fails to load the new cert | **Automatic Rollback** restores previous generation, re-runs `post_hook`, emits webhook alert, exits `2` |
| **Emergency Revocation** | Static 30-day renewal window unless ARI plugin/support is configured | Native **RFC 9773 ARI** triggers immediate early rotation when the CA publishes an advisory window |

---

## The 7-Stage Closed-Loop Pipeline

Every `peep acme issue` and `peep acme renew` run executes seven deterministic stages under an exclusive state lock (`<state_dir>/.peep-acme.lock`):

| Stage | Name | What Happens | On Failure |
|------:|------|--------------|------------|
| 1 | `preflight` | Audits on-disk cert, checks SAN drift, queries RFC 9773 ARI, evaluates `renew_before` (`33%` default) | Skips if valid (or reports `dry_run`) |
| 2 | `acquire` | Registers/reuses ACME account (+ optional EAB), solves `http-01`/`webroot`/`tls-alpn-01`/`dns-01`, finalizes CSR, selects `preferred_chain` | Aborts; live files untouched |
| 3 | `pre_audit` | Stages bundle in temp dir; verifies private-key match, all requested SANs, wire order, intermediates, and trust bundle | Aborts before swap; live files untouched |
| 4 | `swap_deploy` | Pre-builds deploy payloads, archives generation, swaps `live/`, deploys `cert_path`/`fullchain_path`/`key_path`/`combined_path`/`p12_path` (`0600` for secrets) | Rolls back to previous generation |
| 5 | `reload_hook` | Runs `post_hook` with timeout (`hook_timeout`, default `60s`) and `PEEP_*` env vars | **Auto-rollback** + re-runs `post_hook` with `PEEP_ACTION=rollback` |
| 6 | `live_verify` | Probes `verify_target` (with `verify_retries` / `verify_delay`), confirms exact `NewSerial` + clean wire chain | **Auto-rollback** + re-runs `post_hook` with `PEEP_ACTION=rollback` |
| 7 | `commit` / `rollback` | Persists `state.json`, prunes archive backups (`keep_backups: 5`), dispatches optional webhook JSON | Emits rollback webhook, exits `2` |

---

## Scenario 1 — Quickstart: Let's Encrypt HTTP-01, Webroot & TLS-ALPN-01

For a single web server reachable on port 80 or 443, start with Let's Encrypt using HTTP-01 standalone, existing webroot, or TLS-ALPN-01.

> **Tip:** Set `ca.preset: letsencrypt-staging` (or pass `--staging`) while testing to avoid Let's Encrypt production rate limits.

### Everyday Config-Backed Quickstart (`peep acme init` -> `test` -> `issue` -> `status`)

```bash
# 1. Generate a starter Let's Encrypt HTTP-01 config
peep acme init --preset letsencrypt-http01 \
  --domain example.com --domain www.example.com \
  --email ops@example.com \
  --verify-target 127.0.0.1:443 \
  -o ./acme.yaml

# 2. Run non-destructive pre-flight checks (config, CA directory, audit log, dirs, hooks)
peep acme test -c ./acme.yaml

# 3. Issue, reload, and verify the exact new serial live on 127.0.0.1:443
peep acme issue -c ./acme.yaml

# 4. Monitor expiry, ARI status, and live-vs-disk drift (exits 2 on breach/drift)
peep acme status -c ./acme.yaml --live --fail --min-days 30

# 5. Renew due certificates (honors ARI windows and optional --jitter)
peep acme renew -c ./acme.yaml --jitter 30m
```

### HTTP-01 Standalone (Imperative One-Liner)

```bash
peep acme issue example.com www.example.com \
  --email ops@example.com \
  --challenge http-01 --http-addr :80 \
  --deploy-fullchain /etc/ssl/peep/example.com.fullchain.pem \
  --deploy-key /etc/ssl/peep/example.com.key \
  --post-hook "nginx -t && systemctl reload nginx" \
  --verify-target 127.0.0.1:443
```

### Webroot & TLS-ALPN-01 (YAML)

```yaml
version: 1
ca:
  preset: letsencrypt # letsencrypt | letsencrypt-staging | zerossl | google | google-staging | buypass
  email: ops@example.com
certificates:
  # Serve /.well-known/acme-challenge/ from an existing nginx/Apache webroot
  - name: web.example.com
    domains: [web.example.com, www.example.com]
    challenge: webroot
    webroot: /var/www/html
    deploy:
      fullchain_path: /etc/ssl/peep/web.example.com.fullchain.pem
      key_path: /etc/ssl/peep/web.example.com.key
    post_hook: "nginx -t && systemctl reload nginx"
    verify_target: 127.0.0.1:443
    verify_sni: web.example.com

  # Standalone TLS-ALPN-01 (no port 80 required)
  - name: edge.example.com
    domains: [edge.example.com]
    challenge: tls-alpn-01
    alpn_addr: ":443"
    deploy:
      fullchain_path: /etc/ssl/peep/edge.example.com.fullchain.pem
      key_path: /etc/ssl/peep/edge.example.com.key
```

---

## Scenario 2 — Cloud DNS-01 & Public CAs (Wildcards & Pure-Go Providers)

All built-in cloud DNS providers are written in pure Go without adding cloud vendor SDK dependencies. Wildcard domains (`*.example.com`) require `challenge: dns-01`.

### Cloudflare DNS-01 (`letsencrypt-cloudflare`)

Create a scoped Cloudflare API Token with **`Zone:DNS:Edit`** (and **`Zone:Zone:Read`**) permission for your zone(s). The `letsencrypt-cloudflare` preset sets `api_token: env://CLOUDFLARE_API_TOKEN`; if `api_token` is omitted, `peep` falls back to `PEEP_DNS_CF_TOKEN` or `CF_DNS_API_TOKEN`.

```bash
peep acme init --preset letsencrypt-cloudflare \
  --domain example.com --domain '*.example.com' -o ./acme.yaml
```

**YAML (`acme.yaml`):**

```yaml
version: 1
state_dir: /etc/peep/acme
ca:
  preset: letsencrypt
  email: ops@example.com
dns:
  provider: cloudflare
  api_token: env://CLOUDFLARE_API_TOKEN # or vault://secret/data/dns/cloudflare#api_token
  propagation_timeout: 2m
  polling_interval: 5s
  ttl: 120
defaults:
  key_alg: ecdsa-p256
  renew_before: 33%
  keep_backups: 5
  rollback_on_fail: true
  verify_retries: 3
  verify_delay: 2s
  hook_timeout: 60s
certificates:
  - name: example.com
    domains:
      - example.com
      - '*.example.com'
    challenge: dns-01
    deploy:
      cert_path: /etc/ssl/peep/example.com.crt
      fullchain_path: /etc/ssl/peep/example.com.fullchain.pem
      key_path: /etc/ssl/peep/example.com.key
    post_hook: nginx -t && systemctl reload nginx
    verify_target: 127.0.0.1:443
    verify_sni: example.com
```

**Equivalent JSON (`acme.json` via `-o ./acme.json`):**

```json
{
  "version": 1,
  "state_dir": "/etc/peep/acme",
  "ca": {
    "preset": "letsencrypt",
    "email": "ops@example.com"
  },
  "dns": {
    "provider": "cloudflare",
    "api_token": "env://CLOUDFLARE_API_TOKEN",
    "propagation_timeout": "2m",
    "polling_interval": "5s",
    "ttl": 120
  },
  "defaults": {
    "key_alg": "ecdsa-p256",
    "renew_before": "33%",
    "keep_backups": 5,
    "rollback_on_fail": true,
    "verify_retries": 3,
    "verify_delay": "2s",
    "hook_timeout": "60s"
  },
  "certificates": [
    {
      "name": "example.com",
      "domains": [
        "example.com",
        "*.example.com"
      ],
      "challenge": "dns-01",
      "deploy": {
        "cert_path": "/etc/ssl/peep/example.com.crt",
        "fullchain_path": "/etc/ssl/peep/example.com.fullchain.pem",
        "key_path": "/etc/ssl/peep/example.com.key"
      },
      "post_hook": "nginx -t && systemctl reload nginx",
      "verify_target": "127.0.0.1:443",
      "verify_sni": "example.com"
    }
  ]
}
```

---

### AWS Route 53 DNS-01 (`letsencrypt-route53`, Pure-Go SigV4)

`provider: route53` signs Route 53 REST XML API calls with a built-in pure-Go AWS Signature Version 4 (HMAC-SHA256) signer without external AWS SDK dependencies. Provide `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (plus optional `AWS_SESSION_TOKEN` for STS temporary credentials) via environment variables, config fields, or `vault://` secret references.

```bash
peep acme init --preset letsencrypt-route53 \
  --domain example.com --domain '*.example.com' -o ./acme-r53.yaml
```

**YAML (`acme-r53.yaml`):**

```yaml
version: 1
state_dir: /etc/peep/acme
ca:
  preset: letsencrypt
  email: ops@example.com
dns:
  provider: route53
  aws_region: us-east-1
  hosted_zone_id: Z0123456789ABCDEFGH # optional; auto-discovered by zone name if omitted
  aws_access_key_id: env://AWS_ACCESS_KEY_ID # also supports vault:// or file://
  aws_secret_access_key: env://AWS_SECRET_ACCESS_KEY
  aws_session_token: env://AWS_SESSION_TOKEN # optional, for STS temporary credentials
  propagation_timeout: 3m
  polling_interval: 5s
  ttl: 60
certificates:
  - name: example.com
    domains:
      - example.com
      - '*.example.com'
    challenge: dns-01
    deploy:
      fullchain_path: /etc/ssl/peep/example.com.fullchain.pem
      key_path: /etc/ssl/peep/example.com.key
    post_hook: nginx -t && systemctl reload nginx
    verify_target: 127.0.0.1:443
    verify_sni: example.com
```

**Minimal Least-Privilege AWS IAM Policy JSON:**

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PeepACMERoute53ZoneDiscovery",
      "Effect": "Allow",
      "Action": [
        "route53:ListHostedZones",
        "route53:ListHostedZonesByName"
      ],
      "Resource": "*"
    },
    {
      "Sid": "PeepACMERoute53ChallengeRecords",
      "Effect": "Allow",
      "Action": [
        "route53:GetHostedZone",
        "route53:ListResourceRecordSets",
        "route53:ChangeResourceRecordSets"
      ],
      "Resource": "arn:aws:route53:::hostedzone/Z0123456789ABCDEFGH"
    }
  ]
}
```

---

### DigitalOcean, Google Cloud DNS, EAB (ZeroSSL / Google Trust Services), External Hook & Manual Mode

#### DigitalOcean DNS-01 (`provider: digitalocean`)

```yaml
dns:
  provider: digitalocean
  zone: example.com # optional; auto-discovered if omitted
  api_token: env://PEEP_DNS_DO_TOKEN # also falls back to DO_AUTH_TOKEN or supports vault://
  ttl: 60
```

#### Google Cloud DNS (`provider: gcloud`, Pure-Go RS256 Service Account JWT)

`gcp_service_account_json` accepts a `file://` URI or plain path to the JSON key file (`/etc/peep/gcp-dns-sa.json`), or inline JSON via `vault://` / `env://` (for example `vault://secret/data/gcp/dns-sa#json`). To use `GOOGLE_APPLICATION_CREDENTIALS` (which holds a file path), omit `gcp_service_account_json` so `peep` reads it automatically:

```yaml
dns:
  provider: gcloud
  gcp_project: my-prod-project-123 # optional if present in service account JSON
  zone: example-com-zone # optional; auto-discovered by DNS name if omitted
  gcp_service_account_json: vault://secret/data/gcp/dns-sa#json
  ttl: 60
```

#### ZeroSSL & Google Trust Services (External Account Binding — EAB)

Both `zerossl` (`https://acme.zerossl.com/v2/DV90`) and `google` (`https://dv.acme-v02.api.pki.goog/directory`) require External Account Binding (`eab_kid` + `eab_hmac`), resolved safely via `vault://`, `env://`, or `file://`:

```yaml
ca:
  preset: google # or zerossl, google-staging, buypass
  email: ops@example.com
  eab_kid: vault://secret/data/acme/gts#eab_kid     # or env://GTS_EAB_KID
  eab_hmac: vault://secret/data/acme/gts#eab_hmac   # or env://GTS_EAB_HMAC
```

Pre-register and verify your EAB account before issuing:

```bash
peep acme register -c ./acme.yaml
```

#### Universal External DNS Hook (`provider: hook` / `--dns-hook`)

Integrate any internal IPAM or custom DNS API with no shell interpolation. `peep` invokes your executable directly with validated arguments and environment variables:

- **Arguments:** `<executable> <present|cleanup> <fqdn-without-trailing-dot> <txt-value>`
- **Environment variables:** `PEEP_DNS_ACTION` (`present` or `cleanup`), `PEEP_DNS_FQDN`, `PEEP_DNS_VALUE`

```yaml
dns:
  provider: hook
  hook_command: /usr/local/bin/custom-dns-hook.sh
  propagation_timeout: 2m
```

```bash
#!/bin/sh
# /usr/local/bin/custom-dns-hook.sh
set -eu
ACTION="$1"   # also in $PEEP_DNS_ACTION ("present" or "cleanup")
FQDN="$2"     # also in $PEEP_DNS_FQDN   (e.g. "_acme-challenge.app.example.com")
VALUE="$3"    # also in $PEEP_DNS_VALUE  (base64url TXT digest)

case "$ACTION" in
  present) exec my-dns-cli txt add --name "$FQDN" --value "$VALUE" --ttl 60 ;;
  cleanup) exec my-dns-cli txt del --name "$FQDN" --value "$VALUE" ;;
esac
```

#### Interactive Manual Mode (`provider: manual`)

For one-off air-gapped or manual DNS-01 validation, set `provider: manual` (or `--dns manual`). `peep` prints the exact TXT record to stderr and polls until the record propagates:

```text
Manual DNS-01 action required: create the following TXT record:
  Name:  _acme-challenge.app.example.com
  Type:  TXT
  Value: gXQ4_example_dns01_key_authorization_digest_01
  TTL:   60
```

---

## Scenario 3 — Enterprise PKI: HashiCorp Vault PKI ACME + Infoblox RFC 2136 TSIG

A common enterprise internal PKI pattern: Vault PKI acts as the internal ACME CA (no static PKI tokens required for cert issuance), Vault AppRole authenticates `peep` in memory to read the Infoblox RFC 8945 TSIG key, and `peep` validates DNS-01 over TCP RFC 2136 directly against your Infoblox Grid.

> **Vault HA clusters (`vault.follow_standby_redirects`):** By default (`false`), the Vault HTTP client blocks cross-origin HTTP redirects (same-origin redirects up to 3 hops are permitted) so `X-Vault-Token` headers and auth bodies cannot be forwarded to another host unexpectedly. If `vault.addr` points at Vault HA standby nodes that return cross-origin HTTPS `307`/`308` redirects to the active node, set `vault.follow_standby_redirects: true`. Non-307/308 cross-origin redirects and `https://` -> `http://` downgrades are always blocked.

### Step 1: Minimal Vault Policy & AppRole Setup

Grant the AppRole **strictly read-only access** to the DNS TSIG secret in KV v2 (Vault PKI ACME endpoints under `/v1/pki_int/acme/*` are unauthenticated by design per RFC 8555 and use ACME account key signatures):

```hcl
# peep-acme-dns-policy.hcl
path "secret/data/dns/infoblox" {
  capabilities = ["read"]
}
```

```bash
# Store the Infoblox TSIG shared secret in Vault KV v2
vault kv put secret/dns/infoblox tsig_secret="BASE64_HMAC_SHA256_TSIG_KEY_MATERIAL=="

# Write the least-privilege policy and bind it to an AppRole
vault policy write peep-acme-dns peep-acme-dns-policy.hcl
vault auth enable approle
vault write auth/approle/role/peep-acme \
  token_policies="peep-acme-dns" \
  token_ttl=15m \
  token_max_ttl=1h

# Retrieve RoleID and generate a SecretID (inject into host env or systemd EnvironmentFile)
vault read -field=role_id auth/approle/role/peep-acme/role-id
vault write -f -field=secret_id auth/approle/role/peep-acme/secret-id
```

### Step 2: Generate the Config with `peep acme init`

```bash
peep acme init --preset vault-infoblox-tsig \
  --domain app.corp.example.com \
  --vault-addr https://vault.corp.example.com:8200 \
  --dns-host infoblox-grid.corp.example.com \
  --ca-bundle /etc/pki/corp-root-ca.pem \
  --verify-target 127.0.0.1:443 \
  -o ./acme.yaml
```

#### Ready-to-Copy YAML (`acme.yaml`)

```yaml
# peep acme configuration: HashiCorp Vault PKI ACME + Infoblox RFC 2136 TSIG
# Secrets are resolved directly from Vault (vault://) -- no static .ini files or external DNS scripts required.

version: 1
state_dir: /etc/peep/acme
ca:
  directory: https://vault.corp.example.com:8200/v1/pki_int/acme/directory
  email: pki-ops@example.com
  ca_bundle: /etc/pki/corp-root-ca.pem
vault:
  addr: https://vault.corp.example.com:8200
  auth: approle
  ca_bundle: /etc/pki/corp-root-ca.pem
  role_id: env://VAULT_ROLE_ID
  secret_id: env://VAULT_SECRET_ID
  approle_mount: approle
  # follow_standby_redirects: true # Opt-in for Vault HA standby 307 HTTPS redirects (default: false)
dns:
  provider: rfc2136
  host: infoblox-grid.corp.example.com
  port: 53
  zone: corp.example.com
  tsig_key_name: peep-acme-tsig.
  tsig_secret: vault://secret/data/dns/infoblox#tsig_secret
  tsig_algorithm: hmac-sha256
  resolvers:
    - infoblox-grid.corp.example.com:53
  propagation_timeout: 2m
  polling_interval: 5s
  ttl: 60
defaults:
  key_alg: ecdsa-p256
  renew_before: 33%
  keep_backups: 5
  rollback_on_fail: true
  verify_retries: 3
  verify_delay: 2s
  hook_timeout: 60s
certificates:
  - name: app.corp.example.com
    domains:
      - app.corp.example.com
    challenge: dns-01
    deploy:
      cert_path: /etc/ssl/peep/app.corp.example.com.crt
      fullchain_path: /etc/ssl/peep/app.corp.example.com.fullchain.pem
      key_path: /etc/ssl/peep/app.corp.example.com.key
    post_hook: nginx -t && systemctl reload nginx
    verify_target: 127.0.0.1:443
    verify_sni: app.corp.example.com
```

#### Equivalent JSON (`acme.json` via `-o ./acme.json`)

```json
{
  "version": 1,
  "state_dir": "/etc/peep/acme",
  "ca": {
    "directory": "https://vault.corp.example.com:8200/v1/pki_int/acme/directory",
    "email": "pki-ops@example.com",
    "ca_bundle": "/etc/pki/corp-root-ca.pem"
  },
  "vault": {
    "addr": "https://vault.corp.example.com:8200",
    "auth": "approle",
    "ca_bundle": "/etc/pki/corp-root-ca.pem",
    "role_id": "env://VAULT_ROLE_ID",
    "secret_id": "env://VAULT_SECRET_ID",
    "approle_mount": "approle"
  },
  "dns": {
    "provider": "rfc2136",
    "host": "infoblox-grid.corp.example.com",
    "port": 53,
    "zone": "corp.example.com",
    "tsig_key_name": "peep-acme-tsig.",
    "tsig_secret": "vault://secret/data/dns/infoblox#tsig_secret",
    "tsig_algorithm": "hmac-sha256",
    "resolvers": [
      "infoblox-grid.corp.example.com:53"
    ],
    "propagation_timeout": "2m",
    "polling_interval": "5s",
    "ttl": 60
  },
  "defaults": {
    "key_alg": "ecdsa-p256",
    "renew_before": "33%",
    "keep_backups": 5,
    "rollback_on_fail": true,
    "verify_retries": 3,
    "verify_delay": "2s",
    "hook_timeout": "60s"
  },
  "certificates": [
    {
      "name": "app.corp.example.com",
      "domains": [
        "app.corp.example.com"
      ],
      "challenge": "dns-01",
      "deploy": {
        "cert_path": "/etc/ssl/peep/app.corp.example.com.crt",
        "fullchain_path": "/etc/ssl/peep/app.corp.example.com.fullchain.pem",
        "key_path": "/etc/ssl/peep/app.corp.example.com.key"
      },
      "post_hook": "nginx -t && systemctl reload nginx",
      "verify_target": "127.0.0.1:443",
      "verify_sni": "app.corp.example.com"
    }
  ]
}
```

### Step 3: Run Pre-Flight Doctor (`peep acme test`)

Verify Vault authentication, ACME directory & ARI support, `vault://` TSIG resolution, Infoblox TCP port 53 reachability, ACME audit log writability, state/deploy directory writability, and `post_hook` binaries — without modifying any certificate or printing a single secret:

```bash
export VAULT_ROLE_ID="<your-role-id>"
export VAULT_SECRET_ID="<your-secret-id>"
peep acme test -c ./acme.yaml
```

**Terminal response:**

```text
  ACME PRE-FLIGHT DIAGNOSTICS
  Config: ./acme.yaml

  STATUS  COMPONENT  CHECK                      DETAIL
  ------------------------------------------------------------------------------------------------
  [PASS]  vault      auth                       authenticated to https://vault.corp.example.com:8200 via approle (token TTL 900s)
  [PASS]  config     validation                 valid v1 config with 1 certificate(s)
  [PASS]  ca         directory                  reachable in 18ms (ARI supported)
  [PASS]  dns        app.corp.example.com (rfc2136) DNS provider credentials and zone configuration verified
  [PASS]  logging    audit_log                  writable (/etc/peep/acme/peep_acme.log, format=text)
  [PASS]  storage    state_dir                  writable (/etc/peep/acme)
  [PASS]  deploy     app.corp.example.com (/etc/ssl/peep) writable (/etc/ssl/peep)
  [PASS]  hook       app.corp.example.com       executable verified (nginx, systemctl)

  [PASS] Summary: 8 passed, 0 warned, 0 failed
  Audit Log: /etc/peep/acme/peep_acme.log
```

**JSON response (`peep acme test -c ./acme.yaml --json`):**

```json
{
  "checks": [
    {
      "component": "vault",
      "detail": "authenticated to https://vault.corp.example.com:8200 via approle (token TTL 900s)",
      "name": "auth",
      "ok": true,
      "status": "pass"
    },
    {
      "component": "config",
      "detail": "valid v1 config with 1 certificate(s)",
      "name": "validation",
      "ok": true,
      "status": "pass"
    },
    {
      "component": "ca",
      "detail": "reachable in 18ms (ARI supported)",
      "name": "directory",
      "ok": true,
      "status": "pass"
    },
    {
      "component": "dns",
      "detail": "DNS provider credentials and zone configuration verified",
      "name": "app.corp.example.com (rfc2136)",
      "ok": true,
      "status": "pass"
    },
    {
      "component": "logging",
      "detail": "writable (/etc/peep/acme/peep_acme.log, format=text)",
      "name": "audit_log",
      "ok": true,
      "status": "pass"
    },
    {
      "component": "storage",
      "detail": "writable (/etc/peep/acme)",
      "name": "state_dir",
      "ok": true,
      "status": "pass"
    },
    {
      "component": "deploy",
      "detail": "writable (/etc/ssl/peep)",
      "name": "app.corp.example.com (/etc/ssl/peep)",
      "ok": true,
      "status": "pass"
    },
    {
      "component": "hook",
      "detail": "executable verified (nginx, systemctl)",
      "name": "app.corp.example.com",
      "ok": true,
      "status": "pass"
    }
  ],
  "config": "./acme.yaml",
  "directory": {
    "account_url": "https://vault.corp.example.com:8200/v1/pki_int/acme/new-account",
    "ari_supported": true,
    "directory_url": "https://vault.corp.example.com:8200/v1/pki_int/acme/directory",
    "external_account_required": false,
    "latency_ms": 18,
    "nonce_url": "https://vault.corp.example.com:8200/v1/pki_int/acme/new-nonce",
    "order_url": "https://vault.corp.example.com:8200/v1/pki_int/acme/new-order",
    "renewal_info_url": "https://vault.corp.example.com:8200/v1/pki_int/acme/renewal-info",
    "revoke_url": "https://vault.corp.example.com:8200/v1/pki_int/acme/revoke-cert"
  },
  "log_file": "/etc/peep/acme/peep_acme.log",
  "ok": true,
  "vault": {
    "addr": "https://vault.corp.example.com:8200",
    "auth_method": "approle",
    "authenticated": true,
    "token_ttl_seconds": 900
  }
}
```

### Step 4: Issue & Live-Verify (`peep acme issue`)

```bash
peep acme issue -c ./acme.yaml
```

**Terminal response (All 7 Stages):**

```text
  ACME PIPELINE: app.corp.example.com
  Domains:  app.corp.example.com
  Outcome:  [PASS] issued
  Reason:   no existing certificate found
  New Ser:  4A91E7C02B3D8F1109E4A2C75D6B1803
  Expires:  2027-03-24 06:30 UTC (89 days remaining)
  Live:     [PASS] verified serial match on 127.0.0.1:443

  STAGE NAME          STATUS     TIME     DETAIL
  --------------------------------------------------------------------------------------------
  1     preflight     [OK]       2ms      no existing certificate found
  2     acquire       [OK]       6420ms   issued serial 4A91E7C02B3D8F1109E4A2C75D6B1803 (chain length 2)
  3     pre_audit     [OK]       4ms      staged chain order, trust, SAN coverage, and private key match verified
  4     swap_deploy   [OK]       7ms      activated generation 20261224T063012.418902000Z-a1b2c3d4
  5     reload_hook   [OK]       142ms    reload hook succeeded
  6     live_verify   [OK]       24ms     confirmed live endpoint 127.0.0.1:443 serving exact serial 4A91E7C02B3D8F1109E4A2C75D6B1803
  7     commit        [OK]       3ms      committed issued and pruned backups (keep=5)

  Audit Log: /etc/peep/acme/peep_acme.log
```

**JSON response (`peep acme issue -c ./acme.yaml --json`):**

```json
[
  {
    "action": "issued",
    "days_remaining": 89,
    "domains": [
      "app.corp.example.com"
    ],
    "hook_executed": true,
    "live_serial_match": true,
    "live_target": "127.0.0.1:443",
    "live_verified": true,
    "name": "app.corp.example.com",
    "new_serial": "4A91E7C02B3D8F1109E4A2C75D6B1803",
    "not_after": "2027-03-24T06:30:12Z",
    "pre_audit_passed": true,
    "reason": "no existing certificate found",
    "rolled_back": false,
    "stages": [
      {
        "detail": "no existing certificate found",
        "duration_ms": 2,
        "name": "preflight",
        "stage": 1,
        "status": "ok"
      },
      {
        "detail": "issued serial 4A91E7C02B3D8F1109E4A2C75D6B1803 (chain length 2)",
        "duration_ms": 6420,
        "name": "acquire",
        "stage": 2,
        "status": "ok"
      },
      {
        "detail": "staged chain order, trust, SAN coverage, and private key match verified",
        "duration_ms": 4,
        "name": "pre_audit",
        "stage": 3,
        "status": "ok"
      },
      {
        "detail": "activated generation 20261224T063012.418902000Z-a1b2c3d4",
        "duration_ms": 7,
        "name": "swap_deploy",
        "stage": 4,
        "status": "ok"
      },
      {
        "detail": "reload hook succeeded",
        "duration_ms": 142,
        "name": "reload_hook",
        "stage": 5,
        "status": "ok"
      },
      {
        "detail": "confirmed live endpoint 127.0.0.1:443 serving exact serial 4A91E7C02B3D8F1109E4A2C75D6B1803",
        "duration_ms": 24,
        "name": "live_verify",
        "stage": 6,
        "status": "ok"
      },
      {
        "detail": "committed issued and pruned backups (keep=5)",
        "duration_ms": 3,
        "name": "commit",
        "stage": 7,
        "status": "ok"
      }
    ]
  }
]
```

### Step 5: Monitor On-Disk, ARI & Live Drift (`peep acme status --live`)

```bash
peep acme status -c ./acme.yaml --live --fail --min-days 30
```

**Terminal response (Healthy — exit `0`):**

```text
  ACME CERTIFICATE STATUS (1 managed)

  NAME               DOMAINS                    DAYS LEFT  ARI STATUS         DISK SERIAL    LIVE MATCH
  --------------------------------------------------------------------------------------------------------
  app.corp.example.. app.corp.example.com       89d        2027-02-22         4A91E7C02B3... [PASS]
```

**Terminal response (Live-vs-Disk Drift Detected — exit `2` with `--fail`):**

```text
  ACME CERTIFICATE STATUS (1 managed)

  NAME               DOMAINS                    DAYS LEFT  ARI STATUS         DISK SERIAL    LIVE MATCH
  --------------------------------------------------------------------------------------------------------
  app.corp.example.. app.corp.example.com       89d        2027-02-22         4A91E7C02B3... [DRIFT]

  Notes:
    app.corp.example.com drift on 127.0.0.1:443: disk=4A91E7C02B3D8F1109E4A2C75D6B1803 live=19F03A77C1208B44D002A551C8E9410A
```

---

## Scenario 4 — Enterprise PKI: HashiCorp Vault PKI ACME + Infoblox NIOS WAPI REST API

Use `provider: infoblox` when RFC 2136 TSIG updates are restricted or when your DNS team manages records per Infoblox DNS View over the WAPI HTTPS REST API.

### Generate Starter Config

```bash
peep acme init --preset vault-infoblox-wapi \
  --domain app.corp.example.com \
  --vault-addr https://vault.corp.example.com:8200 \
  --dns-host infoblox-gm.corp.example.com \
  --ca-bundle /etc/pki/corp-root-ca.pem \
  -o ./acme-wapi.yaml
```

### Complete YAML with Custom DNS View & `vault://` WAPI Credentials

```yaml
version: 1
state_dir: /etc/peep/acme
ca:
  directory: https://vault.corp.example.com:8200/v1/pki_int/acme/directory
  email: pki-ops@example.com
  ca_bundle: /etc/pki/corp-root-ca.pem
vault:
  addr: https://vault.corp.example.com:8200
  auth: approle
  ca_bundle: /etc/pki/corp-root-ca.pem
  role_id: env://VAULT_ROLE_ID
  secret_id: env://VAULT_SECRET_ID
  approle_mount: approle
dns:
  provider: infoblox
  host: infoblox-gm.corp.example.com
  zone: corp.example.com
  view: internal
  api_version: v2.12
  username: vault://secret/data/dns/infoblox-wapi#username
  password: vault://secret/data/dns/infoblox-wapi#password
  ca_bundle: /etc/pki/corp-root-ca.pem
  resolvers:
    - 192.0.2.53:53
  propagation_timeout: 2m
  polling_interval: 5s
  ttl: 60
defaults:
  key_alg: ecdsa-p256
  renew_before: 33%
  keep_backups: 5
  rollback_on_fail: true
  verify_retries: 3
  verify_delay: 2s
  hook_timeout: 60s
certificates:
  - name: app.corp.example.com
    domains:
      - app.corp.example.com
    challenge: dns-01
    deploy:
      cert_path: /etc/ssl/peep/app.corp.example.com.crt
      fullchain_path: /etc/ssl/peep/app.corp.example.com.fullchain.pem
      key_path: /etc/ssl/peep/app.corp.example.com.key
    post_hook: nginx -t && systemctl reload nginx
    verify_target: 127.0.0.1:443
    verify_sni: app.corp.example.com
```

### Verify & Issue

```bash
peep acme test -c ./acme-wapi.yaml
peep acme issue -c ./acme-wapi.yaml
```

**Terminal response (`peep acme test -c ./acme-wapi.yaml`):**

```text
  ACME PRE-FLIGHT DIAGNOSTICS
  Config: ./acme-wapi.yaml

  STATUS  COMPONENT  CHECK                      DETAIL
  ------------------------------------------------------------------------------------------------
  [PASS]  vault      auth                       authenticated to https://vault.corp.example.com:8200 via approle (token TTL 900s)
  [PASS]  config     validation                 valid v1 config with 1 certificate(s)
  [PASS]  ca         directory                  reachable in 16ms (ARI supported)
  [PASS]  dns        app.corp.example.com (infoblox) DNS provider credentials and zone configuration verified
  [PASS]  logging    audit_log                  writable (/etc/peep/acme/peep_acme.log, format=text)
  [PASS]  storage    state_dir                  writable (/etc/peep/acme)
  [PASS]  deploy     app.corp.example.com (/etc/ssl/peep) writable (/etc/ssl/peep)
  [PASS]  hook       app.corp.example.com       executable verified (nginx, systemctl)

  [PASS] Summary: 8 passed, 0 warned, 0 failed
  Audit Log: /etc/peep/acme/peep_acme.log
```

**Terminal response (`peep acme issue -c ./acme-wapi.yaml`):**

```text
  ACME PIPELINE: app.corp.example.com
  Domains:  app.corp.example.com
  Outcome:  [PASS] issued
  Reason:   no existing certificate found
  New Ser:  7C14D9A88201E5F39A6C41B20E77D301
  Expires:  2027-03-24 06:32 UTC (89 days remaining)
  Live:     [PASS] verified serial match on 127.0.0.1:443

  STAGE NAME          STATUS     TIME     DETAIL
  --------------------------------------------------------------------------------------------
  1     preflight     [OK]       2ms      no existing certificate found
  2     acquire       [OK]       5890ms   issued serial 7C14D9A88201E5F39A6C41B20E77D301 (chain length 2)
  3     pre_audit     [OK]       3ms      staged chain order, trust, SAN coverage, and private key match verified
  4     swap_deploy   [OK]       6ms      activated generation 20261224T063204.119044000Z-f4e5d6c7
  5     reload_hook   [OK]       138ms    reload hook succeeded
  6     live_verify   [OK]       21ms     confirmed live endpoint 127.0.0.1:443 serving exact serial 7C14D9A88201E5F39A6C41B20E77D301
  7     commit        [OK]       2ms      committed issued and pruned backups (keep=5)

  Audit Log: /etc/peep/acme/peep_acme.log
```

---

## Scenario 5 — Enterprise PKI: Microsoft DNS / Active Directory Domain Controllers (`provider: msdns`)

`provider: msdns` supports three native transport modes controlled by `dns.msdns_mode` (`--msdns-mode`):
- `auto`: selects `powershell` on Windows hosts, `winrm` on Linux/macOS/AIX when credentials are supplied, or `rfc2136` on non-Windows hosts without WinRM credentials.
- `powershell`: local Windows PowerShell `DnsServer` module (`Add-DnsServerResourceRecordTxt` / `Remove-DnsServerResourceRecord`) using the host's native Active Directory / Kerberos computer or gMSA identity — no DNS password needed.
- `winrm`: built-in pure-Go WS-Management SOAP client over HTTPS (port `5986` default) or HTTP (`5985`) with strictly input-validated UTF-16LE `-EncodedCommand` PowerShell execution.
- `rfc2136`: Dynamic DNS UPDATE against the AD DNS server (ideally paired with CNAME delegation).

### Mode A — Windows Domain-Joined Server (`msdns_mode: powershell`, Kerberos + IIS `.pfx`)

Generate the starter with `peep acme init --preset vault-msdns` or use this Windows IIS configuration. Because the server is domain-joined with delegated DNS write rights on the zone (or gMSA), **no DNS username or password is required**:

```yaml
version: 1
state_dir: C:\ProgramData\peep\acme
ca:
  directory: https://vault.corp.example.com:8200/v1/pki_int/acme/directory
  email: pki-ops@example.com
  ca_bundle: C:\ProgramData\peep\corp-root-ca.pem
dns:
  provider: msdns
  msdns_mode: powershell # or "auto" (resolves to powershell on Windows)
  host: dc01.corp.example.com
  zone: corp.example.com
  resolvers:
    - dc01.corp.example.com:53
  propagation_timeout: 2m
  polling_interval: 5s
  ttl: 60
defaults:
  key_alg: rsa-2048
  renew_before: 33%
  keep_backups: 5
  rollback_on_fail: true
  verify_retries: 3
  verify_delay: 3s
  hook_timeout: 60s
certificates:
  - name: iis-app.corp.example.com
    domains:
      - iis-app.corp.example.com
    challenge: dns-01
    deploy:
      fullchain_path: C:\ProgramData\peep\certs\iis-app.fullchain.pem
      key_path: C:\ProgramData\peep\certs\iis-app.key
      p12_path: C:\ProgramData\peep\certs\iis-app.pfx
      p12_password: env://IIS_PFX_PASSWORD
      p12_legacy: true # Legacy 3DES/RC2 PKCS#12 encoding for Windows IIS CryptoAPI compatibility
    post_hook: >-
      powershell.exe -NoProfile -NonInteractive -File C:\ProgramData\peep\scripts\bind-iis-pfx.ps1
    verify_target: 127.0.0.1:443
    verify_sni: iis-app.corp.example.com
```

**Equivalent imperative one-liner on Windows:**

```powershell
peep acme issue iis-app.corp.example.com `
  --directory https://vault.corp.example.com:8200/v1/pki_int/acme/directory `
  --ca-bundle C:\ProgramData\peep\corp-root-ca.pem `
  --challenge dns-01 --dns msdns --msdns-mode powershell `
  --dns-host dc01.corp.example.com --dns-zone corp.example.com `
  --deploy-p12 C:\ProgramData\peep\certs\iis-app.pfx `
  --deploy-p12-password env://IIS_PFX_PASSWORD --deploy-p12-legacy `
  --post-hook "powershell.exe -NoProfile -NonInteractive -File C:\ProgramData\peep\scripts\bind-iis-pfx.ps1" `
  --verify-target 127.0.0.1:443
```

**Sample `C:\ProgramData\peep\scripts\bind-iis-pfx.ps1` (reads `PEEP_P12_PATH` & `PEEP_CERT_NAME`):**

```powershell
$ErrorActionPreference = "Stop"
$pwd = ConvertTo-SecureString $env:IIS_PFX_PASSWORD -AsPlainText -Force
$cert = Import-PfxCertificate -FilePath $env:PEEP_P12_PATH -CertStoreLocation Cert:\LocalMachine\My -Password $pwd
Import-Module WebAdministration
$binding = Get-WebBinding -Name "Default Web Site" -Protocol "https" -Port 443
$binding.AddSslCertificate($cert.Thumbprint, "My")
```

**Terminal response (`peep acme issue -c C:\ProgramData\peep\acme.yaml`):**

```text
  ACME PIPELINE: iis-app.corp.example.com
  Domains:  iis-app.corp.example.com
  Outcome:  [PASS] issued
  Reason:   no existing certificate found
  New Ser:  2E8B5F19A044C731D6E92B80F14A3C55
  Expires:  2027-03-24 06:35 UTC (89 days remaining)
  Live:     [PASS] verified serial match on 127.0.0.1:443

  STAGE NAME          STATUS     TIME     DETAIL
  --------------------------------------------------------------------------------------------
  1     preflight     [OK]       3ms      no existing certificate found
  2     acquire       [OK]       7120ms   issued serial 2E8B5F19A044C731D6E92B80F14A3C55 (chain length 2)
  3     pre_audit     [OK]       5ms      staged chain order, trust, SAN coverage, and private key match verified
  4     swap_deploy   [OK]       19ms     activated generation 20261224T063510.220100000Z-9c8b7a6d
  5     reload_hook   [OK]       1240ms   reload hook succeeded
  6     live_verify   [OK]       32ms     confirmed live endpoint 127.0.0.1:443 serving exact serial 2E8B5F19A044C731D6E92B80F14A3C55
  7     commit        [OK]       4ms      committed issued and pruned backups (keep=5)

  Audit Log: C:\ProgramData\peep\acme\peep_acme.log
```

### Mode B — Linux / macOS / AIX Talking to an AD DC (`msdns_mode: winrm` over HTTPS `5986`)

From any Linux, macOS, or AIX host, `peep` speaks WS-Management SOAP directly over HTTPS port `5986` (no Python `pywinrm` or PowerShell Core required) with credentials resolved in memory from Vault:

```yaml
version: 1
state_dir: /etc/peep/acme
ca:
  directory: https://vault.corp.example.com:8200/v1/pki_int/acme/directory
  email: pki-ops@example.com
  ca_bundle: /etc/pki/corp-root-ca.pem
vault:
  addr: https://vault.corp.example.com:8200
  auth: approle
  ca_bundle: /etc/pki/corp-root-ca.pem
  role_id: env://VAULT_ROLE_ID
  secret_id: env://VAULT_SECRET_ID
dns:
  provider: msdns
  msdns_mode: winrm
  host: dc01.corp.example.com
  port: 5986
  use_https: true
  zone: corp.example.com
  username: vault://secret/data/dns/msdns#username
  password: vault://secret/data/dns/msdns#password
  ca_bundle: /etc/pki/corp-root-ca.pem
  resolvers:
    - dc01.corp.example.com:53
  propagation_timeout: 2m
  polling_interval: 5s
  ttl: 60
certificates:
  - name: portal.corp.example.com
    domains:
      - portal.corp.example.com
    challenge: dns-01
    deploy:
      fullchain_path: /etc/ssl/peep/portal.corp.example.com.fullchain.pem
      key_path: /etc/ssl/peep/portal.corp.example.com.key
    post_hook: nginx -t && systemctl reload nginx
    verify_target: 127.0.0.1:443
    verify_sni: portal.corp.example.com
```

**Terminal response (`peep acme test -c ./acme-msdns-winrm.yaml`):**

```text
  ACME PRE-FLIGHT DIAGNOSTICS
  Config: ./acme-msdns-winrm.yaml

  STATUS  COMPONENT  CHECK                      DETAIL
  ------------------------------------------------------------------------------------------------
  [PASS]  vault      auth                       authenticated to https://vault.corp.example.com:8200 via approle (token TTL 900s)
  [PASS]  config     validation                 valid v1 config with 1 certificate(s)
  [PASS]  ca         directory                  reachable in 19ms (ARI supported)
  [PASS]  dns        portal.corp.example.com (msdns) DNS provider credentials and zone configuration verified
  [PASS]  logging    audit_log                  writable (/etc/peep/acme/peep_acme.log, format=text)
  [PASS]  storage    state_dir                  writable (/etc/peep/acme)
  [PASS]  deploy     portal.corp.example.com (/etc/ssl/peep) writable (/etc/ssl/peep)
  [PASS]  hook       portal.corp.example.com    executable verified (nginx, systemctl)

  [PASS] Summary: 8 passed, 0 warned, 0 failed
  Audit Log: /etc/peep/acme/peep_acme.log
```

### Mode C — RFC 2136 + Least-Privilege CNAME Delegation (`cname_alias`)

Avoid granting DNS write access to your primary Active Directory zone when possible. Instead, create a dedicated isolated challenge zone (e.g., `acme-auth.corp.example.com`) and point `_acme-challenge` via a one-time static CNAME record:

```dns
; One-time CNAME record in primary AD zone (corp.example.com):
_acme-challenge.app.corp.example.com.  300  IN  CNAME  app.acme-auth.corp.example.com.
```

`peep` follows CNAME delegation chains automatically (up to 8 hops with loop protection), or you can pin the target explicitly with `cname_alias` (also works with `provider: rfc2136` or any other DNS-01 provider):

```yaml
dns:
  provider: msdns
  msdns_mode: rfc2136
  host: dns-acme.corp.example.com
  port: 53
  zone: acme-auth.corp.example.com
  cname_alias: app.acme-auth.corp.example.com
  tsig_key_name: peep-acme-delegated.
  tsig_secret: vault://secret/data/dns/acme-auth#tsig_secret
  tsig_algorithm: hmac-sha256
  resolvers:
    - dns-acme.corp.example.com:53
```

---

## Scenario 6 — Multi-Protocol Closed-Loop Verification & Automatic Rollback

Because `peep acme` embeds `peep`'s 11-protocol TLS prober (`tls`, `smtp`, `rdp`, `ldap`, `ftp`, `pop3`, `imap`, `mssql`, `mysql`, `postgres`, `xmpp`), Stage 6 live verification works natively on mail servers, databases, load balancers, and Windows RDP/IIS in addition to HTTPS.

### Multi-Protocol Service Recipes

```yaml
certificates:
  # 1. Nginx (HTTPS :443)
  - name: nginx-web
    domains: [web.corp.example.com]
    challenge: dns-01
    deploy:
      fullchain_path: /etc/nginx/ssl/web.fullchain.pem
      key_path: /etc/nginx/ssl/web.key
    post_hook: "nginx -t && systemctl reload nginx"
    verify_target: 127.0.0.1:443
    verify_sni: web.corp.example.com

  # 2. HAProxy (Combined wire-order fullchain + key, mode 0600)
  - name: haproxy-edge
    domains: [edge.corp.example.com, '*.edge.corp.example.com']
    challenge: dns-01
    deploy:
      combined_path: /etc/haproxy/certs/edge.pem
    post_hook: "haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy"
    verify_target: 127.0.0.1:443
    verify_sni: edge.corp.example.com

  # 3. PostgreSQL (SSLRequest protocol on :5432)
  - name: pg-primary
    domains: [db01.corp.example.com]
    challenge: dns-01
    deploy:
      fullchain_path: /var/lib/postgresql/data/server.crt
      key_path: /var/lib/postgresql/data/server.key
    post_hook: "chown postgres:postgres \"$PEEP_FULLCHAIN_PATH\" \"$PEEP_KEY_PATH\" && systemctl reload postgresql"
    verify_target: 127.0.0.1:5432
    verify_proto: postgres
    verify_sni: db01.corp.example.com

  # 4. Postfix SMTP (STARTTLS on :587)
  - name: mail-relay
    domains: [mail.corp.example.com]
    challenge: dns-01
    deploy:
      fullchain_path: /etc/postfix/ssl/mail.fullchain.pem
      key_path: /etc/postfix/ssl/mail.key
    post_hook: "postfix check && postfix reload"
    verify_target: 127.0.0.1:587
    verify_proto: smtp
    verify_sni: mail.corp.example.com

  # 5. Windows RDP (X.224 -> TLS on :3389, PKCS#12 import + WMI thumbprint update)
  - name: win-rdp
    domains: [rdp01.corp.example.com]
    challenge: dns-01
    deploy:
      p12_path: C:\ProgramData\peep\certs\rdp01.pfx
      p12_password: env://RDP_PFX_PASSWORD
      p12_legacy: true
    post_hook: >-
      powershell.exe -NoProfile -NonInteractive -Command
      "$p=ConvertTo-SecureString $env:RDP_PFX_PASSWORD -AsPlainText -Force;
       $c=Import-PfxCertificate -FilePath $env:PEEP_P12_PATH -CertStoreLocation Cert:\LocalMachine\My -Password $p;
       $w=Get-WmiObject -Namespace root\cimv2\TerminalServices -Class Win32_TSGeneralSetting -Filter \"TerminalName='RDP-Tcp'\";
       $w.SSLCertificateSHA1Hash=$c.Thumbprint; $w.Put() | Out-Null"
    verify_target: 127.0.0.1:3389
    verify_proto: rdp
    verify_sni: rdp01.corp.example.com

  # 6. Windows IIS (HTTPS :443 with legacy .pfx)
  - name: win-iis
    domains: [iis.corp.example.com]
    challenge: dns-01
    deploy:
      p12_path: C:\ProgramData\peep\certs\iis.pfx
      p12_password: env://IIS_PFX_PASSWORD
      p12_legacy: true
    post_hook: "powershell.exe -NoProfile -NonInteractive -File C:\\ProgramData\\peep\\scripts\\bind-iis-pfx.ps1"
    verify_target: 127.0.0.1:443
    verify_sni: iis.corp.example.com
```

### `PEEP_*` Environment Variables Passed to `post_hook`

| Environment Variable | Value |
|----------------------|-------|
| `PEEP_CERT_NAME` | Managed certificate `name` |
| `PEEP_CERT_PATH` | Deployed `deploy.cert_path` (or store `live/cert.pem` fallback) |
| `PEEP_CHAIN_PATH` | Deployed `deploy.chain_path` (or store `live/chain.pem` fallback) |
| `PEEP_FULLCHAIN_PATH` | Deployed `deploy.fullchain_path` (or store `live/fullchain.pem` fallback) |
| `PEEP_KEY_PATH` | Deployed `deploy.key_path` (or store `live/privkey.pem` fallback) |
| `PEEP_SERIAL` | Uppercase hex serial of the active leaf certificate (or restored serial during rollback) |
| `PEEP_DOMAINS` | Comma-separated list of certificate domains |
| `PEEP_ACTION` | `issued`, `renewed`, or `rollback` |
| `PEEP_COMBINED_PATH` | Set only when `deploy.combined_path` is configured |
| `PEEP_P12_PATH` | Set only when `deploy.p12_path` is configured |

### Automatic Rollback in Action (Exit Code `2`)

If `post_hook` fails (Stage 5) or `live_verify` detects that the service is still serving the old certificate serial after all retries (Stage 6), `peep` automatically restores the previous archived generation, re-deploys all files, re-runs `post_hook` with `PEEP_ACTION=rollback`, dispatches the webhook alert, and exits with code `2`:

```bash
peep acme issue -c ./acme.yaml --force
echo "exit=$?"
```

**Terminal response (Automatic Rollback):**

```text
  ACME PIPELINE: app.corp.example.com
  Domains:  app.corp.example.com
  Outcome:  [ROLLBACK] rolled back
  Reason:   forced renewal requested
  Old Ser:  4A91E7C02B3D8F1109E4A2C75D6B1803
  New Ser:  9F02C4A17E33B85D116A09E4C27F5B88
  Expires:  2027-03-24 06:40 UTC (89 days remaining)
  Live:     [FAIL] mismatch or probe failure on 127.0.0.1:443
  Rollback: [ROLLBACK] reverted to previous generation
  Error:    live wire verification failed for 127.0.0.1:443: after 3 attempt(s): live endpoint served serial 4A91E7C02B3D8F1109E4A2C75D6B1803 (expected newly issued serial 9F02C4A17E33B85D116A09E4C27F5B88)

  STAGE NAME          STATUS     TIME     DETAIL
  --------------------------------------------------------------------------------------------
  1     preflight     [OK]       3ms      forced renewal requested
  2     acquire       [OK]       5910ms   issued serial 9F02C4A17E33B85D116A09E4C27F5B88 (chain length 2)
  3     pre_audit     [OK]       4ms      staged chain order, trust, SAN coverage, and private key match verified
  4     swap_deploy   [OK]       7ms      activated generation 20261224T064018.510200000Z-5e6f7a8b
  5     reload_hook   [OK]       129ms    reload hook succeeded
  6     live_verify   [FAIL]     4048ms   after 3 attempt(s): live endpoint served serial 4A91E7C02B3D8F1109E4A2C75D6B1803 (expected newly issued serial 9F02C4A17E33B85D116A09E4C27F5B88)
  7     rollback      [ROLLBACK] 146ms    rolled back to generation 20261224T063012.418902000Z-a1b2c3d4 after live verification failure and re-ran reload hook

  Audit Log: /etc/peep/acme/peep_acme.log
exit=2
```

In `--json` output, the result contains `"action": "rolled_back"`, `"rolled_back": true`, `"live_verified": false`, and `"live_serial_match": false`.

### Manual Rollback & Certificate Revocation

Revert any managed certificate to its previous archived generation, re-run `post_hook`, and re-verify `verify_target`:

```bash
peep acme rollback app.corp.example.com -c ./acme.yaml
```

**Terminal response:**

```text
  ACME ROLLBACK

  [PASS] Rolled back app.corp.example.com to generation 20261224T063012.418902000Z-a1b2c3d4
  Serial:   4A91E7C02B3D8F1109E4A2C75D6B1803
  Live:     [PASS] 127.0.0.1:443 serves restored serial
  Audit Log: /etc/peep/acme/peep_acme.log
```

**Revoke a compromised certificate** (by managed name or local PEM/DER file path):

```bash
peep acme revoke app.corp.example.com -c ./acme.yaml --reason key-compromise
# Valid --reason values: unspecified, key-compromise, affiliation-changed, superseded, cessation-of-operation
```

---

## Scenario 7 — RFC 9773 ARI, OS-Native Schedules, Daemon / Prometheus & Containers

### RFC 9773 ACME Renewal Information (ARI)

During Stage 1 (`preflight`) and `peep acme status`, `peep` automatically detects whether the CA directory advertises a `renewalInfo` endpoint. When supported:
1. `peep` computes the exact RFC 9773 Section 4.1 CertID: `base64url(AuthorityKeyId) + "." + base64url(DER_INTEGER_VALUE_BYTES(SerialNumber))`.
2. It fetches the CA's `suggestedWindow` (`start` / `end`) and optional `explanationURL`.
3. If the CA moves the window forward — such as during a **mass revocation or CA incident** — `peep` selects a randomized renewal time within the window and triggers early rotation ahead of your static `renew_before: 33%` threshold.
4. Pass `--no-ari` to `peep acme renew` if you explicitly need to ignore ARI windows during troubleshooting.

### OS-Native Schedules (`peep acme schedule`)

Always preview with `--dry-run` before installing. Pass `--user` for unprivileged per-user schedules where supported.

```bash
# Preview the OS-native renewal schedule
peep acme schedule install -c /etc/peep/acme.yaml --interval 12h --jitter 45m --dry-run

# Install, inspect status, or remove
peep acme schedule install -c /etc/peep/acme.yaml --interval 12h --jitter 45m
peep acme schedule status -c /etc/peep/acme.yaml
peep acme schedule remove -c /etc/peep/acme.yaml
```

#### Linux (`systemd`) — Generated Service & Timer Units (`--dry-run`)

```text
  ACME SCHEDULE PLAN (DRY-RUN)

  [INFO] Preview only -- no system files or schedules were modified
  Backend:     systemd (linux)
  Unit:        peep-acme-renew
  Jitter:      45m
  Description: Install systemd timer peep-acme-renew.timer in /etc/systemd/system

  Files:
    /etc/systemd/system/peep-acme-renew.service (mode 0644)
      [Unit]
      Description=peep ACME certificate renewal
      After=network-online.target
      Wants=network-online.target

      [Service]
      Type=oneshot
      ExecStart="/usr/local/bin/peep" acme renew --config "/etc/peep/acme.yaml"
      NoNewPrivileges=true
      PrivateTmp=true

    /etc/systemd/system/peep-acme-renew.timer (mode 0644)
      [Unit]
      Description=Periodic peep ACME certificate renewal

      [Timer]
      OnBootSec=5m
      OnUnitActiveSec=12h
      RandomizedDelaySec=45m
      Persistent=true

      [Install]
      WantedBy=timers.target

  Commands:
    $ systemctl daemon-reload
    $ systemctl enable --now peep-acme-renew.timer
```

#### macOS (`launchd`) — Generated Plist (`--user --dry-run`)

Writes `~/Library/LaunchAgents/io.github.thexsa.peep-acme-renew.plist` (or `/Library/LaunchDaemons/...` when run as root) and loads via `launchctl load -w`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>io.github.thexsa.peep-acme-renew</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/peep</string>
    <string>acme</string>
    <string>renew</string>
    <string>--config</string>
    <string>/etc/peep/acme.yaml</string>
    <string>--jitter</string>
    <string>45m</string>
  </array>
  <key>StartInterval</key>
  <integer>43200</integer>
  <key>RunAtLoad</key>
  <true/>
</dict>
</plist>
```

#### Windows (`schtasks`)

Registers a Task Scheduler job (`peep-acme-renew`, running as `SYSTEM` when elevated):

```powershell
schtasks.exe /Create /F /TN peep-acme-renew /SC HOURLY /MO 12 /TR "\"C:\Program Files\peep\peep.exe\" acme renew --config \"C:\ProgramData\peep\acme.yaml\" --jitter 45m" /RU SYSTEM
```

#### AIX / BSD / Non-Systemd Linux (POSIX `cron`)

Upserts an idempotent, marker-tagged, POSIX/AIX-portable entry into `crontab`:

```cron
17 0,12 * * * '/usr/local/bin/peep' acme renew --config '/etc/peep/acme.yaml' --jitter 45m # peep-acme-managed:peep-acme-renew
```

### Foreground Daemon Mode, Prometheus `/metrics` & Webhooks (`peep acme daemon`)

Run `peep acme daemon` in containers, sidecars, or Kubernetes pods for continuous ARI-aware renewal, clean `SIGINT`/`SIGTERM` shutdown, `/healthz` readiness, Prometheus metrics, and JSON webhook notifications:

```bash
peep acme daemon -c /etc/peep/acme.yaml \
  --interval 12h \
  --jitter 30m \
  --metrics-addr 0.0.0.0:9108 \
  --json
```

#### Container Image Build (`Dockerfile`) & Docker Example

`peep` distributes official static release binaries on GitHub Releases rather than a pre-published container registry image. Build a minimal image from an official SHA-256-verified Linux release binary:

```dockerfile
# Dockerfile — minimal container wrapping the official static Linux peep binary
FROM alpine:3.21 AS fetch
ARG PEEP_VERSION=v1.0.0
ARG TARGETARCH=amd64
RUN apk add --no-cache curl \
 && curl -sSfLO "https://github.com/thexsa/peep/releases/download/${PEEP_VERSION}/peep-linux-${TARGETARCH}" \
 && curl -sSfLO "https://github.com/thexsa/peep/releases/download/${PEEP_VERSION}/checksums-sha256.txt" \
 && grep " peep-linux-${TARGETARCH}$" checksums-sha256.txt | sha256sum -c - \
 && install -m 0755 "peep-linux-${TARGETARCH}" /peep

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=fetch /peep /usr/local/bin/peep
ENTRYPOINT ["/usr/local/bin/peep"]
```

```bash
# Build locally (or push to your private registry, e.g. your-registry.example.com/peep:v1.0.0)
docker build -t peep:v1.0.0 .

docker run -d --name peep-acme-daemon \
  -v /etc/peep/acme.yaml:/etc/peep/acme.yaml:ro \
  -v /etc/peep/state:/var/lib/peep/acme \
  -v /etc/ssl/peep:/etc/ssl/peep \
  -e VAULT_ROLE_ID -e VAULT_SECRET_ID \
  -p 127.0.0.1:9108:9108 \
  peep:v1.0.0 \
  acme daemon -c /etc/peep/acme.yaml --interval 12h --jitter 30m --metrics-addr 0.0.0.0:9108
```

#### Kubernetes Sidecar / Deployment Snippet (Vault Kubernetes Auth + Prometheus Scrape)

Push the image built above to your internal registry (shown as `your-registry.example.com/peep:v1.0.0`):

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: peep-acme-rotator
  namespace: platform-tls
spec:
  replicas: 1
  selector:
    matchLabels:
      app: peep-acme-rotator
  template:
    metadata:
      labels:
        app: peep-acme-rotator
      annotations:
        prometheus.io/scrape: "true"
        prometheus.io/port: "9108"
        prometheus.io/path: "/metrics"
    spec:
      serviceAccountName: peep-acme-sa
      containers:
        - name: peep-acme
          image: your-registry.example.com/peep:v1.0.0
          args:
            - acme
            - daemon
            - --config=/etc/peep/acme.yaml
            - --interval=12h
            - --jitter=30m
            - --metrics-addr=0.0.0.0:9108
            - --json
          env:
            - name: PEEP_VAULT_K8S_ROLE
              value: peep-acme-k8s
          ports:
            - name: metrics
              containerPort: 9108
          livenessProbe:
            httpGet:
              path: /healthz
              port: metrics
            periodSeconds: 30
          readinessProbe:
            httpGet:
              path: /healthz
              port: metrics
            periodSeconds: 15
          volumeMounts:
            - name: config
              mountPath: /etc/peep/acme.yaml
              subPath: acme.yaml
              readOnly: true
            - name: state
              mountPath: /var/lib/peep/acme
            - name: certs
              mountPath: /etc/ssl/peep
      volumes:
        - name: config
          configMap:
            name: peep-acme-config
        - name: state
          persistentVolumeClaim:
            claimName: peep-acme-state
        - name: certs
          emptyDir: {}
```

#### Exact Prometheus `/metrics` Scrape Output

```prometheus
# HELP peep_acme_cert_expiry_seconds Seconds remaining until certificate NotAfter timestamp.
# TYPE peep_acme_cert_expiry_seconds gauge
peep_acme_cert_expiry_seconds{cert="app.corp.example.com"} 7768412
# HELP peep_acme_live_match Whether the live TLS endpoint certificate serial matches disk (1=match, 0=mismatch).
# TYPE peep_acme_live_match gauge
peep_acme_live_match{cert="app.corp.example.com"} 1
# HELP peep_acme_renewals_total Total certificate issuance, renewal, and rollback actions.
# TYPE peep_acme_renewals_total counter
peep_acme_renewals_total{cert="app.corp.example.com",action="renewed"} 1
# HELP peep_acme_errors_total Total ACME pipeline errors observed per certificate.
# TYPE peep_acme_errors_total counter
peep_acme_errors_total{cert="app.corp.example.com"} 0
```

#### Webhook JSON Payload (`defaults.webhook_url`)

Configure `defaults.webhook_url` (HTTPS required unless `ca.allow_insecure_acme: true`; optional `defaults.webhook_headers` supporting `vault://` / `env://` bearer tokens; HTTP redirects are blocked so headers are never forwarded) to receive a `POST` (`Content-Type: application/json`) containing the secret-free `PipelineResult` on every issuance, renewal, rollback, or error:

```json
{
  "name": "app.corp.example.com",
  "domains": [
    "app.corp.example.com"
  ],
  "action": "renewed",
  "reason": "ARI early renewal window active (starts 2027-02-22T00:00:00Z)",
  "old_serial": "4A91E7C02B3D8F1109E4A2C75D6B1803",
  "new_serial": "9F02C4A17E33B85D116A09E4C27F5B88",
  "not_after": "2027-05-23T06:30:12Z",
  "days_remaining": 89,
  "pre_audit_passed": true,
  "hook_executed": true,
  "live_verified": true,
  "live_serial_match": true,
  "live_target": "127.0.0.1:443",
  "rolled_back": false,
  "ari_window": {
    "start": "2027-02-22T00:00:00Z",
    "end": "2027-02-24T00:00:00Z"
  },
  "stages": [
    {"stage": 1, "name": "preflight", "status": "ok", "detail": "ARI early renewal window active (starts 2027-02-22T00:00:00Z)", "duration_ms": 48},
    {"stage": 2, "name": "acquire", "status": "ok", "detail": "issued serial 9F02C4A17E33B85D116A09E4C27F5B88 (chain length 2)", "duration_ms": 5830},
    {"stage": 3, "name": "pre_audit", "status": "ok", "detail": "staged chain order, trust, SAN coverage, and private key match verified", "duration_ms": 4},
    {"stage": 4, "name": "swap_deploy", "status": "ok", "detail": "activated generation 20270222T001512.104000000Z-7d8e9f01", "duration_ms": 8},
    {"stage": 5, "name": "reload_hook", "status": "ok", "detail": "reload hook succeeded", "duration_ms": 134},
    {"stage": 6, "name": "live_verify", "status": "ok", "detail": "confirmed live endpoint 127.0.0.1:443 serving exact serial 9F02C4A17E33B85D116A09E4C27F5B88", "duration_ms": 22},
    {"stage": 7, "name": "commit", "status": "ok", "detail": "committed renewed and pruned backups (keep=5)", "duration_ms": 3}
  ]
}
```

---

## Scenario 8 — Non-Root Centralized Certificate Hub & ACME Audit Logging (`peep_acme.log`)

Many enterprise teams operate a dedicated **central certificate hub** VM that requests certificates via DNS-01, pushes bundles to target servers or load balancers via SSH/API `post_hook` scripts, and verifies every remote TLS endpoint live on the wire — all **100% non-root** with no `sudo` and no privileged port bindings.

### 100% Non-Root Service Account Setup (`svc-peep-acme`)

Because `challenge: dns-01` validates domain ownership through outbound DNS/API requests, `peep acme` never binds privileged ports (`:80` or `:443`) and never needs `root`. Provision a dedicated POSIX service account (`svc-peep-acme`) with isolated ownership over state, staged outputs, and logs:

```bash
# One-time host directory provisioning (run by admin)
useradd --system --shell /usr/sbin/nologin --create-home svc-peep-acme
install -d -o svc-peep-acme -g svc-peep-acme -m 0750 /opt/peep-acme /opt/peep-acme/logs
install -d -o svc-peep-acme -g svc-peep-acme -m 0700 /opt/peep-acme/state /opt/peep-acme/out
```

- **`/opt/peep-acme/state` (`0700`):** ACME account key (`0600`), leaf private keys (`0600`), archived generations, and state lockfile — readable **only** by `svc-peep-acme`.
- **`/opt/peep-acme/logs/peep_acme.log` (`0640`, dir `0750`):** Append-only ACME audit log — owner read/write, group read (add your SIEM/Splunk forwarder user to group `svc-peep-acme` for read-only log shipping while keeping `0700` private keys isolated), zero world access.

#### Central Hub `acme.yaml` Excerpt

```yaml
version: 1
state_dir: /opt/peep-acme/state
ca:
  directory: https://vault.corp.example.com:8200/v1/pki_int/acme/directory
  email: pki-ops@example.com
  ca_bundle: /etc/pki/corp-root-ca.pem
vault:
  addr: https://vault.corp.example.com:8200
  auth: approle
  ca_bundle: /etc/pki/corp-root-ca.pem
  role_id: env://VAULT_ROLE_ID
  secret_id: env://VAULT_SECRET_ID
dns:
  provider: rfc2136
  host: infoblox-grid.corp.example.com
  port: 53
  zone: corp.example.com
  tsig_key_name: peep-acme-tsig.
  tsig_secret: vault://secret/data/dns/infoblox#tsig_secret
  tsig_algorithm: hmac-sha256
defaults:
  key_alg: ecdsa-p256
  renew_before: 33%
  keep_backups: 5
  rollback_on_fail: true
  verify_retries: 3
  verify_delay: 2s
  hook_timeout: 60s
  log_file: /opt/peep-acme/logs/peep_acme.log # default: <state_dir>/peep_acme.log (or "off")
  log_format: text                            # text (logfmt) or json (JSONL for Splunk/SIEM)
certificates:
  - name: app.corp.example.com
    domains:
      - app.corp.example.com
    challenge: dns-01
    deploy:
      fullchain_path: /opt/peep-acme/out/app.corp.example.com.fullchain.pem
      key_path: /opt/peep-acme/out/app.corp.example.com.key
    post_hook: /opt/peep-acme/hooks/push-and-reload.sh
    verify_target: app.corp.example.com:443
    verify_sni: app.corp.example.com
```

#### Two Non-Root Scheduling Options on Linux (`systemd`)

**Option A — Per-User `systemd` Timer (`--user` + `loginctl enable-linger`, zero root runtime):**

Run as `svc-peep-acme` to write `~/.config/systemd/user/peep-acme-renew.{service,timer}` and enable the user timer. Have an admin enable lingering once so the user timer starts on boot without an interactive login session:

```bash
# One-time admin enablement for headless boot persistence
sudo loginctl enable-linger svc-peep-acme

# Installed and managed directly as svc-peep-acme (zero sudo)
peep acme schedule install \
  -c /opt/peep-acme/acme.yaml \
  --state-dir /opt/peep-acme/state \
  --log-file /opt/peep-acme/logs/peep_acme.log \
  --user --interval 12h --jitter 45m
```

**Option B — Privilege-Dropped System-Wide `systemd` Unit (`--service-user` / `--service-group`):**

Install a system-wide timer under `/etc/systemd/system` that executes `peep acme renew` strictly as `svc-peep-acme:svc-peep-acme` with `NoNewPrivileges=true` and `PrivateTmp=true` (preview anytime as a non-root user with `--dry-run`):

```bash
peep acme schedule install \
  -c /opt/peep-acme/acme.yaml \
  --state-dir /opt/peep-acme/state \
  --log-file /opt/peep-acme/logs/peep_acme.log \
  --service-user svc-peep-acme \
  --service-group svc-peep-acme \
  --interval 12h --jitter 45m --dry-run
```

Generated `/etc/systemd/system/peep-acme-renew.service` (mode `0644`):

```ini
[Unit]
Description=peep ACME certificate renewal
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=svc-peep-acme
Group=svc-peep-acme
ExecStart="/usr/local/bin/peep" acme renew --config "/opt/peep-acme/acme.yaml" --state-dir "/opt/peep-acme/state" --log-file "/opt/peep-acme/logs/peep_acme.log"
NoNewPrivileges=true
PrivateTmp=true
```

> `--service-user` and `--service-group` enforce strict POSIX identifier validation (`^[a-zA-Z0-9._-]+$`, max 64 chars) to block systemd unit-directive injection. `--service-group` requires `--service-user`, and neither flag can be combined with `--user`.

---

### ACME-Only Audit Logging (`peep_acme.log`)

Every `peep acme` lifecycle command (`test`, `register`, `issue`, `renew`, `rollback`, `revoke`, `daemon`) writes append-only, single-line audit records to `peep_acme.log` by default:

- **Strict ACME-only isolation:** Diagnostic commands (`peep <host>`, `peep scan`, `peep portscan`, `peep find-certs`) and `peep gen` **never** create, open, or write `peep_acme.log`.
- **Path resolution order:** `--no-log` -> `--log-file` -> `defaults.log_file` -> `PEEP_ACME_LOG_FILE` -> default `<state_dir>/peep_acme.log`.
- **Directory auto-append:** Passing an existing directory or trailing path separator (for example `--log-file /opt/peep-acme/logs/` or `log_file: /opt/peep-acme/logs`) automatically appends `peep_acme.log`.
- **Disabling:** Pass `--no-log` for a single invocation, or set `defaults.log_file: "off"` (also accepts `"none"` or `"/dev/null"`, including via `PEEP_ACME_LOG_FILE` or `--log-file`).
- **Permissions, sanitization & zero secrets:** Parent directories are created with mode `0750` and `peep_acme.log` is opened append-only with mode `0640` on Unix (and Owner/SYSTEM/Administrators-only NTFS DACLs on Windows). All values are sanitized to strict 7-bit printable ASCII — ANSI/OSC escapes are stripped, CR/LF/TAB characters are collapsed to single spaces so untrusted CA or hook error strings can never forge log lines, and any embedded PEM private key block is redacted to `[REDACTED-PRIVATE-KEY]`. Private keys, Vault tokens, TSIG secrets, DNS API tokens, EAB HMACs, and PKCS#12 passwords are **never** logged. `peep acme test` automatically verifies log writability (`logging / audit_log`) without leaving stray files.

#### `text` Format (Single-Line `logfmt`, Default)

Monitor rotations live with `tail -f /opt/peep-acme/logs/peep_acme.log`:

```text
timestamp=2026-12-24T06:30:01Z level=INFO cmd=test outcome=pass duration_ms=42 detail="passed=8 warned=0 failed=0"
timestamp=2026-12-24T06:30:12Z level=INFO cmd=issue cert=app.corp.example.com stage=preflight status=ok duration_ms=2 detail="no existing certificate found"
timestamp=2026-12-24T06:30:18Z level=INFO cmd=issue cert=app.corp.example.com stage=acquire status=ok duration_ms=6420 detail="issued serial 4A91E7C02B3D8F1109E4A2C75D6B1803 (chain length 2)"
timestamp=2026-12-24T06:30:18Z level=INFO cmd=issue cert=app.corp.example.com stage=pre_audit status=ok duration_ms=4 detail="staged chain order, trust, SAN coverage, and private key match verified"
timestamp=2026-12-24T06:30:18Z level=INFO cmd=issue cert=app.corp.example.com stage=swap_deploy status=ok duration_ms=7 detail="activated generation 20261224T063012.418902000Z-a1b2c3d4"
timestamp=2026-12-24T06:30:19Z level=INFO cmd=issue cert=app.corp.example.com stage=reload_hook status=ok duration_ms=412 detail="reload hook succeeded"
timestamp=2026-12-24T06:30:19Z level=INFO cmd=issue cert=app.corp.example.com stage=live_verify status=ok duration_ms=24 detail="confirmed live endpoint app.corp.example.com:443 serving exact serial 4A91E7C02B3D8F1109E4A2C75D6B1803"
timestamp=2026-12-24T06:30:19Z level=INFO cmd=issue cert=app.corp.example.com stage=commit status=ok duration_ms=3 detail="committed issued and pruned backups (keep=5)"
timestamp=2026-12-24T06:30:19Z level=INFO cmd=issue cert=app.corp.example.com outcome=issued serial=4A91E7C02B3D8F1109E4A2C75D6B1803 expires=2027-03-24T06:30:12Z days_remaining=89 target=app.corp.example.com:443 live_verified=true live_serial_match=true duration_ms=6872 detail="no existing certificate found"
```

#### `json` Format (Single-Line JSONL for Splunk / SIEM)

Enable JSONL with `defaults.log_format: json` or `--log-format json`:

```json
{"timestamp":"2026-12-24T06:30:19Z","level":"INFO","cmd":"issue","cert":"app.corp.example.com","stage":"live_verify","status":"ok","duration_ms":24,"detail":"confirmed live endpoint app.corp.example.com:443 serving exact serial 4A91E7C02B3D8F1109E4A2C75D6B1803"}
{"timestamp":"2026-12-24T06:30:19Z","level":"INFO","cmd":"issue","cert":"app.corp.example.com","outcome":"issued","serial":"4A91E7C02B3D8F1109E4A2C75D6B1803","expires":"2027-03-24T06:30:12Z","days_remaining":89,"target":"app.corp.example.com:443","live_verified":true,"live_serial_match":true,"duration_ms":6872,"detail":"no existing certificate found"}
{"timestamp":"2027-02-22T00:15:18Z","level":"ERROR","cmd":"renew","cert":"app.corp.example.com","outcome":"rolled_back","serial":"9F02C4A17E33B85D116A09E4C27F5B88","old_serial":"4A91E7C02B3D8F1109E4A2C75D6B1803","expires":"2027-05-23T00:15:12Z","days_remaining":89,"target":"app.corp.example.com:443","live_verified":false,"live_serial_match":false,"rolled_back":true,"duration_ms":10291,"detail":"ARI early renewal window active","error":"live wire verification failed for app.corp.example.com:443"}
```

---

### Central Hub Firewall & Port Requirements

When running `challenge: dns-01` from a centralized hub, **zero inbound internet or application ports are required**. Open only the egress flows needed by your CA, DNS provider, deployment hooks, and Stage 6 verification targets:

| Flow | Destination Example | Protocol / Port | Purpose |
|------|---------------------|-----------------|---------|
| **Vault PKI ACME & KV v2** | `vault.corp.example.com` | Outbound TCP `8200` (or `443` behind TLS proxy) | AppRole auth, `vault://` secret fetch, ACME directory, orders & RFC 9773 ARI |
| **Infoblox DNS-01** | `infoblox-grid.corp.example.com` | Outbound TCP `53` _(RFC 2136 TSIG + TXT poll)_ or TCP `443` _(NIOS WAPI REST)_ | Automated `_acme-challenge` TXT present, propagation check, and cleanup |
| **Active Directory DNS** _(if used)_ | `dc01.corp.example.com` | Outbound TCP `5986` _(WinRM HTTPS)_ or TCP `53` _(RFC 2136 + TXT poll)_ | Automated AD DNS TXT updates (`provider: msdns`) |
| **Remote Deploy (`post_hook`)** | Target hosts / load balancers / APIs | Outbound TCP `22` _(SSH/SFTP)_ or TCP `443` / `8443` _(appliance/K8s/orchestrator API)_ | Push deployed cert/key bundles and trigger service reloads |
| **Remote Live Verify (`verify_target`)** | `app.corp.example.com`, mail/DB/RDP endpoints | Outbound TCP `443` _(HTTPS)_, `587` _(SMTP)_, `5432` _(Postgres)_, `3389` _(RDP)_, `636` _(LDAPS)_, etc. | Stage 6 closed-loop live TLS wire serial verification and `status --live` drift checks |
| **Metrics / Webhooks** _(optional)_ | Prometheus scraper / alert receiver | Inbound TCP `9108` _(only with `daemon --metrics-addr`)_; outbound TCP `443` _(only with `webhook_url`)_ | Prometheus `/metrics` + `/healthz` scrape and JSON lifecycle notifications |

---

## See Also

- [ACME Config, Secret URI & Schema Reference](acme-config-reference.md)
- [Certificate Generation & Offline CSR Playbook (`peep gen`)](certificate-generation.md)
- Online Guides: [peepcli.com/guides/](https://peepcli.com/guides/)
