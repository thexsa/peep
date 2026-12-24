# Security Policy

## Supported Versions

| Version        | Supported |
| -------------- | --------- |
| Latest release | Yes       |
| Older versions | No        |

Only the latest release receives security fixes. If you're on an older version, please update before reporting.

## Reporting a Vulnerability

Please report security vulnerabilities privately using GitHub Private Vulnerability Reporting:

[https://github.com/thexsa/peep/security/advisories/new](https://github.com/thexsa/peep/security/advisories/new)

Do **not** open a public GitHub Issue for security vulnerabilities.

Please include:

- **Description** of the vulnerability and affected component
- **Steps to reproduce** the issue (minimal PoC or test case if possible)
- **Affected version** of peep and operating system
- **Impact assessment** — what can an attacker achieve?

## Response

We'll do our best to acknowledge reports within **72 hours**. Fix timelines depend on severity — critical issues get priority, lower-severity issues land in the next release.

## Disclosure

We follow **coordinated disclosure**. Once a fix is ready, we'll work with you on a reasonable timeline before any public disclosure. Please don't disclose vulnerabilities publicly before we've had a chance to address them.

## Scope

In-scope security surfaces for peep v1.0.0 include:

- **TLS, X.509, PKCS#7, and DNS wire parsing** — malicious TLS handshakes, STARTTLS/protocol negotiation responses, crafted X.509/CSR/PKCS#7/PEM/DER files, OCSP/CRL responses, or DNS wire/TSIG packets that cause crashes, hangs, unbounded resource use, or incorrect verification.
- **`peep gen` private key, CA, and trust-store handling** — key generation, PBES2/PKCS#12 encryption, file permissions/ACLs, atomic writes, CSR/CA signing validation, and OS trust-store installation (`peep gen trust`).
- **`peep acme` client, secrets, DNS-01, post-hooks, and schedule installers** — ACME protocol handling, HashiCorp Vault (`vault://`) and secret resolution, DNS-01 providers (RFC 2136/TSIG, Infoblox, Microsoft AD DNS/WinRM, Cloudflare, Route 53, DigitalOcean, GCP, hook), post-renewal hook execution, state/rollback integrity, and OS schedule installers (`systemd`, `cron`, `launchd`, Windows `schtasks`).
- **ACME challenge listeners** — temporary HTTP-01 (`:80`) and TLS-ALPN-01 (`:443`) challenge listeners and webroot challenge file handling.
- **`peep acme daemon` HTTP endpoints** — the optional Prometheus `/metrics` and `/healthz` listener exposed in daemon mode.
- **Self-update and installer integrity** — `peep update`, `install.sh`, and `install.ps1` checksum verification, redirect handling, and binary replacement.

If you find a vulnerability in any of these areas, please report it privately via the advisory link above.
