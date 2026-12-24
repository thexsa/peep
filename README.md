# 👀 peep — TLS diagnostics in plain English

[![Latest Release](https://img.shields.io/github/v/release/thexsa/peep?style=flat-square)](https://github.com/thexsa/peep/releases/latest)
[![Build](https://img.shields.io/github/actions/workflow/status/thexsa/peep/ci.yml?branch=main&style=flat-square&label=build)](https://github.com/thexsa/peep/actions)
[![Go Version](https://img.shields.io/github/go-mod/go-version/thexsa/peep?style=flat-square)](https://go.dev/)
[![License](https://img.shields.io/github/license/thexsa/peep?style=flat-square)](LICENSE)
[![Downloads](https://img.shields.io/github/downloads/thexsa/peep/total?style=flat-square)](https://github.com/thexsa/peep/releases)
[![Homebrew](https://img.shields.io/badge/homebrew-thexsa%2Ftap%2Fpeep-FBB040?style=flat-square&logo=homebrew)](https://github.com/thexsa/homebrew-tap)
[![Docs](https://img.shields.io/badge/docs-peepcli.com-34D399?style=flat-square)](https://peepcli.com/)

peep is a TLS diagnostic tool for support engineers, SREs, platform folks, and anyone who is tired of pretending hex dumps are a personality. It peeps into TLS handshakes & certificate chains, & tells you what's broken in plain English, instead of cryptographic cave paintings — because _"PKIX path building failed"_ was not helpful.

**Inspect TLS certs, X.509 SANs & wire-order chains from your terminal:** [peep CLI Guide, `openssl s_client` Comparisons & Reference](https://peepcli.com/)

![peep demo](demo.gif)

---

## Why peep?

Because `openssl s_client` was designed for cryptographers, not for the person at 2 AM trying to figure out why the load balancer is returning the wrong cert.

| The Problem | peep |
|-------------|------|
| `openssl s_client -connect host:443 -servername host < /dev/null 2>/dev/null \| openssl x509 -noout -text` | `peep host` |
| "PKIX path building failed" | "Missing intermediate cert — the server needs to send it" |
| "unable to get local issuer certificate" | "Chain verification failed — here's exactly which cert is wrong and why" |
| SMTP STARTTLS: add `-starttls smtp` and pray | `peep mail.company.com:587` |
| RDP certs: ❌ openssl can't even | `peep rdp-server:3389` just works |
| Manually checking OCSP, CRL, CT, ciphers separately | `peep scan host` checks everything in one shot |
| "It works in Chrome" (because Chrome does AIA chasing) | peep shows what `curl`, Go, Java, and Python actually see |
| "It passed on Windows" (legacy Common Name fallback with no SANs) | peep deterministically flags missing SANs & CN-only certs across every OS |
| Output designed for robots | Output designed for humans (with `--json` for the robots too) |
| No fix recommendations | `peep --explain host` tells you exactly what to do (including AIA `curl`/`openssl` commands) |
| Testing an unrouted IP or origin behind a CDN (`curl --resolve`) | `peep api.example.com --connect-to 192.0.2.10` or `peep 192.0.2.10 --sni api.example.com` |
| Checking if `fullchain.pem` is reversed or matches `privkey.pem` | `peep ./fullchain.pem --key ./privkey.pem` (100% offline pre-flight) |
| Catching one load-balancer node serving an old cert | `peep web1.example.com web2.example.com web3.example.com` (certificate drift check) |
| CI/CD certificate health & renewal gates | `peep --fail --min-days 30 api.example.com` (exits `2` on threshold breach) |

**Zero dependencies. Zero telemetry. Single binary. Runs locally.**

---

## Try These

After installing, try these against [badssl.com](https://badssl.com) to see peep in action:

```bash
# Self-signed cert — watch peep roast it
peep self-signed.badssl.com

# Expired cert — see exactly when it died
peep expired.badssl.com

# Wrong hostname — SNI mismatch
peep wrong.host.badssl.com

# Missing SANs — legacy Common Name fallback (rejected by modern browsers & TLS stacks)
peep no-subject.badssl.com

# Missing intermediate — the "works in Chrome but breaks everywhere else" problem
peep incomplete-chain.badssl.com

# Get explanations and fix recommendations for every finding
peep incomplete-chain.badssl.com --explain

# Full deep scan — ciphers, OCSP, CRL, CT logs, TLS version probing
peep scan google.com

# SMTP with STARTTLS
peep smtp.gmail.com:587

# Check TCP connectivity (no TLS)
peep -c example.com:3389

# Scan common ports for open TCP connections
peep portscan example.com

# Test a specific backend IP directly or override SNI
peep api.example.com --connect-to 192.0.2.10
peep 192.0.2.10:443 --sni api.example.com

# Offline pre-flight: inspect local PEM/DER bundle order, SANs & private-key match
peep ./fullchain.pem --key ./privkey.pem --sni api.example.com

# CI/CD gate: exit code 2 if status is fail or any chain cert has < 30 days left
peep --fail --min-days 30 example.com

# Multi-host batch inspection & load-balancer certificate drift check
peep web1.example.com web2.example.com web3.example.com

# See graduated examples for any command (simple → advanced → JSON + jq)
peep --examples
peep scan --examples
```

---

## Installation

### Homebrew (macOS / Linux)

```bash
brew install thexsa/tap/peep
```

Installs both the `peep` binary and the `man peep` Unix manual page.

### Quick Install (macOS / Linux / AIX)

```bash
curl -sSfL https://raw.githubusercontent.com/thexsa/peep/main/install.sh | sh
```

Detects your OS and architecture, downloads the latest release, verifies the SHA-256 checksum, asks where you'd like to install, and installs the verified `man peep` manual page into the matching `share/man/man1/` directory.

### Quick Install (Windows PowerShell — No Admin Required)

```powershell
irm https://raw.githubusercontent.com/thexsa/peep/main/install.ps1 | iex
```

Detects Windows `amd64` or `arm64` (even under x64 emulation), verifies the SHA-256 checksum against `checksums-sha256.txt`, installs `peep.exe` to `%LOCALAPPDATA%\Programs\peep` (override with `$env:PEEP_INSTALL_DIR`), and adds it to your **user-level** `PATH` — no Administrator / UAC elevation required.

### Go Install

```bash
go install github.com/thexsa/peep/cmd/peep@latest
```

Requires Go 1.23+.

### Download a Binary

Grab the latest binary for your platform from the [Releases](https://github.com/thexsa/peep/releases) page:

| Platform | Binary |
|----------|--------|
| macOS (Apple Silicon) | `peep-darwin-arm64` |
| macOS (Intel) | `peep-darwin-amd64` |
| Linux (x86_64) | `peep-linux-amd64` |
| Linux (ARM64) | `peep-linux-arm64` |
| Linux (ppc64le) | `peep-linux-ppc64le` |
| AIX (ppc64) | `peep-aix-ppc64` |
| Windows (x86_64) | `peep-windows-amd64.exe` |
| Windows (ARM64) | `peep-windows-arm64.exe` |

```bash
# Download, make executable, add to PATH (example for macOS ARM)
curl -LO https://github.com/thexsa/peep/releases/latest/download/peep-darwin-arm64
chmod +x peep-darwin-arm64
sudo mv peep-darwin-arm64 /usr/local/bin/peep
```

**Windows (standalone `.exe`):** If you download `peep-windows-amd64.exe` (or `peep-windows-arm64.exe`) directly — or upgrade from an older standalone binary (`v0.7.0` and earlier) — `peep` automatically detects on first run and during `peep update` if `peep.exe` is not yet on your user `PATH`, explains what `install.ps1` does, and offers to set up `%LOCALAPPDATA%\Programs\peep\peep.exe` + user `PATH` for you (no Administrator rights required). You can also trigger this anytime with `peep update --install`.

### Build from Source

Requires **Go 1.23+**. No CGO, no OpenSSL, no external dependencies.

```bash
git clone https://github.com/thexsa/peep.git
cd peep
make build       # Reproducible -trimpath build for your platform → ./peep
make install     # Build and install binary + docs/peep.1 under PREFIX (default /usr/local)
make build-all   # Cross-compile all 8 release platforms (-trimpath) → dist/

# Or build directly with go build:
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o peep ./cmd/peep
```

_(On IBM AIX `ppc64`, omit `-s -w` because AIX XCOFF binaries cannot be stripped. On any OS — including Windows — you can always read the embedded manual via `peep man`, or run `peep man --install` on Unix to install `man peep` on demand.)_

---

## Features

### 🔍 Smart Protocol Detection
Just give peep a host and port. It figures out the rest.

| Port | Protocol | What peep does |
|------|----------|----------------|
| 443 / 8443 | HTTPS | Direct TLS handshake (also `465` SMTPS, `853` DoT, `990` FTPS, `5986` WinRM) |
| 587/25 | SMTP | STARTTLS upgrade |
| 3389 | RDP | X.224 negotiation → TLS _(where openssl fails!)_ |
| 636 | LDAPS | Direct TLS |
| 389 | LDAP | ASN.1 BER STARTTLS extended operation (`1.3.6.1.4.1.1466.20037`) |
| 993/995 | IMAPS/POP3S | Direct TLS |
| 21 | FTP | RFC 4217 `AUTH TLS` (with `AUTH SSL` fallback) |
| 110 | POP3 | `STLS` upgrade |
| 143 | IMAP | `CAPABILITY` + `STARTTLS` upgrade |
| 1433 | MSSQL | `[MS-TDS]` PreLogin negotiation + `0x12`-framed TLS handshake |
| 3306 | MySQL | v10 `CLIENT_SSL` check + SSL Request negotiation |
| 5432 | PostgreSQL | `SSLRequest` protocol |
| 5222 | XMPP | XML stream `STARTTLS` |

Override with `-P`/`--proto` when services run on non-standard ports, or route to a specific backend IP / override SNI without editing `/etc/hosts`:
```bash
peep -P smtp mailserver:2525
peep api.example.com --connect-to 192.0.2.10
peep 192.0.2.10:443 --sni api.example.com
```

### Offline PEM / DER Bundle & Private-Key Pre-Flight
Validate certificate bundles and private keys locally before reloading nginx, Envoy, or Kubernetes secrets — with zero network calls:
```bash
peep ./fullchain.pem
peep ./fullchain.pem --key ./privkey.pem --sni api.example.com
peep -f /etc/ssl/certs/service.der -k /etc/ssl/private/service.key
```
Preserves exact file certificate order (catching reversed `[Intermediate, Leaf]` files as `CHAIN_WRONG_ORDER`), checks SANs, expiry, embedded CT SCTs, and verifies RSA, ECDSA, and Ed25519 private keys (PKCS#8, PKCS#1, SEC1) without ever printing or serializing private key bytes.

### Multi-Host Batch & Certificate Drift Detection
Pass multiple hosts on the command line or via `--targets` (file or `-` stdin) to inspect a fleet concurrently and catch nodes serving stale leaf serials or divergent verdicts behind load balancers:
```bash
peep web1.example.com web2.example.com web3.example.com
peep --targets hosts.txt --fail --min-days 14
peep --targets hosts.txt --json | jq '{drift_detected, unique_serials, failed}'
```

### Passive ALPN, Mutual-TLS (mTLS) Detection & Exact AIA Hints
- **ALPN:** Direct TLS probes passively negotiate `h2` / `http/1.1` (with automatic non-ALPN retry fallback if a custom appliance rejects ALPN) and surface `ALPN` in CLI and `--json` output.
- **Mutual-TLS (mTLS):** Passively detects TLS `CertificateRequest` frames, distinguishing optional client auth (`MTLS_CLIENT_CERT_REQUESTED`) from mandatory client auth (`MTLS_CLIENT_CERT_REQUIRED`), decoding up to 16 `AcceptableCAs` Distinguished Names, and still capturing the server's certificate chain even when mandatory mTLS terminates the handshake.
- **Exact AIA Remediation:** When an intermediate CA is omitted on the wire or in a local bundle and an HTTP(S) AIA `CA Issuers` URL is present, `--explain` prints a sanitized `curl -sL '...' | openssl x509 -inform DER -outform PEM` command to download and append the exact intermediate without silently auto-chasing it during verification.

### 🔗 Chain of Trust Visualization
See exactly who signed what, whether the chain is complete, and what role each cert plays — with serial numbers and SHA-256 fingerprints.

### 📖 `--explain` Mode
Don't just show the problem — explain it, recommend a fix, and link to the relevant built-in docs:
```bash
$ peep --explain example.com

┃  [FAIL] No Issuing CA in Server Response
┃       The server did not include the issuing CA certificate ...
┃
┃       Why this matters:
┃       During the TLS handshake, the server is expected to send the
┃       complete certificate chain ...
┃
┃       Recommended fix:
┃       Add the issuing CA (intermediate) certificate to the server's
┃       cert chain. Concatenate them: cat leaf.crt intermediate.crt > fullchain.crt ...
┃
┃       📖 Learn more:  peep docs chain
```

### 📚 Built-in TLS Reference & Manual Page
Learn TLS concepts or read the full CLI manual without leaving the terminal (or browse the online guides at [peepcli.com](https://peepcli.com/)):
```bash
peep man                   # Full embedded manual page (works on every OS, including Windows)
peep man --install         # Install peep.1 on Unix so `man peep` works natively
peep docs                  # Table of contents
peep docs tls              # What is TLS?
peep docs certs            # Leaf vs Intermediate vs Root
peep docs chain            # How chain of trust works
peep docs ciphers          # Cipher suites explained
peep docs crl              # Certificate Revocation Lists
peep docs ocsp             # OCSP — stapled vs live, Must-Staple
peep docs aia              # AIA chasing & "works in Chrome" gotcha
peep docs verdicts         # Browser vs Service/API grading system
peep docs tls-handshake    # TLS 1.2 vs 1.3 handshake flows
peep docs starttls         # What STARTTLS is
peep docs rdp              # Why RDP certs are special
peep docs troubleshooting  # Common issues checklist
```

### 📊 JSON Output & Exit Codes
Pipe to `jq`, feed into monitoring, or gate deployments in CI/CD:
```bash
peep --json example.com | jq '.overall_status'
peep --json --explain example.com | jq '.warnings[].fix'
peep --fail --min-days 30 --json example.com | jq '{overall_status, verdicts}'
peep --targets hosts.txt --json | jq '{drift_detected, unique_serials, failed}'
peep scan --json example.com | jq '{ocsp: .ocsp.status_text, crl: .crl.status_text, crl_revoked: .crl.is_revoked}'
```

- **Unicode & ASCII Hygiene:** `--json` (`-j`) strips ANSI escape sequences, control characters, and decorative UI emoji/box-drawing while **preserving valid printable UTF-8** in X.509 certificate DNs (e.g., international Organization or Subject names). Combine `-j -p` (`--json --plain-text`) to enforce strict 7-bit ASCII across all JSON fields.
- **Exit Codes (`0` / `1` / `2`):**
  - **`0`:** Completed TLS diagnostic inspection (default behavior even when `overall_status` is `"fail"`, keeping `peep --json host | jq ...` pipelines intact, or when `--fail` / `--min-days` gates pass).
  - **`1`:** Operational, connection, file/key read/parse, or CLI validation error (unreachable target/probe failure, failed `-c` TCP check, invalid target/port/`--timeout`/`--min-days`, missing or encrypted `--key`/`--file`, `--save` error, `update` error, unknown `docs` topic, or any unreachable host in a multi-target batch).
  - **`2`:** Opt-in CI/monitoring gate tripped via `--fail` (`overall_status == "fail"`) and/or `--min-days <N>` (`CERT_EXPIRING_THRESHOLD`). Full human or `--json` output is emitted cleanly to stdout before exiting `2`.

### 💡 Contextual Examples (`--examples`)
Not sure how to use a command? Add `--examples` to any command for graduated usage examples — from simple to advanced — always ending with JSON + `jq` extraction queries:
```bash
peep --examples               # Examples for the root command
peep scan --examples           # Examples for deep scans
peep portscan --examples       # Examples for port scanning
peep find-certs --examples     # Examples for cert discovery
peep docs --examples           # Examples for the docs browser
peep update --examples         # Examples for self-update
```

### 🔒 CRL & Revocation Intelligence
The deep scan checks CRL revocation by fetching the Certificate Revocation List and verifying the certificate serial is not present.

**LDAP distribution points** (common with Microsoft AD CS) are automatically detected and skipped — peep will try HTTP endpoints instead and provide both `ldapsearch` (Linux/macOS/AIX) and `certutil -URL` (Windows) commands for manual verification from a domain-joined machine.

**TLS endpoint warnings**: If the CRL endpoint has a certificate error (e.g., hostname mismatch), peep still fetches and verifies the CRL data (it's signed by the CA, so transport-layer TLS isn't required for integrity), but warns you.

### 🌶️ Sarcastic Commentary
Every finding comes with rotating sarcastic remarks. Because debugging TLS should at least be entertaining.

### 🔄 Self-Update
peep checks for updates automatically (once every 24 hours) and notifies you after scan output:
```
  💡 Update available: v1.3.0 → v1.4.0 (run `peep update` to upgrade)
```

Update with a single command — peep auto-detects whether you installed via Homebrew or GitHub binary, verifies the SHA-256 checksum against `checksums-sha256.txt` before replacing binaries, and on Windows offers user-scope `peep.exe` + `PATH` setup if you're still running a standalone `peep-windows-*.exe`:
```bash
peep update              # Update to latest (SHA-256 verified)
peep update --check      # Just check, don't install
peep update --install    # Windows: run user-scope PATH setup (no admin required)
```

Disable automatic checks: set `PEEP_NO_UPDATE_CHECK=1` in your environment (checks are also automatically skipped in `--json` mode; set `PEEP_NO_INSTALL_PROMPT=1` on Windows to skip the interactive PATH setup offer).

---

## Usage

```bash
# Quick check (defaults to port 443)
peep example.com

# Specific port (always host:port format)
peep example.com:8443

# Detailed cert info cards (subject, issuer, key info, SANs, etc.)
peep -d example.com

# Base64 PEM encoded certs
peep -v example.com

# Raw x509 text output (like openssl x509 -text)
peep -r example.com

# Explain every issue with fixes and doc references
peep -e example.com

# JSON output (for scripting / CI/CD)
peep -j example.com
peep -j -e -v example.com

# Save certificates to PEM files (c/chain default, l/leaf, i/intermediate, r/root)
peep -s example.com              # full chain (default: c)
peep -s l example.com            # leaf certificate only
peep -s i example.com            # intermediate CA certificate(s)
peep -s r example.com            # root CA certificate(s) on the wire

# SMTP (auto-detects STARTTLS)
peep mail.example.com:587

# RDP (handles X.224 negotiation)
peep rdp-server.example.com:3389

# Force protocol on non-standard port
peep -P smtp mailrelay.internal:2525

# Plain text output (no color, no emoji — easy to copy/paste)
peep -p example.com

# Deep scan (cipher enumeration, OCSP staple + live, CRL, CT logs, SSL/TLS version probing)
peep scan example.com

# Deep scan with explanations and remediation advice
peep scan --explain example.com

# Check TCP connectivity (no TLS handshake)
peep -c example.com:3389

# Scan top 50 ports for open TCP connections
peep portscan example.com

# Scan top 50 ports and identify TLS certificates (protocol-aware)
peep find-certs example.com

# Skip trust store verification (for self-signed certs)
peep -i internal-server.local:443

# Override SNI or dial a specific backend IP directly
peep 192.0.2.10:443 --sni api.example.com
peep api.example.com --connect-to 192.0.2.10

# Inspect a local PEM/DER bundle offline and verify private-key match
peep ./fullchain.pem --key ./privkey.pem --sni api.example.com

# CI/CD health and 30-day renewal threshold gate (exits 2 if breached)
peep --fail --min-days 30 example.com

# Multi-host batch inspection and certificate drift check
peep web1.example.com web2.example.com web3.example.com
peep --targets hosts.txt

# Built-in docs & full manual page
peep docs certs
peep man
peep man --install && man peep

# Check for updates
peep update --check

# Update to latest version
peep update

# Contextual examples for any command
peep --examples
peep scan --examples
peep docs --examples
```

### All Flags

| Short | Flag | Description |
|-------|------|-------------|
| `-c` | `--connect` | TCP-only reachability test (no TLS handshake; honors `--connect-to`) |
| `-d` | `--details` | Show detailed cert info cards |
| `-e` | `--explain` | Explain each issue with fix recommendations and doc references |
| `-f <path>` | `--file <path>` | Inspect a local PEM bundle or DER certificate file offline (also auto-detected for `.pem`, `.crt`, `.cer`, `.der` paths) |
| `-h` | `--help` | Show help |
| `-i` | `--insecure` | Skip system trust store verification |
| `-j` | `--json` | JSON output for scripting (respects `-d`, `-v`, `-e`, and multi-target mode) |
| `-k <path>` | `--key <path>` | Local PEM or DER private key file path (RSA, ECDSA, Ed25519; PKCS#8, PKCS#1, SEC1) — verifies offline that it matches the leaf cert (key bytes are never printed or serialized) |
| `-p` | `--plain-text` | Clean 7-bit ASCII output — no color, no emoji, no Unicode (safe for CI logs, pipes, Windows `cmd.exe`, and AIX terminals) |
| `-P <proto>` | `--proto <proto>` | Force protocol: `tls`, `smtp`, `rdp`, `ldap`, `ftp`, `pop3`, `imap`, `mssql`, `mysql`, `postgres`, `xmpp` |
| `-r` | `--raw` | Raw x509 text output for each cert (like `openssl x509 -text`) |
| `-s` | `--save[=l\|i\|r\|c]` | Save cert PEM(s) to files: `l`/`leaf`, `i`/`intermediate`, `r`/`root`, `c`/`chain` (default when omitted); legacy numeric index & `all` also supported |
| `-t <sec>` | `--timeout <sec>` | Connection timeout in seconds (default: `5`) |
| `-v` | `--verbose` | Show base64 PEM encoded certs and raw x509 output |
| | `--ca-bundle <path>` | Path to CA certificate bundle (`.pem`, `.crt`, `.cer`, `.der`) — replaces system trust store |
| | `--connect-to <host[:port]>` | Override the TCP dial destination (backend IP or `host[:port]`) while keeping the target host for TLS SNI and SAN verification |
| | `--examples` | Show contextual usage examples with `jq` queries |
| | `--fail` | Exit with code `2` when overall diagnostic status is `fail` |
| | `--internal-ca` | Adjust grading for internal/private CA certs (skips SCT and 398-day checks) |
| | `--min-days <N>` | Require at least `N` days remaining on chain certificates (exits with code `2` if below) |
| | `--sni <hostname>` | Override TLS SNI `ServerName` and X.509 SAN verification hostname |
| | `--targets <path>` | Read newline-delimited targets from a file (or `-` for stdin) |

#### `--sni` vs `--connect-to`

| Flag | Changes TCP Dial Destination? | Changes TLS SNI & SAN Host? | Example |
|------|-------------------------------|-----------------------------|---------|
| `--connect-to <host[:port]>` | **Yes** — dials the given backend IP/host (reuses target port if omitted) | **No** — keeps the positional target host for SNI & SAN checks | `peep api.example.com --connect-to 192.0.2.10` |
| `--sni <hostname>` | **No** — dials the positional target as given | **Yes** — sends this hostname in ClientHello SNI and validates leaf SANs against it | `peep 192.0.2.10:443 --sni api.example.com` |

Use `--connect-to` like `curl --resolve` when you know the logical domain and want to hit a specific backend IP; use `--sni` when targeting an IP directly (or checking SANs against an offline file like `peep ./fullchain.pem --sni api.example.com`). Both flags can be combined when the dial backend and virtual host both differ from the target argument.

#### Commands & Subcommands

| Command | Description |
|---------|-------------|
| `peep <host>[:<port>] [host2...]` | Quick TLS inspection, offline PEM/DER pre-flight, or multi-host batch & certificate drift check |
| `peep scan <host>` | Deep scan with cipher enumeration, OCSP, CRL, CT logs |
| `peep portscan <host>` | TCP connect scan (top 50 ports by default, `--full` for all) |
| `peep find-certs <host>` | Protocol-aware certificate discovery across ports |
| `peep docs [topic]` | Built-in TLS reference |
| `peep man [--install \| --roff]` | Display the embedded full manual page (or install `man peep` on Unix with `--install`) |
| `peep update` | Update peep to the latest version (SHA-256 verified; alias: `peep upgrade`) |
| `peep update --check` | Check for updates without installing |
| `peep update --force` | Force update even if already on latest version |
| `peep update --install` | Run Windows user-scope `peep.exe` + `PATH` setup (no admin required) |
| `peep version` | Show version, install method, and platform |
| `peep completion --install` | Install shell tab-completion (zsh, bash, fish, PowerShell) |

### Flag Combinations
Flags work in any order and combine freely:
```bash
peep -j -e -v example.com              # Full JSON with explanations and PEM certs
peep -d -j example.com                 # JSON with detailed cert info
peep -d -e example.com                 # Detailed cert cards with issue explanations
peep -p -e example.com                 # Copy/paste-friendly 7-bit ASCII with explanations
peep -s l example.com                  # Save the leaf cert PEM
peep -c -j example.com:443             # TCP connect test with JSON output
```

---

## Internal/Private CA Support

When scanning certificates signed by internal or private CAs (like Microsoft AD CS), peep automatically detects private CA characteristics using a confidence scoring system. In standard mode, it shows a **CA Origin Assessment** block with evidence when a non-public CA is suspected.

### `--internal-ca`

Explicitly tell peep the certificate is from an internal CA. This adjusts grading:
- **SCT warnings** are suppressed (internal CAs don't participate in Certificate Transparency)
- **398-day validity warnings** are skipped (internal CAs commonly issue longer-lived certs)
- The CA origin assessment block is hidden
- **Missing SANs / CN-only fallback are still strictly enforced** — modern browsers (Chrome, Edge, Firefox, Safari) and TLS stacks (Go, Rustls, OpenSSL) reject SAN-less certificates even from private/enterprise CAs

```bash
# Scan an internal server — skip public-CA-only checks
peep scan intranet.corp.local --internal-ca

# Combine with --insecure if the root CA isn't in your system store
peep scan intranet.corp.local --internal-ca --insecure
```

### `--ca-bundle`

Replace the system trust store with a custom CA certificate bundle. Works like `curl --cacert` — the specified file becomes the **only** trusted root(s).

Supports `.pem`, `.crt`, `.cer` (PEM-encoded) and `.der` (DER-encoded) files.

```bash
# Verify against your organization's root CA
peep scan mail.corp.local --ca-bundle /path/to/corp-root-ca.pem

# Combine with --internal-ca for proper grading
peep scan mail.corp.local --ca-bundle /path/to/corp-root-ca.crt --internal-ca
```

---

## Privacy & Telemetry

**peep does not collect telemetry, analytics, or usage data.**

The only outbound network requests peep makes are:

1. **TLS connections** to the host you're scanning (that's the whole point)
2. **TCP connections** to ports on the target host (when using `portscan` or `find-certs` / `find-cert` / `-c`)
3. **OCSP/CRL checks** to the CA's responder (in `scan` mode only, to verify revocation status)
4. **Update checks** to the GitHub Releases API (once every 24 hours; skipped automatically in `--json` mode or disabled with `PEEP_NO_UPDATE_CHECK=1`)

No hostnames, certificates, private keys, scan results, or any other data is sent anywhere. Ever. Offline certificate and key checks (`peep ./fullchain.pem --key ./privkey.pem`) open zero network sockets and never print or serialize private key bytes. peep is a local tool that runs on your machine and talks only to the hosts you point it at.

---

## Shell Autocompletion

peep supports tab-completion for bash, zsh, fish, and PowerShell. This is optional — peep works fine without it.

Autocompletion lets you tab-complete commands and flags:
```
peep do<TAB>     →  peep docs
peep --ex<TAB>   →  peep --explain
```

#### Auto-Install (recommended)

One command — peep detects your shell and sets everything up:
```bash
peep completion --install
```

This will:
- Detect your current shell (zsh, bash, fish, or PowerShell)
- Write the completion script to `~/.peep/completions/`
- Append the necessary source line to your shell's rc file (`.zshrc`, `.bashrc`, etc.)
- **Never overwrite** — only appends if not already present
- Running it again is safe (idempotent)

You can also specify the shell explicitly:
```bash
peep completion zsh --install
peep completion bash --install
peep completion fish --install
peep completion powershell --install
```

**Windows / PowerShell:** `peep completion --install` appends to your `$PROFILE`. If you get an execution policy error, run:
```powershell
Set-ExecutionPolicy RemoteSigned -Scope CurrentUser
```

#### Manual Setup (alternative)

If you prefer to manage it yourself, generate the script to stdout:
```bash
peep completion zsh          # print to stdout
peep completion bash         # print to stdout
peep completion fish         # print to stdout
peep completion powershell   # print to stdout
```

> **Note:** Autocompletion requires `peep` to be in your `$PATH` (not just `./peep`). See the [Installation](#installation) section.

---

## Why Not Just Use OpenSSL?

| Task | openssl | peep |
|------|---------|------|
| Check a cert | `openssl s_client -connect host:443 -servername host < /dev/null 2>/dev/null \| openssl x509 -noout -dates` | `peep host` |
| Scan ports / find certs | ❌ _Use nmap_ | `peep portscan` / `peep find-certs` |
| Check SMTP cert | `openssl s_client -connect host:587 -starttls smtp` | `peep host:587` |
| Check RDP cert | ❌ _Can't_ | `peep host:3389` |
| See the chain | `openssl s_client -connect host:443 -showcerts` | `peep host` |
| Understand what's wrong | _Read the hex and figure it out_ | _peep tells you in English_ |
| Get fix recommendations | ❌ _Nope_ | `peep --explain host` |
| JSON for CI/CD | _Roll your own parser_ | `peep --json host` |

---

## Technical Details

- **100% Go** — no CGO, no OpenSSL, no external runtime dependencies
- **Single binary** — download and run, nothing to install
- **Cross-platform** — macOS (ARM + Intel), Linux (amd64, arm64, ppc64le), AIX (ppc64), Windows (amd64, arm64), FreeBSD (`go install` / source)
- **CLI framework** — [spf13/cobra](https://github.com/spf13/cobra) (Apache 2.0)
- **Terminal styling** — [charmbracelet/lipgloss](https://github.com/charmbracelet/lipgloss) (MIT)
- **Terminal width** — [golang.org/x/term](https://pkg.go.dev/golang.org/x/term) (BSD-3-Clause)
- **Online docs & guides** — [peepcli.com](https://peepcli.com/)

<details>
<summary>Easter Eggs (Hidden Themed Aliases)</summary>

For fun, `peep` also accepts seven hidden themed flag aliases alongside their canonical flags:

| Hidden Alias | Canonical Flag |
|--------------|----------------|
| `--whytho` | `-e` / `--explain` |
| `--blindfold` | `-i` / `--insecure` |
| `--shades` | `-p` / `--plain-text` |
| `--stare` | `-v` / `--verbose` |
| `--polaroid` | `-s` / `--save` |
| `--blink` | `-t` / `--timeout` |
| `--show-me` | `--examples` |

</details>

---

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, project structure, and PR guidelines.

Please read our [Code of Conduct](CODE_OF_CONDUCT.md) before contributing.

---

## License

Apache 2.0 — see [LICENSE](LICENSE) for the full text.

---

_Built with Go — no OpenSSL required._
