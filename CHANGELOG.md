# Changelog

All notable changes to peep will be documented in this file.

## [1.2.0] - 2026-12-28

> **Beta Note:** `peep gen` and `peep acme` remain in **Beta** in v1.2.0. Verify generated artifacts offline with `peep <file>` and validate ACME configurations with `peep acme test`, `--staging`, and `--dry-run` before production cutover.

### Added
- **Pure-Go `SSLv2` & `SSLv3` Wire Probing Across All 11 Protocols (`peep scan`)** -- added pure-Go, zero-CGO raw wire probes for `SSLv2` (RFC 6176 / DROWN CVE-2016-0800, `PROBE_SSLV2`) and `SSLv3` (RFC 7568 / POODLE CVE-2014-3566, `PROBE_SSLV3`) across Direct TLS and all 10 application-protocol framing layers, enumerating 24-bit SSLv2 cipher specs and 16-bit SSLv3 cipher suites with lossless `uint32` JSON suite IDs.
- **Cleartext `SSLv2` & `SSLv3` Certificate Chain Extraction Fallback (`peep <host>`)** -- automatically falls back to passive cleartext `ServerHello` and `Certificate` record parsing (`SSL_V2`, `SSL_V3`) when a legacy endpoint rejects TLS 1.0-1.3 handshakes, inspecting the full X.509 chain without executing deprecated SSLv2/SSLv3 key exchange or record encryption (48 active diagnostic finding codes total).

### Changed
- **Pre-`QUIT` TLS 1.3 `certificate_required` mTLS Peek on STARTTLS Mail & FTP** -- reads buffered post-handshake TLS 1.3 mTLS alerts via a 2-stage pre-`QUIT` peek on SMTP, FTP, POP3, and IMAP `STARTTLS` sessions so Windows Winsock TCP `RST` teardown races do not mask `MTLS_CLIENT_CERT_REQUIRED`.
- **`macos-26-intel` CI Matrix, Workflow Queue Hardening & Dependency Updates** -- migrated the macOS CI test runner to `macos-26-intel`, added `cancel-in-progress` concurrency and non-code `paths-ignore` filters across GitHub workflows, clarified ACME secret-URI variable names for CodeQL, and updated Go dependencies (`lipgloss v1.1.1`, `pflag v1.1.0`, `go-pkcs12 v0.8.0`) and SHA-pinned GitHub Actions.

## [1.1.0] - 2026-12-28

> **Beta Note:** `peep gen` and `peep acme` remain in **Beta** in v1.1.0. Verify generated artifacts offline with `peep <file>` and validate ACME configurations with `peep acme test`, `--staging`, and `--dry-run` before production cutover.

### Added
- **Hourly Conditional `ETag` Background Update Checks** -- switched from a static 24-hour check timer to a 1-hour conditional `If-None-Match` (`304 Not Modified`) GitHub Releases check with a 15-minute failure backoff and automatic skipping on offline local-file checks and `peep find-certs`.
- **Zero-Overhead TLS 1.3 Post-Handshake mTLS Detection Across All 11 Protocols** -- inspects buffered post-handshake TLS 1.3 records for `certificate_required` alerts across Direct TLS and all 10 application-protocol probes without opening a second connection.
- **GitHub CodeQL Scanning & Weekly Dependabot Updates** -- added `.github/workflows/codeql.yml` for Go code scanning on pushes, pull requests, and weekly schedules alongside `.github/dependabot.yml` for weekly Go module and GitHub Actions updates.

### Changed
- **Go 1.27.5 Toolchain, `golang.org/x/crypto v0.62.0` & Legacy Diagnostic `GODEBUG` Pins** -- upgraded `go.mod`, CI, and release workflows to Go 1.27.5 and `golang.org/x/crypto v0.62.0`, pinning `//go:debug tlssha1=1` and `//go:debug rsa1024min=0` in `cmd/peep/main.go` to preserve legacy TLS 1.0-1.2 SHA-1 and `<1024`-bit RSA diagnostic reachability.
- **Windows Single-Entry `PATH` Array Fix & `install.sh` Hardening** -- fixed single-entry user `PATH` string unwrapping in `install.ps1` and `peep update --install`, enforced `0:0` root file ownership via `install -m 0755` in `install.sh`, and added strict SemVer tag validation before constructing release download URLs.
- **CRL/OCSP SSRF Guard, OCSP Failover, RSA-PSS Grading & Private-CA Scoring** -- blocked loopback (`127.0.0.0/8`, `::1`, `localhost`) and link-local addresses across HTTP redirect hops during CRL and OCSP fetches, added OCSP responder failover across multiple AIA URLs, graded RSA-PSS signatures accurately, accepted OpenSSL `TRUSTED CERTIFICATE` PEM blocks, and refined macOS/Linux private-CA confidence scoring.
- **Protocol Probe Hygiene & Non-HTTP Implicit-TLS ALPN Gating** -- updated SMTP `STARTTLS` greetings to RFC 6761 `EHLO peep.localhost`, decoded MySQL handshake error packets, handled self-closing XMPP `<features/>` stanzas, and omitted HTTP `h2`/`http/1.1` ALPN offers on non-HTTP implicit-TLS ports.
- **Explicit `CipherSuites` Probing in `peep scan`** -- populated explicit `tls.Config.CipherSuites` lists during `peep scan` cipher enumeration, restoring static-RSA and 3DES detection, filtering suites by valid TLS 1.0-1.2 protocol bounds, and recording TLS 1.3 IANA cipher suite IDs.
- **`peep gen` 3-Tier+ CA Chain Validation, CSR Key-Strength Checks & Linux Trust Rollback (Beta)** -- validates `IsCA`, `KeyUsageCertSign`, and nested Extended Key Usage constraints across full 3-tier+ CA signing chains, enforces minimum key-strength bounds on CSR generation and signing, caps `Days` against integer overflow, and rolls back copied CA files if a Linux trust-anchor update command fails.
- **`peep acme` Rate-Limit-Safe First-Issuance Resume, Audit-Log Hardening & DNS-01 Fixes (Beta)** -- resumes uncommitted first-time issuances without re-ordering against ACME rate limits if reload or live verification fails prior to initial state commit, enforces symlink-safe `0640` permissions on `peep_acme.log`, defaults Infoblox WAPI to HTTPS (`allow_insecure_http` opt-in) with bracketed IPv6 URLs, signs AWS Route 53 requests against `us-east-1` SigV4, escapes systemd `$$` arguments and supports fractional-hour timers, and parses UTF-8 hook binary paths cleanly.
- **Subcommand-Safe `--save` Flags & Non-Nil JSON Slices** -- isolated root `--save` flag state across subcommands and initialized empty slice fields so `--json` output emits `[]` rather than `null`.

### Removed
- **Unnegotiable `SSLv3` Probe Entry & Unemitted `CERT_VALIDITY_PERIOD` Code** -- removed the unnegotiable `SSLv3` / `PROBE_SSLV3` version-probe row and the unemitted `CERT_VALIDITY_PERIOD` finding code, keeping 44 active diagnostic finding codes.

## [1.0.0] - 2026-12-23

> **Beta Note:** `peep gen` and `peep acme` debut in v1.0.0 as **(Beta)** features. Verify generated artifacts offline with `peep <file>` and validate ACME configurations with `peep acme test`, `--staging`, and `--dry-run` before production cutover.

### Added
- **Pure-Go Key, CSR, Self-Signed, CA, Signing, Bundle & Trust Generation (`peep gen`) (Beta)** -- added `peep gen {init, key, csr, self-signed, ca, sign, bundle, trust}` to generate ECDSA (P-256/P-384/P-521), Ed25519, and RSA (2048/3072/4096) keys with atomic `0600` permissions and optional PKCS#8 PBES2 encryption, PKCS#10 CSRs with typed SANs and `--from-cert` / `--from-live` renewal cloning, self-signed certificates (`server`, `client`, `mtls`, `code-signing`) with automatic offline self-audit, 2-tier Root/Intermediate CAs with `pathlen` and X.509 Name Constraints (`--permitted-domain`, `--excluded-domain`), CSR signing and one-step leaf minting (enforcing `CA:FALSE` and wire-order fullchains), `fullchain`/`haproxy`/`der`/`p12` (modern AES-256 and `--legacy` 3DES/SHA-1) bundling, and opt-in OS trust-store management (`peep gen trust install|uninstall` with `--dry-run` and `--user`) with no OpenSSL runtime dependency.
- **Enterprise `peep gen` Workflows: Org/Team Defaults, MS AD CS Helper, Live Endpoint Cloning & PKCS#7 `.p7b` Support (Beta)** -- added reusable Subject defaults and named team OU profiles (`peep gen init`, `~/.config/peep/gen.yaml` / `gen.json`, `PEEP_GEN_CONFIG`, `--config`, `--team` / `--subject-profile`, `--no-config` across `csr`, `self-signed`, `ca`, and `sign`); Microsoft AD CS Web Enrollment `san:...` Additional Attributes and clean CSR PEM output (`--adcs`, `--print-csr`, plus `adcs_attributes` during offline CSR inspection); live TLS endpoint renewal cloning (`peep gen csr --from-live <host[:port]>` with automatic key algorithm detection and weak-key upgrades onto a fresh `0600` key); and native PKCS#7 (`.p7b`/`.p7c`, PEM/DER/indefinite-length BER) offline chain inspection (`peep ./certnew.p7b`) and `peep gen bundle` unpacking.
- **Offline PKCS#10 CSR Inspection & Private-Key Matching (`peep ./app.csr -k ./app.key`)** -- auto-detects local `.csr` / `.req` and PEM/DER PKCS#10 CSR files offline, verifying the Proof-of-Possession signature, Subject, DNS/IP/URI/email SANs, public key strength, SPKI SHA-256 fingerprint/pin, and optional `-k`/`--key` private-key match with full `--json`, `-p`, and `--fail` (exit code 2) support.
- **Closed-Loop Enterprise ACME Automation (`peep acme`) (Beta)** -- added `peep acme {init, test, register, issue, renew, status, rollback, revoke, daemon, schedule}` supporting dual YAML (`acme.yaml`) and JSON (`acme.json`) configs, 6 starter presets (`vault-infoblox-tsig`, `vault-infoblox-wapi`, `vault-msdns`, `letsencrypt-http01`, `letsencrypt-cloudflare`, `letsencrypt-route53`), and both declarative config-backed and imperative CLI workflows.
- **In-Memory HashiCorp Vault Secret Resolution (`vault://`, `env://`, `file://`)** -- resolves ACME EAB keys, DNS API tokens, Infoblox credentials, TSIG secrets, and PKCS#12 passwords strictly in memory (zeroing sensitive buffers on completion, never writing `.ini` files or printing secrets) using HashiCorp Vault AppRole, Token, or Kubernetes ServiceAccount JWT authentication with automatic KV v1/v2 detection.
- **Native Enterprise & Cloud DNS-01 Providers & Challenges** -- supports HTTP-01 standalone, webroot, TLS-ALPN-01, and DNS-01 across Infoblox NIOS WAPI REST, RFC 2136 Dynamic DNS with RFC 8945 TSIG, Microsoft Active Directory DNS (`auto`, PowerShell/Kerberos, WinRM over HTTPS, and RFC 2136), Cloudflare, AWS Route 53, DigitalOcean, Google Cloud DNS, external `--dns-hook` executables, and `manual` mode, with CNAME alias delegation (`--dns-alias`) and authoritative TXT propagation polling.
- **7-Stage Closed-Loop Rotation Pipeline, RFC 9773 ARI & Automatic Rollback** -- executes pre-flight checks (SAN drift, RFC 9773 ACME Renewal Information early-renewal windows, percentage/duration renewal thresholds), ACME order acquisition, offline pre-audit (wire-order chain, SANs, trust store, key match), atomic file swap with archived backups and PEM/combined-PEM/PKCS#12 deployment, timeout-bounded reload hooks (`PEEP_*` environment variables), live TLS wire serial verification against `verify_target`, and automatic rollback with reload hook re-execution if reload or live verification fails.
- **ACME Pre-Flight Doctor, Live Drift Status, Prometheus Daemon & OS Schedules** -- added `peep acme test` for non-destructive Vault/ACME/DNS/hook/directory/audit-log verification, `peep acme status --live --fail --min-days <N>` for disk-vs-wire serial drift gating, `peep acme daemon --metrics-addr` exposing Prometheus `/metrics` (`peep_acme_cert_expiry_seconds`, `peep_acme_live_match`, `peep_acme_renewals_total`, `peep_acme_errors_total`) and `/healthz`, and `peep acme schedule {install, status, remove}` for native `systemd` timers, `launchd` plists, Windows Task Scheduler, and POSIX `crontab`.
- **ACME-Only Audit Logging (`peep_acme.log`) & Non-Root Centralized Hub Scheduling** -- added append-only, secret-free ACME lifecycle audit logging (`<state_dir>/peep_acme.log` default, mode `0640`, directory auto-append, single-line `text`/logfmt or `json`/JSONL, ANSI/CRLF/PEM-key sanitized, configurable via `--log-file`, `--log-format`, `--no-log`, `defaults.log_file`, `defaults.log_format`, and `PEEP_ACME_LOG_FILE`, strictly isolated from inspection and `peep gen` commands) and non-root centralized hub `systemd` scheduling (`peep acme schedule install --service-user <user> --service-group <group>` emitting `User=`, `Group=`, `NoNewPrivileges=true`, and `PrivateTmp=true` alongside `--user` + `loginctl enable-linger`).
- **Built-In `peep docs gen` & `peep docs acme` Offline Guides** -- added comprehensive offline reference topics covering PKI generation workflows **(Beta)** and enterprise ACME auto-rotation **(Beta)**, synchronized with `docs.json` and the embedded `peep.1` / `peep man` manual page.

### Changed
- **Hardened Release Pipeline (`verify` Gate in `.github/workflows/release.yml`)** -- added a dedicated pre-release `verify` job running `go vet ./...`, `go test -race -count=1 ./...`, `cmp -s docs/peep.1 internal/cli/manpage/peep.1`, and `python3 scripts/docs_versions.py --check` before building and publishing release artifacts.
- **Suppressed Background Update Checks in Automation Subcommands** -- `peep gen` and `peep acme` skip unsolicited 24-hour GitHub update checks and interactive Windows setup prompts so `--stdout` piping, air-gapped PKI runs, and cron/daemon renewals remain clean and deterministic.

## [0.10.1] -- 2026-12-23

### Changed
- **Removed Left-Side Vertical Pipe Borders for Clean Copy-Paste Output** -- removed the vertical pipe prefix (`┃`, `│`, and plain-text `|`) from `HeaderBorder`, `SectionBorder`, `CardBorder`, and lipgloss section styles so users can select and copy terminal output directly into tickets, PRs, and runbooks without stripping leading border characters.
- **Flush-Left PEM Output in `-v` / `--verbose` Mode** -- printed PEM certificate blocks without left-border prefixes and kept blank lines free of trailing spaces in `ApplyBorder` so copied PEM blocks paste directly into nginx, OpenSSL, or certificate files.

## [0.10.0] -- 2026-12-23

### Added
- **Cross-OS Manual Page (`man peep` & `peep man`)** -- added authoritative Unix `man(1)` page (`docs/peep.1`) installed via Homebrew (`man1.install`), `install.sh`, and `make install`, plus embedded `peep man` (`--install`, `--roff`) inside the single Go binary so the complete offline manual works on macOS, Linux, FreeBSD, IBM AIX, Windows, and `go install`.
- **Semantic Certificate Save Selectors (`-s` / `--save l|i|r|c`)** -- save `l`/`leaf`, `i`/`intermediate`, `r`/`root`, or `c`/`chain` (default) directly instead of memorizing numeric indices (existing numeric indices and `all` remain supported for backward compatibility).

### Changed
- **Aligned Chain-of-Trust Expiry Colors** -- aligned `formatChainExpiry` with `gradeExpiry` (`> 30` days green, `15-30` days yellow, `<= 14` days / expired / not-yet-valid red) so fresh 90-day ACME certificates render green consistently.
- **Minimal `--help`, Typed Flag Placeholders & Zero-Emoji Output** -- slimmed default `peep --help` with explicit flag hints (`--key path`, `--sni host`, `--connect-to addr`, `--min-days N`), hid `-f`/`--file`, `-r`/`--raw`, and themed Easter-egg aliases from default help (all remain fully functional and documented in `man peep` and `README.md`), stripped remaining emojis across CLI/UI/docs/probes, and synced `docs.json`.
- **Rebranded `peepcli.com` & 10-Use-Case Guides** -- migrated docs to `https://peepcli.com/` with the Obsidian & Muted Lavender theme, adaptive monochrome `p_` monogram icon, static Open Graph card, and 10 `openssl`/`nmap` replacement playbooks under `/guides/`.

## [0.9.0] -- 2026-12-23

### Added
- **SNI & Connect-Address Overrides (`--sni <hostname>` and `--connect-to <host[:port]>`)** -- override the TLS `ServerName` and X.509 SAN verification target (`peep 192.0.2.10:443 --sni api.example.com`) or dial a specific backend IP/host[:port] directly while keeping the logical hostname for SNI and SAN verification (`peep api.example.com --connect-to 192.0.2.10`), threaded across `peep`, `peep scan`, `peep -c`, multi-target batches, cipher enumeration, and all 11 protocol probes.
- **Offline PEM / DER Bundle & Private-Key Match Pre-Flight (`-f` / `--file` and `-k` / `--key`)** -- inspect local PEM bundles (preserving exact file certificate order, including reversed `[Intermediate, Leaf]` detection) and DER certificates offline with zero network calls (`peep ./fullchain.pem` or `peep -f bundle.pem`), plus cryptographic RSA/ECDSA/Ed25519 private-key public-key match verification (`--key ./privkey.pem`, `CERT_KEY_MISMATCH`) across PKCS#8, PKCS#1, and SEC1 keys without ever printing or serializing private key bytes.
- **Exact AIA (`IssuingCertificateURL`) Download Hint** -- when an intermediate CA certificate is omitted on the wire or in a bundle and an HTTP(S) Authority Information Access `CA Issuers` URL is present, `--explain` outputs a sanitized, POSIX single-quoted `curl -sL '...' | openssl x509 -inform DER -outform PEM` remediation command without silently chasing or trusting the missing intermediate.
- **Passive ALPN (`h2` / `http/1.1`) & Mutual-TLS (mTLS) Detection** -- Direct TLS probes passively negotiate ALPN (`h2`, `http/1.1`) with automatic non-ALPN fallback retry for custom appliances, while `GetClientCertificate` / `VerifyPeerCertificate` hooks passively detect optional (`MTLS_CLIENT_CERT_REQUESTED`) and mandatory (`MTLS_CLIENT_CERT_REQUIRED`) client-certificate requests, decode up to 16 `AcceptableCAs` Distinguished Names, and recover the server's certificate chain even when mandatory mTLS aborts the handshake.
- **Opt-In CI & Monitoring Exit Thresholds (`--fail` and `--min-days <N>`)** -- exit with code `2` when `OverallStatus == fail` (`--fail`) or when any leaf/intermediate certificate has fewer than `N` days remaining (`--min-days <N>`, `CERT_EXPIRING_THRESHOLD`), while keeping operational/connection/CLI errors at exit code `1` and default completed inspections at exit code `0`.
- **Multi-Host Batch Inspection & Certificate Drift Detection (`peep host1 host2 ...` and `--targets <file|->`)** -- concurrently inspect multiple endpoints (or newline-delimited `--targets` files / `-` stdin) with deterministic input ordering, a fleet summary table, and a Certificate Drift Summary (`drift_detected`, `unique_serials`) catching mixed leaf serials/SHA-256 fingerprints or divergent verdicts behind load balancers.

## [0.8.1] — 2026-11-10

### Added
- **Guided Windows Non-Admin `peep.exe` + User `PATH` Setup** — on Windows, when running a standalone binary (such as `peep-windows-amd64.exe` after upgrading from `v0.7.0` or older, or from a fresh download) where `peep.exe` is not yet on `PATH`, `peep` explains what `install.ps1` does and offers to set up `%LOCALAPPDATA%\Programs\peep\peep.exe` + user-level `PATH` automatically (zero Administrator rights required):
  - Offered once on **first interactive run** (dismissing saves state in `~/.peep/windows_install.json` so normal commands never re-prompt).
  - Offered during **`peep update`** going forward whenever `peep.exe` is not yet installed on `PATH` (including when the current folder is read-only without admin privileges).
  - Triggerable anytime via **`peep update --install`** (with `PEEP_NO_INSTALL_PROMPT=1` opt-out for scripted environments).
- **Local Binary SHA-256 Reuse & Offline/GPO Fallback** — `install.ps1` now accepts `-SourceBinary` / `$env:PEEP_SOURCE_BINARY` to verify and reuse an already-downloaded local binary against `checksums-sha256.txt` without downloading twice, with an automatic pure-Go user-scope copy + `HKCU\Environment\Path` fallback when offline or restricted by Group Policy.

## [0.8.0] — 2026-11-10

### Added
- **Deterministic Missing-SAN & CN-Only Fallback Detection** (`CERT_MISSING_SANS`, `CERT_CN_ONLY`) — leaf certificates without DNS/IP Subject Alternative Names or relying on deprecated `CommonName` fallback are now flagged deterministically across all OSes (including Windows) and all commands/flags (`peep`, `peep scan`, `peep find-certs`, `-i`, `--internal-ca`, `--ca-bundle`, `-j`), with 28 dedicated sarcastic remarks.
- **Cross-OS Wire-Complete Chain & `SSL_CERT_FILE` / `SSL_CERT_DIR` Parity** — detects omitted intermediates even on multi-cert chains when macOS `SecTrust` or Windows `CryptoAPI` silently resolves missing intermediates via AIA or OS cache, honors `SSL_CERT_FILE` and `SSL_CERT_DIR` across all platforms (including macOS and Windows), and adds AIX `/opt/freeware/etc/ssl/certs/ca-bundle.crt` fallback.
- **Windows Non-Admin PowerShell Installer (`install.ps1`) & `windows/arm64` Builds** — supports native `amd64` and `arm64` Windows binaries, SHA-256 checksum verification, and user-level `%LOCALAPPDATA%\Programs\peep` + user `PATH` setup with zero Administrator/UAC privileges required; `install.sh` now also supports IBM AIX (`ppc64`).
- **Protocol-Aware Cipher Enumeration & Full IPv6 Target Parsing** — `peep scan` now enumerates TLS versions and cipher suites across all 11 protocols (STARTTLS, RDP X.224, PostgreSQL, MySQL, MSSQL, LDAP, FTP, IMAP, POP3, XMPP, and Direct TLS), honors `-v`/`--verbose` PEM + raw X.509 output, and supports bracketed and bare IPv6 targets across all commands.
- **Windows AD CS CRL Hint** — `peep scan` now renders both Unix `ldapsearch` and Windows `certutil -URL` commands for Active Directory `ldap://` CRL distribution points.

### Changed
- **Strict 7-bit ASCII & Zero-Emoji Guarantee for `-p` / `--plain-text` / `--shades`** — maps all verdicts (`[Browser]`, `[Service]`, `->`, `[OK]`, `[FAIL]`, `--`, `...`), strips ANSI CSI codes, suppresses `\r` progress spinners on non-TTY/plain-text streams, and enforces clean 7-bit ASCII across every command and output block.
- **Cross-OS Shell Autocompletion & Self-Update Hardening** — `peep completion --install` now detects Git Bash/MSYS2/Cygwin on Windows, `pwsh` on macOS/Linux, macOS `.bash_profile`, and AIX `ksh`; `peep update` cleans up leftover `.old` binaries on Windows and executes the newly installed binary path reliably across Windows, Linux, macOS, and AIX.
- **Port Scanner & Discovery Socket Resilience** — `portscan` and `find-certs` automatically tune `RLIMIT_NOFILE` on Unix (macOS, Linux, AIX, FreeBSD) and retry transient ephemeral socket exhaustion errors.

### Removed
- Removed deprecated hidden flag aliases `--lens`, `--gaze`, and `--knock` (base flags `-P`/`--proto`, `-d`/`--details`, and `-c`/`--connect` remain unchanged).

## [0.7.0] — 2025-08-21

### Added
- **Connectivity check** (`-c` / `--connect`) — TCP-only reachability test, like telnet or netcat but with peep's diagnostics. Supports JSON output.
- **Port scanning** (`peep portscan`) — TCP connect scan for discovering open ports. Normal mode scans the top 50 service ports; `--full` scans all 65,535 ports.
- **Certificate discovery** (`peep find-certs` / `find-cert`) — protocol-aware certificate scanning across ports. Uses correct handshake per port (STARTTLS, X.224, TDS, SSLRequest, etc.).
- **6 new protocol probes** — POP3 (STLS), IMAP (STARTTLS), MSSQL (TDS PreLogin TLS), MySQL (SSL negotiation), PostgreSQL (SSLRequest), and XMPP (STARTTLS).
- **System CA store path** — now displayed after chain verification in both pass and fail cases, showing which trust store was used.
- **Post-update "What's New"** — after updating, peep now shows a brief summary of what changed in the new version.

### Changed
- Smart Protocol Detection now supports 11 protocols (up from 5).
- Trust verification failure output now includes snarky remarks that reference the CA store path.

## [0.6.0] — 2025-07-15

### Added
- Dual-verdict system (Browser vs Service/API grading)
- Private CA auto-detection with confidence scoring
- OCSP Must-Staple support
- `--internal-ca` flag for internal/private CA grading adjustments
- `--ca-bundle` flag for custom CA trust store
