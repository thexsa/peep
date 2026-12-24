# Changelog

All notable changes to peep will be documented in this file.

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
