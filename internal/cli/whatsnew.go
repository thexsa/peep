package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/thexsa/peep/internal/ui"
)

// releaseNotes maps version strings to their "What's New" blurbs.
// Add a new entry for each release. The key is the version WITHOUT the "v" prefix.
// The blurb should be brief — detailed changelog is in CHANGELOG.md and on GitHub.
var releaseNotes = map[string]string{
	"1.2.0": `* Pure-Go, zero-CGO SSLv2 (DROWN CVE-2016-0800) & SSLv3 (POODLE CVE-2014-3566) wire probing across all 11 protocols in 'peep scan'
* Automatic cleartext ServerHello/Certificate chain extraction fallback in 'peep <host>' for legacy SSLv2/SSLv3-only endpoints
* Lossless uint32 JSON cipher suite IDs for 24-bit SSLv2 cipher specs & 48 active '--explain' diagnostic finding codes
* 2-stage pre-QUIT TLS 1.3 mTLS 'certificate_required' peek on SMTP, FTP, POP3 & IMAP STARTTLS (avoids Windows Winsock RST races)
* Updated dependencies ('lipgloss v1.1.1', 'pflag v1.1.0', 'go-pkcs12 v0.8.0') & CI runner hardening ('peep gen' and 'peep acme' remain in beta)`,
	"1.1.0": `* Go 1.27.5 & golang.org/x/crypto v0.62.0 build with legacy SHA-1 / <1024-bit RSA diagnostic GODEBUGs preserved
* Hourly conditional ETag ('304 Not Modified') background update checks (15m failure backoff; skipped on offline files & 'find-certs')
* Explicit weak/legacy cipher probing in 'peep scan', zero-overhead TLS 1.3 post-handshake mTLS detection & CRL/OCSP SSRF hardening
* Protocol & installer fixes: Windows single-entry user PATH array fix, hardened 'install.sh', RFC 6761 SMTP EHLO & non-HTTP ALPN gating
* Hardened 'peep gen' 3-tier+ CA chain/EKU checks, CSR key-strength validation & Linux trust rollback (beta)
* Hardened 'peep acme' rate-limit-safe first-issuance resume, '0640' audit logging, Infoblox HTTPS default & Route 53 SigV4 (beta)`,
	"1.0.0": `* Pure-Go PKI & certificate generation ('peep gen {init, key, csr, self-signed, ca, sign, bundle, trust}') with 'gen.yaml'/'--team' profiles, '--adcs', and '--from-live' cloning -- zero OpenSSL required (beta)
* Offline PKCS#10 CSR ('.csr'/'.req') and PKCS#7 ('.p7b'/'.p7c') chain inspection & private-key verification ('peep ./app.csr -k ./app.key --fail')
* Closed-loop enterprise ACME automation ('peep acme {init, test, register, issue, renew, status, rollback, revoke, daemon, schedule}') with '--service-user' and 'peep_acme.log' audit logging (beta)
* In-memory HashiCorp Vault ('vault://') secrets + native Infoblox WAPI/TSIG, Microsoft AD DNS, Cloudflare, Route 53, DigitalOcean & GCP DNS-01
* RFC 9773 ARI early renewals, 7-stage offline pre-audit / atomic swap / live TLS wire verification / auto-rollback & Prometheus /metrics
* New built-in offline reference guides: 'peep docs gen' and 'peep docs acme'`,
	"0.10.1": `* Removed left-side vertical pipe borders across CLI output for clean copy-and-paste
* PEM blocks in -v/--verbose now print flush-left without decorative prefixes
* Blank lines no longer emit trailing whitespace in terminal or plain-text (-p) output`,
	"0.10.0": `* Cross-OS manual page: embedded 'peep man' (works on Windows/all OSes) + 'peep man --install' for native 'man peep'
* Semantic PEM saving: -s l|i|r|c (leaf, intermediate, root, chain) -- numeric indices & 'all' still supported
* Aligned Chain of Trust expiry colors (>30d green, 15-30d yellow, <=14d red) so fresh 90-day ACME certs show green
* Cleaner minimal --help with typed flag hints, zero emojis across CLI/docs, and hidden Easter-egg aliases
* 10 openssl/nmap replacement playbooks now live at https://peepcli.com/guides/`,
	"0.9.0": `* SNI & backend dial overrides (--sni <hostname>, --connect-to <host[:port]>)
* Offline PEM/DER bundle & private-key match pre-flight (peep ./fullchain.pem -k ./privkey.pem)
* Passive ALPN (h2 / http/1.1) & mutual-TLS (mTLS) client-cert bouncer detection
* Exact AIA CA Issuers curl/openssl download hints when intermediates are missing
* CI & monitoring exit code 2 gates (--fail and --min-days <N>)
* Multi-host fleet inspection & certificate drift detection (peep host1 host2 ... / --targets)`,
	"0.8.1": `* Guided Windows user-scope setup on first run & peep update (no admin required)
* Installs peep.exe to %LOCALAPPDATA%\Programs\peep + user PATH so 'peep <host>' just works
* Added 'peep update --install' + offline/GPO local fallback & local SHA-256 binary reuse
* Includes v0.8.0 deterministic missing-SAN, wire-chain, IPv6, and strict ASCII parity`,
	"0.8.0": `* Deterministic missing-SAN & CN-only detection across all OSes (including Windows)
* Wire-complete intermediate chain verification — defeats silent macOS/Windows AIA caching
* Protocol-aware cipher & TLS version enumeration across all 11 protocols in peep scan
* Strict 7-bit ASCII & zero-emoji guarantee (-p / --plain-text / --shades)
* Windows non-admin PowerShell installer (install.ps1), windows/arm64 builds & AIX install.sh`,
	"0.7.0": `* Connectivity check (-c) — TCP reachability test like telnet/netcat
* Port scanning (peep portscan) — TCP connect scan, top 50 or all 65,535 ports
* Certificate discovery (peep find-certs) — protocol-aware cert scanning across ports
* 6 new protocols — POP3, IMAP, MSSQL, MySQL, PostgreSQL, XMPP
* CA store path — now shown after chain verification (pass or fail)`,
}

// releaseNotesURL is the base URL for release details on GitHub.
const releaseNotesURL = "https://github.com/thexsa/peep/releases/tag/v%s"

// whatsnewCmd is a hidden subcommand used internally by `peep update`.
// After updating, the OLD binary execs the NEW binary with `whatsnew <version>`
// so that the NEW binary renders its own release notes.
var whatsnewCmd = &cobra.Command{
	Use:    "whatsnew [version]",
	Short:  "Show what's new in a version (used internally by peep update)",
	Hidden: true,
	Args:   cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		showWhatsNew(args[0])
	},
}

func init() {
	rootCmd.AddCommand(whatsnewCmd)
}

// showWhatsNew prints a brief "What's New" blurb for the given version.
func showWhatsNew(version string) {
	v := strings.TrimPrefix(version, "v")

	notes, ok := releaseNotes[v]
	if !ok {
		return
	}

	if flagPlainText {
		ui.EnablePlainText()
	}

	var lines []string
	lines = append(lines, ui.Theme.BoldStyle.Render("  What's New in v"+v))
	lines = append(lines, "")

	for _, line := range strings.Split(notes, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			lines = append(lines, "    "+line)
		}
	}

	lines = append(lines, "")
	lines = append(lines, ui.Theme.MutedStyle.Render(
		fmt.Sprintf("  Full details: %s", fmt.Sprintf(releaseNotesURL, v)),
	))

	fmt.Println(ui.ApplyBorder(lines, ui.SectionBorder))
}
