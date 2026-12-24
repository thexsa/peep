package cli

import (
	"fmt"
	"strings"

	"github.com/thexsa/peep/internal/ui"
)

var flagExamples bool // --examples / --show-me

// exampleSet holds the examples for a single command context.
type exampleSet struct {
	heading  string
	examples []example
	jqTip    bool // whether to show the jq install tip
}

type example struct {
	description string
	command     string
}

// showExamples prints contextual examples and returns true if the flag was set.
// Call at the top of each RunE to short-circuit before any real work.
func showExamples(cmdName string) bool {
	if !flagExamples {
		return false
	}

	if flagPlainText {
		ui.EnablePlainText()
	}

	es := getExamples(cmdName)
	renderExamples(es)
	return true
}

func getExamples(cmdName string) exampleSet {
	switch cmdName {
	case "scan":
		return scanExamples()
	case "portscan":
		return portscanExamples()
	case "find-certs":
		return findCertsExamples()
	case "docs":
		return docsExamples()
	case "man":
		return manExamples()
	case "update":
		return updateExamples()
	case "version":
		return versionExamples()
	case "completion":
		return completionExamples()
	case "gen":
		return genExamples()
	case "acme":
		return acmeExamples()
	default:
		return rootExamples()
	}
}

// ─────────────────────────────────────────────
// Root: peep <host>
// ─────────────────────────────────────────────
func rootExamples() exampleSet {
	return exampleSet{
		heading: "peep — Quick Certificate Check",
		jqTip:   true,
		examples: []example{
			{
				description: "Quick check on port 443:",
				command:     "peep example.com",
			},
			{
				description: "Check a specific port:",
				command:     "peep example.com:8443",
			},
			{
				description: "SMTP with STARTTLS:",
				command:     "peep mail.example.com:587",
			},
			{
				description: "Check an IPv6 endpoint:",
				command:     "peep \"[2001:db8::1]:443\"",
			},
			{
				description: "Dial a raw IP and override TLS SNI & SAN verification hostname (--sni):",
				command:     "peep 192.0.2.10:443 --sni api.example.com",
			},
			{
				description: "Verify api.example.com (SNI + SAN) while dialing a specific backend IP (--connect-to):",
				command:     "peep api.example.com --connect-to 192.0.2.10",
			},
			{
				description: "Offline pre-flight audit of a local PEM/DER bundle and private key match:",
				command:     "peep ./fullchain.pem --key ./privkey.pem --sni api.example.com",
			},
			{
				description: "Offline inspection of a PKCS#7 certificate chain (.p7b / .p7c):",
				command:     "peep ./certnew.p7b --sni api.example.com",
			},
			{
				description: "Offline PKCS#10 CSR (.csr / .req) inspection and private-key match check:",
				command:     "peep ./app.csr -k ./app.key --fail",
			},
			{
				description: "CI / monitoring gate (exits 2 on fail verdict or < 30 days remaining):",
				command:     "peep --fail --min-days 30 api.example.com",
			},
			{
				description: "Multi-host fleet inspection & certificate serial drift check:",
				command:     "peep web1.example.com web2.example.com web3.example.com",
			},
			{
				description: "Batch inspection from a newline-delimited targets file (or '-' for stdin):",
				command:     "peep --targets hosts.txt --json | jq '{drift_detected, unique_serials, failed}'",
			},
			{
				description: "Get detailed cert cards and explanations for every finding:",
				command:     "peep example.com -e -d",
			},
			{
				description: "Clean 7-bit ASCII output (no ANSI color or box-drawing) for tickets, CI logs, or cmd.exe:",
				command:     "peep example.com -p -e",
			},
			{
				description: "Full verbose output with raw X.509 fields, PEM blocks, and explanations:",
				command:     "peep example.com -v -e",
			},
			{
				description: "Save just the leaf certificate PEM (<host>_leaf.pem):",
				command:     "peep -s l example.com",
			},
			{
				description: "Save the full certificate chain PEM (<host>_fullchain.pem; also supports -s i and -s r):",
				command:     "peep -s c example.com",
			},
			{
				description: "Output as JSON and pipe to jq to extract specific data:",
				command:     "peep api.example.com --json | jq '.overall_status'",
			},
			{
				description: "Extract expiration info for all certs in the chain:",
				command:     "peep api.example.com --json | jq '.chain.certificates[] | {subject, days_remaining, not_after}'",
			},
			{
				description: "Check whether the leaf cert is missing SANs or relying on CN-only fallback:",
				command:     "peep api.example.com --json | jq '.chain.certificates[0] | {common_name, dns_names, missing_sans, cn_only_match}'",
			},
			{
				description: "Extract just the leaf certificate PEM (requires -v):",
				command:     "peep api.example.com --json -v | jq -r '.chain.certificates[0].pem'",
			},
			{
				description: "Get all warnings with fix recommendations (requires -e):",
				command:     "peep api.example.com --json -e | jq '.warnings[] | {title, fix}'",
			},
			{
				description: "TCP connectivity check (like telnet/netcat) — no TLS:",
				command:     "peep -c example.com:3389",
			},
			{
				description: "Connectivity check with JSON output:",
				command:     "peep -c -j example.com:443",
			},
		},
	}
}

// ─────────────────────────────────────────────
// Scan: peep scan <host>
// ─────────────────────────────────────────────
func scanExamples() exampleSet {
	return exampleSet{
		heading: "peep scan — Deep Scan",
		jqTip:   true,
		examples: []example{
			{
				description: "Full deep scan on default port (OCSP, CRL, CT, ciphers, TLS versions):",
				command:     "peep scan example.com",
			},
			{
				description: "Deep scan with explanations and fix recommendations:",
				command:     "peep scan example.com -e",
			},
			{
				description: "Protocol-aware deep scan (ciphers & TLS versions over SMTP STARTTLS or RDP):",
				command:     "peep scan mail.example.com:587",
			},
			{
				description: "Scan an internal server with a custom CA bundle:",
				command:     "peep scan internal.example.com --internal-ca --ca-bundle /path/to/ca.pem",
			},
			{
				description: "Deep scan a raw IP with explicit SNI & SAN verification host (--sni):",
				command:     "peep scan 192.0.2.10:443 --sni api.example.com",
			},
			{
				description: "Deep scan api.example.com against a specific backend IP (--connect-to):",
				command:     "peep scan api.example.com --connect-to 192.0.2.10",
			},
			{
				description: "Deep scan with CI threshold gate (exit code 2 on fail or < 30 days left):",
				command:     "peep scan --fail --min-days 30 example.com",
			},
			{
				description: "Output as JSON and extract supported cipher suites:",
				command:     "peep scan api.example.com --json | jq '.ciphers.supported_suites[] | .name'",
			},
			{
				description: "Check which TLS versions the server supports:",
				command:     "peep scan api.example.com --json | jq '.ciphers.tls_versions'",
			},
			{
				description: "Get OCSP and CRL revocation status:",
				command:     "peep scan api.example.com --json | jq '{ocsp: .ocsp.status_text, crl: .crl.status_text, crl_revoked: .crl.is_revoked}'",
			},
			{
				description: "Extract Certificate Transparency log entries:",
				command:     "peep scan api.example.com --json | jq '.ct.scts[] | {log: .log_name, timestamp: .timestamp}'",
			},
		},
	}
}

// ─────────────────────────────────────────────
// Docs: peep docs
// ─────────────────────────────────────────────
func docsExamples() exampleSet {
	return exampleSet{
		heading: "peep docs — Built-in TLS Reference",
		jqTip:   true,
		examples: []example{
			{
				description: "Show the table of contents:",
				command:     "peep docs",
			},
			{
				description: "Read a specific topic:",
				command:     "peep docs certs",
			},
			{
				description: "Search all topics for a keyword:",
				command:     "peep docs --search \"revocation\"",
			},
			{
				description: "Display all documentation at once (man-page style):",
				command:     "peep docs --all",
			},
			{
				description: "Output a single topic as JSON:",
				command:     "peep docs crl --json | jq '.content[:5]'",
			},
			{
				description: "List all available topics as JSON:",
				command:     "peep docs --json | jq '.[].name'",
			},
			{
				description: "Search and get matching topics as JSON:",
				command:     "peep docs --search cipher --json | jq '.[].title'",
			},
		},
	}
}

// ─────────────────────────────────────────────
// Update: peep update
// ─────────────────────────────────────────────
func updateExamples() exampleSet {
	return exampleSet{
		heading: "peep update — Self-Update",
		jqTip:   false,
		examples: []example{
			{
				description: "Check if a new version is available (without installing):",
				command:     "peep update --check",
			},
			{
				description: "Update to the latest version (offers user-scope PATH setup on Windows if needed):",
				command:     "peep update",
			},
			{
				description: "Force update even if already on the latest version:",
				command:     "peep update --force",
			},
			{
				description: "Run built-in Windows user-scope PATH setup (no admin required):",
				command:     "peep update --install",
			},
		},
	}
}

// ─────────────────────────────────────────────
// Version: peep version
// ─────────────────────────────────────────────
func versionExamples() exampleSet {
	return exampleSet{
		heading: "peep version — Version Info",
		jqTip:   false,
		examples: []example{
			{
				description: "Show version, install method, and platform:",
				command:     "peep version",
			},
		},
	}
}

// ─────────────────────────────────────────────
// Rendering
// ─────────────────────────────────────────────
func renderExamples(es exampleSet) {
	var b strings.Builder

	// Header
	title := fmt.Sprintf("  %s", es.heading)
	separator := strings.Repeat("═", len(es.heading)+2)
	b.WriteString(ui.Theme.BoldStyle.Render(title))
	b.WriteString("\n")
	b.WriteString(ui.Theme.MutedStyle.Render("  " + separator))
	b.WriteString("\n\n")

	for _, ex := range es.examples {
		// Description line
		b.WriteString(ui.Theme.MutedStyle.Render("  " + ex.description))
		b.WriteString("\n")
		// Command line (bold, with $ prompt)
		b.WriteString(ui.Theme.InfoStyle.Render("    $ " + ex.command))
		b.WriteString("\n\n")
	}

	// jq tip
	if es.jqTip {
		b.WriteString(ui.Theme.MutedStyle.Render("  Tip: Install jq (https://jqlang.github.io/jq/) for easy JSON extraction."))
		b.WriteString("\n")
	}

	fmt.Println(ui.StripEmoji(b.String()))
}

// ─────────────────────────────────────────────
// Portscan: peep portscan <host>
// ─────────────────────────────────────────────
func portscanExamples() exampleSet {
	return exampleSet{
		heading: "peep portscan — TCP Port Scanner",
		jqTip:   true,
		examples: []example{
			{
				description: "Scan the top 50 ports:",
				command:     "peep portscan example.com",
			},
			{
				description: "Full scan — all 65,535 ports:",
				command:     "peep portscan --full example.com",
			},
			{
				description: "JSON output — list open ports:",
				command:     "peep portscan -j example.com | jq '.open_ports[].port'",
			},
			{
				description: "JSON — filter for specific services:",
				command:     "peep portscan -j example.com | jq '.open_ports[] | select(.service == \"HTTPS\")'",
			},
		},
	}
}

// ─────────────────────────────────────────────
// Find-certs: peep find-certs <host>
// ─────────────────────────────────────────────
func findCertsExamples() exampleSet {
	return exampleSet{
		heading: "peep find-certs — Certificate Discovery",
		jqTip:   true,
		examples: []example{
			{
				description: "Discover certificates on top 50 ports:",
				command:     "peep find-certs example.com",
			},
			{
				description: "Full discovery — all 65,535 ports:",
				command:     "peep find-certs --full example.com",
			},
			{
				description: "JSON output — list all discovered subjects:",
				command:     "peep find-certs -j example.com | jq '.certificates[].subject'",
			},
			{
				description: "JSON — find expiring certificates:",
				command:     "peep find-certs -j example.com | jq '.certificates[] | select(.status == \"expiring\")'",
			},
			{
				description: "JSON — show ports with self-signed certs:",
				command:     "peep find-certs -j example.com | jq '.certificates[] | select(.is_self_signed) | .port'",
			},
			{
				description: "JSON — find certs missing SANs or relying on deprecated CN-only fallback:",
				command:     "peep find-certs -j example.com | jq '.certificates[] | select(.missing_sans or .cn_only_match)'",
			},
		},
	}
}

// ─────────────────────────────────────────────
// Completion: peep completion
// ─────────────────────────────────────────────
func completionExamples() exampleSet {
	return exampleSet{
		heading: "peep completion — Shell Tab-Completion",
		jqTip:   false,
		examples: []example{
			{
				description: "Auto-detect your shell (zsh, bash, fish, PowerShell, Git Bash) and install:",
				command:     "peep completion --install",
			},
			{
				description: "Install completions for a specific shell explicitly:",
				command:     "peep completion powershell --install",
			},
			{
				description: "Print the completion script to stdout for manual setup:",
				command:     "peep completion zsh",
			},
		},
	}
}

// ─────────────────────────────────────────────
// Man: peep man
// ─────────────────────────────────────────────
func manExamples() exampleSet {
	return exampleSet{
		heading: "peep man — Embedded Manual Page",
		jqTip:   false,
		examples: []example{
			{
				description: "Read the full embedded manual page (opens in pager on Unix, prints directly on Windows):",
				command:     "peep man",
			},
			{
				description: "Print clean 7-bit ASCII manual directly to stdout without a pager:",
				command:     "peep man -p",
			},
			{
				description: "Install peep.1 into your Unix manpath so 'man peep' works:",
				command:     "peep man --install",
			},
			{
				description: "Install peep.1 into a custom man1 directory:",
				command:     "PEEP_MAN_DIR=/opt/share/man/man1 peep man --install",
			},
			{
				description: "Print the raw troff man(1) source to stdout:",
				command:     "peep man --roff",
			},
		},
	}
}
