package ui

import (
	"fmt"
	"net"
	"strings"

	"github.com/thexsa/peep/internal/analyzer"
	"github.com/thexsa/peep/internal/education"
)

// RenderBanner displays the header section with connection info.
func RenderBanner(host, port, ip, protocol string) string {
	return RenderBannerWithTarget(analyzer.TargetInfo{
		Host:     host,
		Port:     port,
		IP:       ip,
		Protocol: protocol,
	})
}

// RenderBannerWithTarget displays the header section including optional SNI,
// Connect-To, or offline local-file metadata.
func RenderBannerWithTarget(t analyzer.TargetInfo) string {
	var lines []string
	if t.ProbeType == "file" {
		fileLabel := t.File
		if fileLabel == "" {
			fileLabel = t.Host
		}
		lines = append(lines, Theme.BoldStyle.Render(fmt.Sprintf("  Peeping at local file %s", SanitizeUntrusted(fileLabel))))
		if t.SNI != "" {
			lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  Verify Host (--sni): %s", SanitizeUntrusted(t.SNI))))
		}
		lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  Format: %s", SanitizeUntrusted(t.Protocol))))
		lines = append(lines, Theme.InfoStyle.Render(fmt.Sprintf("  %s", PickSass(education.LocalFileSayings))))
		return ApplyBorder(lines, HeaderBorder)
	}

	lines = append(lines, Theme.BoldStyle.Render(fmt.Sprintf("  Peeping at %s", SanitizeUntrusted(net.JoinHostPort(t.Host, t.Port)))))
	if t.ConnectTo != "" {
		lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  Connect-To: %s", SanitizeUntrusted(t.ConnectTo))))
	}
	if t.SNI != "" {
		lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  SNI: %s", SanitizeUntrusted(t.SNI))))
	}
	lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  IP: %s", SanitizeUntrusted(t.IP))))
	lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  Protocol: %s", SanitizeUntrusted(t.Protocol))))
	lines = append(lines, Theme.SuccessStyle.Render(fmt.Sprintf("  %s handshake completed", SanitizeUntrusted(t.Protocol))))

	return ApplyBorder(lines, HeaderBorder)
}

// RenderSummaryHeader renders the banner + findings + verdict in a single header block.
func RenderSummaryHeader(host, port, ip, protocol string, report *analyzer.DiagnosticReport) string {
	var lines []string

	// Connection or offline file info
	if report.Target.ProbeType == "file" {
		fileLabel := report.Target.File
		if fileLabel == "" {
			fileLabel = host
		}
		lines = append(lines, Theme.BoldStyle.Render(fmt.Sprintf("  Peeping at local file %s", SanitizeUntrusted(fileLabel))))
		if report.Target.SNI != "" {
			lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  Verify Host (--sni): %s", SanitizeUntrusted(report.Target.SNI))))
		}
		lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  Format: %s", SanitizeUntrusted(protocol))))
		lines = append(lines, Theme.InfoStyle.Render(fmt.Sprintf("  %s", PickSass(education.LocalFileSayings))))
	} else {
		lines = append(lines, Theme.BoldStyle.Render(fmt.Sprintf("  Peeping at %s", SanitizeUntrusted(net.JoinHostPort(host, port)))))
		if report.Target.ConnectTo != "" {
			lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  Connect-To: %s", SanitizeUntrusted(report.Target.ConnectTo))))
		}
		if report.Target.SNI != "" {
			lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  SNI: %s", SanitizeUntrusted(report.Target.SNI))))
		}
		lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  IP: %s", SanitizeUntrusted(ip))))
		lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  Protocol: %s", SanitizeUntrusted(protocol))))
		if report.Handshake.ClientCertRequired {
			lines = append(lines, Theme.WarningStyle.Render("  Server certificate captured before mandatory mTLS termination"))
		} else {
			lines = append(lines, Theme.SuccessStyle.Render(fmt.Sprintf("  %s handshake completed successfully", SanitizeUntrusted(protocol))))
		}
	}

	// Prominent callout: server didn't include issuing CA
	if report.Chain.NoIssuingCAInResponse {
		lines = append(lines, "")
		lines = append(lines, Theme.ErrorStyle.Render("  [FAIL] SERVER DID NOT INCLUDE THE ISSUING CA IN ITS RESPONSE"))
		lines = append(lines, wrapBlock(noIssuingCABannerSaying(), "    ", ContentWidth(4), Theme.MutedStyle)...)
	}

	// Quick verdict
	maxW := ContentWidth(2)
	lines = append(lines, "")
	if isUnnecessaryRootOnly(report.Verdicts) {
		// Special verdict for the unnecessary root cert case
		badge := Theme.WarningStyle.Render("Unnecessary Main Character Arc")
		lines = append(lines, fmt.Sprintf("  Verdict: %s", badge))
		saying := PickSass(unnecessaryRootSayings)
		lines = append(lines, wrapBlock(saying, "  ", maxW, Theme.MutedStyle)...)
	} else if report.Verdicts.BrowserVerdict == report.Verdicts.ServiceVerdict {
		// Same verdict — single line
		lines = append(lines, fmt.Sprintf("  Verdict: %s", StatusBadge(report.Verdicts.ServiceVerdict)))
		saying := RandomSaying(report.Verdicts.ServiceVerdict)
		lines = append(lines, wrapBlock(saying, "  ", maxW, Theme.MutedStyle)...)
	} else {
		// Different verdicts — show both inline
		lines = append(lines, fmt.Sprintf("  [Browser]      %s", StatusBadge(report.Verdicts.BrowserVerdict)))
		lines = append(lines, fmt.Sprintf("  [Service]      %s", StatusBadge(report.Verdicts.ServiceVerdict)))
	}

	// Quick findings summary
	if len(report.Warnings) > 0 {
		lines = append(lines, "")
		lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  Findings: %d issue(s) detected", len(report.Warnings))))
		for _, w := range report.Warnings {
			MarkSassUsed(w.Why)
			icon := StatusIcon(w.Severity)
			lines = append(lines, fmt.Sprintf("    %s %s", icon, SanitizeUntrusted(w.Title)))
		}
	} else {
		lines = append(lines, "")
		lines = append(lines, Theme.SuccessStyle.Render("  No issues found."))
	}

	// Private-key pre-flight match result (when --key / -k is provided)
	if report.KeyMatch != nil && report.KeyMatch.Checked {
		lines = append(lines, "")
		if report.KeyMatch.Matched {
			lines = append(lines, fmt.Sprintf("  %s Key Match: %s",
				Theme.SuccessStyle.Render("[PASS]"),
				SanitizeUntrusted(report.KeyMatch.Detail)))
			lines = append(lines, wrapBlock(PickSass(education.KeyMatchPassSayings), "    ", maxW, Theme.MutedStyle)...)
		} else {
			lines = append(lines, fmt.Sprintf("  %s Key Match: %s",
				Theme.ErrorStyle.Render("[FAIL]"),
				SanitizeUntrusted(report.KeyMatch.Detail)))
			lines = append(lines, wrapBlock(PickSass(education.KeyMatchFailSayings), "    ", maxW, Theme.MutedStyle)...)
		}
	}

	// TLS version + cipher + ALPN + passive mTLS summary (live network probes only)
	if report.Target.ProbeType != "file" {
		lines = append(lines, "")
		vGrade := StatusIcon(report.Handshake.VersionGrade)
		cGrade := StatusIcon(report.Handshake.CipherGrade)
		lines = append(lines, fmt.Sprintf("  %s TLS: %s", vGrade, SanitizeUntrusted(report.Handshake.TLSVersion)))
		lines = append(lines, fmt.Sprintf("  %s Cipher: %s", cGrade, SanitizeUntrusted(report.Handshake.CipherSuite)))
		if report.Handshake.ALPN != "" {
			lines = append(lines, fmt.Sprintf("  %s ALPN: %s", Theme.SuccessStyle.Render("[PASS]"), SanitizeUntrusted(report.Handshake.ALPN)))
		}
		if report.Handshake.ClientCertRequired {
			lines = append(lines, fmt.Sprintf("  %s Client Auth: Required (mandatory mTLS)", Theme.WarningStyle.Render("[WARN]")))
		} else if report.Handshake.ClientCertRequested {
			lines = append(lines, fmt.Sprintf("  %s Client Auth: Requested (optional mTLS)", Theme.InfoStyle.Render("[INFO]")))
		}
	}

	return ApplyBorder(lines, HeaderBorder)
}

// RenderVersion displays the version banner with install method and platform.
func RenderVersion(version, installMethod, platform string) string {
	logo := Theme.BoldStyle.Render(fmt.Sprintf("peep %s", version))
	meta := Theme.MutedStyle.Render(fmt.Sprintf("(%s, %s)", installMethod, platform))
	tagline := Theme.MutedStyle.Render("Your digital eyes for TLS diagnostics.")
	built := Theme.MutedStyle.Render("Built with pure Go — no OpenSSL required.")

	content := strings.Join([]string{logo + " " + meta, tagline, built}, "\n")
	return ApplyBorder([]string{content}, HeaderBorder)
}

// RenderUpdateNotification returns a styled one-liner for update availability.
func RenderUpdateNotification(current, latest string) string {
	msg := fmt.Sprintf("\n  Update available: v%s -> v%s (run `peep update` to upgrade)\n", current, latest)
	return StripEmoji(Theme.WarningStyle.Render(msg))
}

var noIssuingCABannerSayings = []string{
	"How many times do we have to go over this? Include. The. Intermediate.",
	"Leaf cert, intermediate cert, done. It's two files. TWO. How is this still happening?",
	"We've been over this. The issuing CA goes IN the bundle. Not next to it. Not 'somewhere.' IN IT.",
	"It's not rocket science. It's literally cat leaf.crt intermediate.crt > fullchain.crt. That's it.",
	"At this point, I'm starting to think you're doing this on purpose.",
	"This is the third time today. Include the intermediate. PLEASE.",
	"The intermediate cert. In the chain. On the server. How is this still a conversation?",
	"One job. You had ONE job. Bundle the certs correctly. ONE. JOB.",
	"I explained this yesterday. And the day before. And the week before that.",
	"You know what's missing? The intermediate. You know what's always missing? The intermediate.",
	"I'm not mad. I'm just disappointed. Again. For the hundredth time.",
	"Somewhere, a CA published a 'How to install your cert' guide. Nobody read it. Clearly.",
}

func noIssuingCABannerSaying() string {
	return PickSass(noIssuingCABannerSayings)
}
