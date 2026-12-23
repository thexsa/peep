package ui

import (
	"fmt"
	"net"
	"strings"

	"github.com/thexsa/peep/internal/analyzer"
)

// RenderBanner displays the header section with connection info.
func RenderBanner(host, port, ip, protocol string) string {
	lines := []string{
		Theme.BoldStyle.Render(fmt.Sprintf("  Peeping at %s", net.JoinHostPort(host, port))),
		Theme.MutedStyle.Render(fmt.Sprintf("  IP: %s", ip)),
		Theme.MutedStyle.Render(fmt.Sprintf("  Protocol: %s", protocol)),
		Theme.SuccessStyle.Render(fmt.Sprintf("  %s handshake completed successfully", protocol)),
	}

	return ApplyBorder(lines, HeaderBorder)
}

// RenderSummaryHeader renders the banner + findings + verdict in a single header block.
func RenderSummaryHeader(host, port, ip, protocol string, report *analyzer.DiagnosticReport) string {
	var lines []string

	// Connection info
	lines = append(lines, Theme.BoldStyle.Render(fmt.Sprintf("  Peeping at %s", net.JoinHostPort(host, port))))
	lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  IP: %s", ip)))
	lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  Protocol: %s", protocol)))
	lines = append(lines, Theme.SuccessStyle.Render(fmt.Sprintf("  %s handshake completed successfully", protocol)))

	// Prominent callout: server didn't include issuing CA
	if report.Chain.NoIssuingCAInResponse {
		lines = append(lines, "")
		lines = append(lines, Theme.ErrorStyle.Render("  ⚠ SERVER DID NOT INCLUDE THE ISSUING CA IN ITS RESPONSE"))
		lines = append(lines, wrapBlock(noIssuingCABannerSaying(), "    ", ContentWidth(4), Theme.MutedStyle)...)
	}

	// Quick verdict
	maxW := ContentWidth(2)
	lines = append(lines, "")
	if isUnnecessaryRootOnly(report.Verdicts) {
		// Special verdict for the unnecessary root cert case
		badge := Theme.WarningStyle.Render("⚡ Unnecessary Main Character Arc")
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
		lines = append(lines, fmt.Sprintf("  🌐 Browser:      %s", StatusBadge(report.Verdicts.BrowserVerdict)))
		lines = append(lines, fmt.Sprintf("  🤖 Service/API:  %s", StatusBadge(report.Verdicts.ServiceVerdict)))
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

	// TLS version + cipher one-liner
	lines = append(lines, "")
	vGrade := StatusIcon(report.Handshake.VersionGrade)
	cGrade := StatusIcon(report.Handshake.CipherGrade)
	lines = append(lines, fmt.Sprintf("  %s TLS: %s", vGrade, report.Handshake.TLSVersion))
	lines = append(lines, fmt.Sprintf("  %s Cipher: %s", cGrade, report.Handshake.CipherSuite))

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
	msg := fmt.Sprintf("\n  💡 Update available: v%s → v%s (run `peep update` to upgrade)\n", current, latest)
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
