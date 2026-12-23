package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/thexsa/peep/internal/education"
)

// MultiTargetRow holds display fields for one row of the multi-target batch table.
type MultiTargetRow struct {
	Target  string
	IP      string
	Proto   string
	TLS     string
	Status  string // "[PASS]", "[WARN]", "[FAIL]", "[ERR]"
	Grade   string // "pass", "warn", "fail", "error"
	Serial  string
	Expires string
	Notes   string
}

// DriftGroup summarizes targets sharing a distinct leaf certificate serial/SHA-256.
type DriftGroup struct {
	Serial        string
	ShortSHA256   string
	NotAfter      string
	Targets       []string
	IsEarliestExp bool
}

// RenderMultiTargetSummary renders the multi-host batch inspection table and
// Certificate Drift Summary block using strictly clean ASCII markers.
func RenderMultiTargetSummary(
	rows []MultiTargetRow,
	passed, warned, failed, connErrors int,
	driftGroups []DriftGroup,
	driftDetected bool,
	verdictDriftOnly bool,
	duration time.Duration,
) string {
	var lines []string

	lines = append(lines, Theme.BoldStyle.Render(fmt.Sprintf("  MULTI-TARGET TLS INSPECTION (%d targets)", len(rows))))
	lines = append(lines, "")

	header := fmt.Sprintf("  %-26s %-15s %-8s %-8s %-7s %-14s %-15s %s",
		"TARGET", "IP", "PROTO", "TLS", "STATUS", "SERIAL", "EXPIRES", "NOTES")
	lines = append(lines, Theme.BoldStyle.Render(header))
	lines = append(lines, Theme.MutedStyle.Render("  "+strings.Repeat("-", 116)))

	for _, r := range rows {
		target := padOrTruncateRunes(SanitizeUntrusted(r.Target), 26)
		ip := padOrTruncateRunes(SanitizeUntrusted(r.IP), 15)
		proto := padOrTruncateRunes(SanitizeUntrusted(r.Proto), 8)
		tlsVer := padOrTruncateRunes(SanitizeUntrusted(r.TLS), 8)
		serial := padOrTruncateRunes(SanitizeUntrusted(r.Serial), 14)
		expires := padOrTruncateRunes(SanitizeUntrusted(r.Expires), 15)
		notes := truncateRunesClean(SanitizeUntrusted(r.Notes), 36)

		var statusStyled string
		rawStatus := fmt.Sprintf("%-7s", r.Status)
		switch r.Grade {
		case "pass":
			statusStyled = Theme.SuccessStyle.Render(rawStatus)
		case "warn":
			statusStyled = Theme.WarningStyle.Render(rawStatus)
		default:
			statusStyled = Theme.ErrorStyle.Render(rawStatus)
		}

		rowLine := fmt.Sprintf("  %s %s %s %s %s %s %s %s",
			target, ip, proto, tlsVer, statusStyled, serial, expires, Theme.MutedStyle.Render(notes))
		lines = append(lines, rowLine)
	}

	lines = append(lines, "")
	summaryParts := []string{
		fmt.Sprintf("%d passed", passed),
		fmt.Sprintf("%d warned", warned),
		fmt.Sprintf("%d failed", failed),
	}
	if connErrors > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("%d unreachable/error", connErrors))
	}
	lines = append(lines, Theme.MutedStyle.Render(fmt.Sprintf("  Totals: %s (completed in %s)",
		strings.Join(summaryParts, ", "), duration.Round(time.Millisecond))))

	// Certificate Drift Summary
	var driftLines []string
	driftLines = append(driftLines, Theme.BoldStyle.Render("  CERTIFICATE DRIFT SUMMARY"))
	driftLines = append(driftLines, "")

	reachableCertCount := 0
	for _, g := range driftGroups {
		reachableCertCount += len(g.Targets)
	}

	switch {
	case reachableCertCount == 0:
		driftLines = append(driftLines, Theme.ErrorStyle.Render("  [FAIL] No certificates were retrieved from any target."))
	case len(driftGroups) == 1 && !driftDetected && reachableCertCount >= 2:
		g := driftGroups[0]
		driftLines = append(driftLines, Theme.SuccessStyle.Render(fmt.Sprintf(
			"  [PASS] Consistent fleet -- all %d reachable targets serve leaf serial %s (SHA-256: %s, expires %s)",
			reachableCertCount, SanitizeUntrusted(g.Serial), SanitizeUntrusted(g.ShortSHA256), SanitizeUntrusted(g.NotAfter),
		)))
		driftLines = append(driftLines, wrapBlock(PickSass(education.DriftCleanSayings), "    ", ContentWidth(4), Theme.MutedStyle)...)
	case driftDetected:
		if len(driftGroups) > 1 {
			driftLines = append(driftLines, Theme.WarningStyle.Render(fmt.Sprintf(
				"  [WARN] Certificate drift detected: %d distinct leaf certificates across %d reachable targets!",
				len(driftGroups), reachableCertCount,
			)))
			for _, g := range driftGroups {
				staleTag := ""
				if g.IsEarliestExp {
					staleTag = " [oldest/earliest expiry]"
				}
				driftLines = append(driftLines, fmt.Sprintf("    * Serial %s (SHA-256 %s, expires %s)%s -> %s",
					SanitizeUntrusted(g.Serial),
					SanitizeUntrusted(g.ShortSHA256),
					SanitizeUntrusted(g.NotAfter),
					staleTag,
					SanitizeUntrusted(strings.Join(g.Targets, ", ")),
				))
			}
		} else if verdictDriftOnly {
			driftLines = append(driftLines, Theme.WarningStyle.Render(
				"  [WARN] Verdict/configuration drift detected: targets share a leaf serial but differ in TLS health or chain configuration!",
			))
		}
		driftLines = append(driftLines, wrapBlock(PickSass(education.DriftDetectedSayings), "    ", ContentWidth(4), Theme.MutedStyle)...)
	default:
		g := driftGroups[0]
		driftLines = append(driftLines, Theme.MutedStyle.Render(fmt.Sprintf(
			"  [INFO] Only 1 reachable target returned a certificate (serial %s); need >= 2 reachable targets to compare drift.",
			SanitizeUntrusted(g.Serial),
		)))
	}

	return ApplyBorder(lines, SectionBorder) + "\n\n" + ApplyBorder(driftLines, SectionBorder)
}

func truncateRunesClean(s string, maxLen int) string {
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return "..."[:maxLen]
	}
	return string(runes[:maxLen-3]) + "..."
}

func padOrTruncateRunes(s string, width int) string {
	t := truncateRunesClean(s, width)
	rLen := len([]rune(t))
	if rLen < width {
		return t + strings.Repeat(" ", width-rLen)
	}
	return t
}
