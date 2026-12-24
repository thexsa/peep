package cli

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"

	"github.com/thexsa/peep/internal/analyzer"
	"github.com/thexsa/peep/internal/education"
	"github.com/thexsa/peep/internal/ui"
)

var (
	flagDocsSearch string
	flagDocsAll    bool
)

var docsCmd = &cobra.Command{
	Use:   "docs [topic]",
	Short: "Built-in TLS reference guide (supports --search, --all, --json)",
	Long: `Access peep's built-in educational documentation.
Learn about TLS, certificates, cipher suites, and more --
written for humans, not RFCs.

Available topics:
  tls              What is TLS? Version history
  tls-handshake    TLS 1.2 vs 1.3 handshake flows
  certs            Leaf vs Intermediate vs Root
  chain            How chain of trust works
  ciphers          Cipher suites explained
  crl              Certificate Revocation Lists
  ocsp             Online Certificate Status Protocol
  aia              Authority Information Access
  verdicts         Browser vs Service/API grading system
  starttls         What STARTTLS is
  rdp              Why RDP certs are special
  troubleshooting  Common issues & what to check
  gen              Generating keys, CSRs, self-signed certs, CAs & bundles (beta)
  acme             ACME auto-rotation, Vault secrets, Infoblox & AD DNS (beta)

Flags:
      --search <term>      Search all topics for a keyword
      --all             Display all topics at once (man-page style)
  -j, --json            Output results as JSON

Examples:
  peep docs tls
  peep docs --search java
  peep docs --search "cipher suite" --json
  peep docs --all
  peep docs --all --json

Run 'peep docs' with no topic to see the full table of contents.`,
	Args: cobra.MaximumNArgs(1),
	RunE: runDocs,
}

func init() {
	docsCmd.Flags().StringVar(&flagDocsSearch, "search", "", "Search all topics for a keyword")
	docsCmd.Flags().BoolVar(&flagDocsAll, "all", false, "Display all topics at once (man-page style)")
	rootCmd.AddCommand(docsCmd)
}

type jsonTopic struct {
	Name    string   `json:"name"`
	Title   string   `json:"title"`
	Summary string   `json:"summary"`
	Content []string `json:"content"`
}

func toJSONTopic(t *education.Topic) jsonTopic {
	return jsonTopic{
		Name:    t.Name,
		Title:   t.Title,
		Summary: t.Summary,
		Content: cleanForJSON(t.Content),
	}
}

var (
	blankLineRe      = regexp.MustCompile(`\n{4,}`)
	jsonANSIEscapeRe = regexp.MustCompile(`(?:\x1b\[|\x{009b})[0-9;?]*[ -/]*[@-~]|\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])`)
)

// cleanForJSON strips emoji, box-drawing characters, and excessive
// whitespace from built-in doc content for clean JSON output.
func cleanForJSON(s string) []string {
	semantic := strings.NewReplacer(
		"→", "->", "←", "<-",
		"—", "--", "–", "-",
		"━", "-", "─", "-", "═", "=",
		"│", "|", "┃", "|",
		"┌", "+", "┐", "+", "└", "+", "┘", "+",
		"├", "+", "┤", "+",
		"•", "*",
	)
	s = semantic.Replace(s)

	var cleaned strings.Builder
	cleaned.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' || (r >= 0x20 && r <= 0x7E) {
			cleaned.WriteRune(r)
		}
	}
	s = cleaned.String()
	s = blankLineRe.ReplaceAllString(s, "\n\n")

	raw := strings.Split(s, "\n")
	var lines []string
	for _, line := range raw {
		lines = append(lines, strings.TrimRight(line, " \t"))
	}

	for len(lines) > 0 && lines[0] == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	return lines
}

// sanitizeForJSON cleans UI prose / warning strings for JSON output by replacing
// typographic glyphs with ASCII equivalents and stripping decorative non-ASCII symbols.
func sanitizeForJSON(s string) string {
	s = jsonANSIEscapeRe.ReplaceAllString(s, "")
	s = strings.NewReplacer(
		"→", "->", "←", "<-",
		"—", "--", "–", "-",
		"≥", ">=", "≤", "<=",
		"•", "*",
		"…", "...",
	).Replace(s)

	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\t' || (r >= 0x20 && r <= 0x7E) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// sanitizeReportString sanitizes a JSON field in diagnostic/scan reports:
//   - Always strips ANSI escape sequences and C0/DEL/C1 control characters
//     (preserving \n and \t for multi-line PEM blocks).
//   - Converts peep's UI typographic arrows/dashes and strips decorative emoji/box-drawing.
//   - Preserves valid printable UTF-8 letters/scripts in X.509 certificate DNs
//     ("TÜV", "Société", "株式会社") unless asciiOnly (-p / --plain-text) is set.
func sanitizeReportString(s string, asciiOnly bool) string {
	if asciiOnly {
		return sanitizeForJSON(s)
	}
	s = jsonANSIEscapeRe.ReplaceAllString(s, "")
	s = strings.NewReplacer(
		"→", "->", "←", "<-",
		"—", "--", "–", "-",
		"≥", ">=", "≤", "<=",
		"•", "*",
		"…", "...",
	).Replace(s)

	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if (r == utf8.RuneError && size == 1) || r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			b.WriteByte(' ')
			continue
		}
		if isDecorativeEmojiOrBoxRune(r) {
			continue
		}
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isDecorativeEmojiOrBoxRune(r rune) bool {
	return (r >= 0x2500 && r <= 0x27BF) || // Box drawing, block elements, dingbats, misc symbols
		(r >= 0xFE00 && r <= 0xFE0F) || // Variation selectors
		(r >= 0x1F000 && r <= 0x1FFFF) // Supplemental symbols & emoji
}

// sanitizeWarnings cleans all string fields in a Warning slice for JSON output.
func sanitizeWarnings(warnings []analyzer.Warning) []analyzer.Warning {
	cleaned := make([]analyzer.Warning, len(warnings))
	for i, w := range warnings {
		cleaned[i] = analyzer.Warning{
			Code:     w.Code,
			Severity: w.Severity,
			Title:    sanitizeReportString(w.Title, flagPlainText),
			Detail:   sanitizeReportString(w.Detail, flagPlainText),
			Explain:  sanitizeForJSON(w.Explain),
			Fix:      sanitizeForJSON(w.Fix),
			DocRef:   sanitizeForJSON(w.DocRef),
		}
	}
	return cleaned
}

// marshalCleanJSON marshals built-in documentation topics to clean ASCII JSON.
func marshalCleanJSON(v interface{}) ([]byte, error) {
	return marshalSanitizedJSON(v, true)
}

// marshalReportJSON marshals diagnostic/scan/discovery reports to indented JSON,
// stripping control/ANSI/emoji runes while preserving valid printable UTF-8 in
// X.509 certificate fields unless --plain-text (-p) is set.
func marshalReportJSON(v interface{}) ([]byte, error) {
	return marshalSanitizedJSON(v, flagPlainText)
}

func marshalSanitizedJSON(v interface{}, asciiOnly bool) ([]byte, error) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}

	var generic interface{}
	if err := json.Unmarshal(raw, &generic); err != nil {
		return nil, err
	}

	sanitized := sanitizeJSONValueWithMode(generic, asciiOnly)
	return json.MarshalIndent(sanitized, "", "  ")
}

func sanitizeJSONValue(v interface{}) interface{} {
	return sanitizeJSONValueWithMode(v, true)
}

func sanitizeJSONValueWithMode(v interface{}, asciiOnly bool) interface{} {
	switch val := v.(type) {
	case string:
		return sanitizeReportString(val, asciiOnly)
	case map[string]interface{}:
		for k, child := range val {
			val[k] = sanitizeJSONValueWithMode(child, asciiOnly)
		}
		return val
	case []interface{}:
		for i, child := range val {
			val[i] = sanitizeJSONValueWithMode(child, asciiOnly)
		}
		return val
	default:
		return v
	}
}

func runDocs(cmd *cobra.Command, args []string) error {
	if showExamples(cmd.Name()) {
		return nil
	}

	if flagPlainText {
		ui.EnablePlainText()
	}

	if flagDocsSearch != "" {
		return runDocsSearch(flagDocsSearch)
	}

	if flagDocsAll {
		return runDocsAll()
	}

	if len(args) == 0 {
		if flagJSON {
			return renderDocsListJSON()
		}
		toc := ui.StripEmoji(education.TableOfContents())
		fmt.Println(ui.Theme.HeaderBoxStyle.Render(toc))
		return nil
	}

	topic := education.GetTopic(args[0])
	if topic == nil {
		errMsg := fmt.Sprintf("unknown topic: %q", args[0])
		if flagJSON {
			printJSONError(errMsg)
			return newSilentExitError(errMsg)
		}
		msg := ui.StripEmoji(fmt.Sprintf("[FAIL] Unknown topic: %q", ui.SanitizeUntrusted(args[0])))
		fmt.Println(ui.Theme.ErrorStyle.Render(msg))
		fmt.Println()
		toc := ui.StripEmoji(education.TableOfContents())
		fmt.Println(ui.Theme.HeaderBoxStyle.Render(toc))
		return newSilentExitError(errMsg)
	}

	if flagJSON {
		return renderTopicJSON(topic)
	}

	contentLines := strings.Split(topic.Content, "\n")
	fmt.Println(ui.ApplyBorder(contentLines, ui.CardBorder))
	return nil
}

func runDocsSearch(query string) error {
	queryLower := strings.ToLower(query)
	topics := education.GetTopics()

	type searchHit struct {
		topic   *education.Topic
		matches []string
	}

	var hits []searchHit

	for i := range topics {
		t := &topics[i]
		contentLower := strings.ToLower(t.Content)
		titleLower := strings.ToLower(t.Title)
		summaryLower := strings.ToLower(t.Summary)

		if !strings.Contains(contentLower, queryLower) &&
			!strings.Contains(titleLower, queryLower) &&
			!strings.Contains(summaryLower, queryLower) {
			continue
		}

		var matchLines []string
		for _, line := range strings.Split(t.Content, "\n") {
			if strings.Contains(strings.ToLower(line), queryLower) {
				trimmed := strings.TrimSpace(line)
				if trimmed != "" && len(matchLines) < 3 {
					matchLines = append(matchLines, trimmed)
				}
			}
		}
		hits = append(hits, searchHit{topic: t, matches: matchLines})
	}

	if len(hits) == 0 {
		if flagJSON {
			fmt.Println("[]")
			return nil
		}
		fmt.Println(ui.Theme.WarningStyle.Render(
			fmt.Sprintf("  No topics found matching %q", ui.SanitizeUntrusted(query))))
		fmt.Println()
		toc := ui.StripEmoji(education.TableOfContents())
		fmt.Println(ui.Theme.HeaderBoxStyle.Render(toc))
		return nil
	}

	if flagJSON {
		var results []jsonTopic
		for _, h := range hits {
			results = append(results, toJSONTopic(h.topic))
		}
		data, err := marshalCleanJSON(results)
		if err != nil {
			return fmt.Errorf("failed to marshal JSON: %w", err)
		}
		fmt.Println(string(data))
		return nil
	}

	if len(hits) == 1 {
		contentLines := strings.Split(hits[0].topic.Content, "\n")
		fmt.Println(ui.ApplyBorder(contentLines, ui.CardBorder))
		return nil
	}

	fmt.Println(ui.StripEmoji(ui.Theme.InfoStyle.Render(
		fmt.Sprintf("  Found %q in %d topics:\n", ui.SanitizeUntrusted(query), len(hits)))))

	for _, h := range hits {
		line := fmt.Sprintf("    %-20s", h.topic.Name)
		if len(h.matches) > 0 {
			context := ui.StripEmoji(h.matches[0])
			runes := []rune(context)
			if len(runes) > 80 {
				context = string(runes[:77]) + "..."
			}
			line += ui.StripEmoji(fmt.Sprintf(" — %s", ui.Theme.MutedStyle.Render(context)))
		}
		fmt.Println(line)
	}

	fmt.Println()
	fmt.Println(ui.StripEmoji(ui.Theme.MutedStyle.Render("  Run: peep docs <topic> to read the full topic.")))
	return nil
}

func runDocsAll() error {
	topics := education.GetTopics()

	if flagJSON {
		var results []jsonTopic
		for _, t := range topics {
			results = append(results, toJSONTopic(&t))
		}
		data, err := marshalCleanJSON(results)
		if err != nil {
			return fmt.Errorf("failed to marshal JSON: %w", err)
		}
		fmt.Println(string(data))
		return nil
	}

	for i, t := range topics {
		contentLines := strings.Split(t.Content, "\n")
		fmt.Println(ui.ApplyBorder(contentLines, ui.CardBorder))
		if i < len(topics)-1 {
			fmt.Println()
		}
	}
	return nil
}

func renderDocsListJSON() error {
	topics := education.GetTopics()
	type tocEntry struct {
		Name    string `json:"name"`
		Title   string `json:"title"`
		Summary string `json:"summary"`
	}
	var entries []tocEntry
	for _, t := range topics {
		entries = append(entries, tocEntry{
			Name:    t.Name,
			Title:   t.Title,
			Summary: t.Summary,
		})
	}
	data, err := marshalCleanJSON(entries)
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}
	fmt.Println(string(data))
	return nil
}

func renderTopicJSON(topic *education.Topic) error {
	out := toJSONTopic(topic)
	data, err := marshalCleanJSON(out)
	if err != nil {
		return fmt.Errorf("failed to marshal JSON: %w", err)
	}
	fmt.Println(string(data))
	return nil
}
