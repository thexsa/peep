package acme

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// DefaultAuditLogFilename is the default filename for the ACME-only audit log.
const DefaultAuditLogFilename = "peep_acme.log"

// AuditLogFormat selects the single-line serialization format for ACME audit logs.
type AuditLogFormat string

const (
	// AuditLogText writes single-line key=value logfmt entries (default).
	AuditLogText AuditLogFormat = "text"
	// AuditLogJSON writes compact single-line JSONL entries.
	AuditLogJSON AuditLogFormat = "json"
)

const maxAuditLogValueLen = 4096

var (
	// auditANSIRe matches 7-bit/C1 CSI, OSC (BEL or ST terminated), DCS/SOS/PM/APC, and 2-byte ESC sequences.
	auditANSIRe = regexp.MustCompile(`(?:\x1b\[|\x{009b})[0-9;?]*[ -/]*[@-~]|\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])`)
	// auditPEMKeyRe redacts any embedded PEM private key block as defense-in-depth.
	auditPEMKeyRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
)

// AuditEvent is a single structured ACME lifecycle audit record.
// Never populate any field with private keys, tokens, passwords, or secrets.
type AuditEvent struct {
	Timestamp       string `json:"timestamp"`
	Level           string `json:"level"`
	Command         string `json:"cmd"`
	Cert            string `json:"cert,omitempty"`
	Stage           string `json:"stage,omitempty"`
	Status          string `json:"status,omitempty"`
	Outcome         string `json:"outcome,omitempty"`
	Serial          string `json:"serial,omitempty"`
	OldSerial       string `json:"old_serial,omitempty"`
	Expires         string `json:"expires,omitempty"`
	DaysRemaining   *int   `json:"days_remaining,omitempty"`
	Target          string `json:"target,omitempty"`
	LiveVerified    *bool  `json:"live_verified,omitempty"`
	LiveSerialMatch *bool  `json:"live_serial_match,omitempty"`
	RolledBack      *bool  `json:"rolled_back,omitempty"`
	DurationMs      int64  `json:"duration_ms,omitempty"`
	Detail          string `json:"detail,omitempty"`
	Error           string `json:"error,omitempty"`
}

// ParseAuditLogFormat normalizes and validates an audit log format ("text" or "json").
// An empty string defaults to AuditLogText.
func ParseAuditLogFormat(s string) (AuditLogFormat, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", string(AuditLogText):
		return AuditLogText, nil
	case string(AuditLogJSON):
		return AuditLogJSON, nil
	default:
		return "", fmt.Errorf("unsupported log_format %q (valid: text, json)", s)
	}
}

func isAuditLogDisabledValue(s string) bool {
	trimmed := strings.TrimSpace(s)
	return strings.EqualFold(trimmed, "off") ||
		strings.EqualFold(trimmed, "none") ||
		strings.EqualFold(trimmed, "/dev/null")
}

// ResolveAuditLogPath determines the final ACME audit log file path and whether
// audit logging is disabled.
//
// Resolution order:
//  1. configured ("off", "none", or "/dev/null" disables logging)
//  2. PEEP_ACME_LOG_FILE environment variable (if configured is empty)
//  3. <stateDir>/peep_acme.log default
//
// If the resolved path ends with a path separator ('/' or '\') or points to an
// existing directory, DefaultAuditLogFilename ("peep_acme.log") is appended.
func ResolveAuditLogPath(configured, stateDir string) (path string, disabled bool) {
	raw := strings.TrimSpace(configured)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("PEEP_ACME_LOG_FILE"))
	}
	if isAuditLogDisabledValue(raw) {
		return "", true
	}
	if raw == "" {
		base := strings.TrimSpace(stateDir)
		if base == "" {
			base = DefaultStateDir()
		}
		return filepath.Join(filepath.Clean(base), DefaultAuditLogFilename), false
	}

	if strings.HasSuffix(raw, "/") || strings.HasSuffix(raw, `\`) {
		base := raw
		if os.PathSeparator != '\\' && strings.HasSuffix(base, `\`) {
			base = strings.TrimRight(base, `\`)
			if base == "" {
				base = string(os.PathSeparator)
			}
		}
		return filepath.Join(filepath.Clean(base), DefaultAuditLogFilename), false
	}

	cleaned := filepath.Clean(raw)
	if info, err := os.Stat(cleaned); err == nil && info.IsDir() {
		return filepath.Join(cleaned, DefaultAuditLogFilename), false
	}
	return cleaned, false
}

// SanitizeLogValue strips ANSI escape codes, redacts embedded PEM private key
// blocks, and replaces CR, LF, TAB, control chars, and non-ASCII bytes with safe
// single spaces so untrusted error strings can never forge log lines or inject
// terminal escapes. Output is guaranteed strict 7-bit printable ASCII.
func SanitizeLogValue(s string) string {
	if s == "" {
		return ""
	}
	s = auditPEMKeyRe.ReplaceAllString(s, "[REDACTED-PRIVATE-KEY]")
	s = auditANSIRe.ReplaceAllString(s, "")

	var b strings.Builder
	b.Grow(len(s))
	lastSpace := true
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size == 1 {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if r > 0x20 && r <= 0x7e {
			b.WriteByte(byte(r))
			lastSpace = false
		} else {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
		}
	}

	out := strings.TrimRight(b.String(), " ")
	if len(out) > maxAuditLogValueLen {
		out = strings.TrimRight(out[:maxAuditLogValueLen-3], " ") + "..."
	}
	return out
}

// AuditLogger writes mutex-protected, append-only ACME audit records to disk.
// All methods are nil-safe and no-op when disabled.
type AuditLogger struct {
	mu     sync.Mutex
	path   string
	format AuditLogFormat
	f      *os.File
	nowFn  func() time.Time
}

// OpenAuditLogger opens (or creates) an ACME-only audit log file at path using
// parent directory mode 0750 and file mode 0640 (append-only, zero world access).
// If path is empty, a nil-safe disabled AuditLogger is returned with nil error.
func OpenAuditLogger(path string, format AuditLogFormat) (*AuditLogger, error) {
	normFmt, err := ParseAuditLogFormat(string(format))
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || isAuditLogDisabledValue(trimmed) {
		return &AuditLogger{format: normFmt, nowFn: time.Now}, nil
	}

	cleaned := filepath.Clean(trimmed)
	if info, lErr := os.Lstat(cleaned); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to open symlink as audit log %q", cleaned)
		}
		if info.IsDir() {
			cleaned = filepath.Join(cleaned, DefaultAuditLogFilename)
			if fi, fErr := os.Lstat(cleaned); fErr == nil {
				if fi.Mode()&os.ModeSymlink != 0 {
					return nil, fmt.Errorf("refusing to open symlink as audit log %q", cleaned)
				}
				if !fi.Mode().IsRegular() {
					return nil, fmt.Errorf("audit log %q is not a regular file", cleaned)
				}
			} else if !os.IsNotExist(fErr) {
				return nil, fmt.Errorf("inspect audit log path %q: %w", cleaned, fErr)
			}
		} else if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("audit log %q is not a regular file", cleaned)
		}
	} else if !os.IsNotExist(lErr) {
		return nil, fmt.Errorf("inspect audit log path %q: %w", cleaned, lErr)
	}

	parent := filepath.Dir(cleaned)
	if parent != "" && parent != "." {
		if _, pStatErr := os.Stat(parent); os.IsNotExist(pStatErr) {
			if err := os.MkdirAll(parent, 0750); err != nil {
				return nil, fmt.Errorf("create audit log directory %q: %w", parent, err)
			}
			if err := restrictPathPermissions(parent, 0750, true); err != nil {
				return nil, fmt.Errorf("restrict audit log directory %q: %w", parent, err)
			}
		} else if pStatErr != nil {
			return nil, fmt.Errorf("inspect audit log directory %q: %w", parent, pStatErr)
		}
	}

	f, err := os.OpenFile(cleaned, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
	if err != nil {
		return nil, fmt.Errorf("open audit log %q: %w", cleaned, err)
	}
	fInfo, statErr := f.Stat()
	if statErr != nil || !fInfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("audit log %q is not a regular file", cleaned)
	}
	if lInfo, lErr := os.Lstat(cleaned); lErr != nil || lInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(lInfo, fInfo) {
		_ = f.Close()
		return nil, fmt.Errorf("refusing to open symlink as audit log %q", cleaned)
	}
	if perm := fInfo.Mode().Perm(); runtime.GOOS != "windows" && perm&^0640 != 0 {
		if chmodErr := f.Chmod(perm & 0640); chmodErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("restrict audit log permissions %q: %w", cleaned, chmodErr)
		}
	}
	if err := restrictPathPermissions(cleaned, 0640, false); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("restrict audit log permissions %q: %w", cleaned, err)
	}

	return &AuditLogger{
		path:   cleaned,
		format: normFmt,
		f:      f,
		nowFn:  time.Now,
	}, nil
}

// Path returns the resolved log file path, or "" if audit logging is disabled.
func (l *AuditLogger) Path() string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.path
}

// Format returns the active audit log format ("text" or "json").
func (l *AuditLogger) Format() AuditLogFormat {
	if l == nil {
		return AuditLogText
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.format == "" {
		return AuditLogText
	}
	return l.format
}

// Log writes a single sanitized AuditEvent line to the audit log.
// Safe to call on a nil or disabled AuditLogger.
func (l *AuditLogger) Log(ev AuditEvent) {
	if l == nil {
		return
	}

	nowFn := l.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	sanitized := sanitizeAuditEvent(ev, nowFn)

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return
	}

	var line []byte
	if l.format == AuditLogJSON {
		raw, err := json.Marshal(sanitized)
		if err != nil {
			return
		}
		line = append(raw, '\n')
	} else {
		line = append([]byte(formatAuditEventLogfmt(sanitized)), '\n')
	}

	_, _ = l.f.Write(line)
}

// LogPipelineResult writes one structured entry per executed pipeline stage plus
// a final outcome summary entry to the audit log.
func (l *AuditLogger) LogPipelineResult(cmd string, res PipelineResult) {
	if l == nil {
		return
	}
	cmdName := strings.TrimSpace(cmd)
	if cmdName == "" {
		cmdName = "acme"
	}

	var totalDurationMs int64
	for _, st := range res.Stages {
		totalDurationMs += st.DurationMs
		stageName := strings.TrimSpace(st.Name)
		if stageName == "" && st.Stage > 0 {
			stageName = fmt.Sprintf("stage_%d", st.Stage)
		}

		lvl := "INFO"
		detail := st.Detail
		errMsg := ""
		switch st.Status {
		case "failed":
			lvl = "ERROR"
			errMsg = st.Detail
			detail = ""
		case "rolled_back":
			lvl = "WARN"
		}

		l.Log(AuditEvent{
			Level:      lvl,
			Command:    cmdName,
			Cert:       res.Name,
			Stage:      stageName,
			Status:     st.Status,
			DurationMs: st.DurationMs,
			Detail:     detail,
			Error:      errMsg,
		})
	}

	summaryLevel := "INFO"
	switch res.Action {
	case "failed":
		summaryLevel = "ERROR"
	case "rolled_back":
		if strings.EqualFold(cmdName, "rollback") && res.Error == "" {
			summaryLevel = "INFO"
		} else {
			summaryLevel = "ERROR"
		}
	case "issued", "renewed", "skipped", "dry_run", "revoked":
		summaryLevel = "INFO"
	default:
		if res.Error != "" || res.RolledBack {
			summaryLevel = "ERROR"
		}
	}

	summary := AuditEvent{
		Level:      summaryLevel,
		Command:    cmdName,
		Cert:       res.Name,
		Outcome:    res.Action,
		Serial:     res.NewSerial,
		OldSerial:  res.OldSerial,
		Target:     res.LiveTarget,
		DurationMs: totalDurationMs,
		Detail:     res.Reason,
		Error:      res.Error,
	}
	if res.NotAfter != nil {
		summary.Expires = res.NotAfter.UTC().Format(time.RFC3339)
		days := res.DaysRemaining
		summary.DaysRemaining = &days
	}
	if res.LiveTarget != "" {
		lv := res.LiveVerified
		lsm := res.LiveSerialMatch
		summary.LiveVerified = &lv
		summary.LiveSerialMatch = &lsm
	}
	if res.RolledBack {
		rb := true
		summary.RolledBack = &rb
	}

	l.Log(summary)
}

// Close closes the underlying audit log file. Safe to call multiple times or on nil.
func (l *AuditLogger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

func sanitizeAuditEvent(ev AuditEvent, nowFn func() time.Time) AuditEvent {
	ts := SanitizeLogValue(ev.Timestamp)
	if ts == "" {
		ts = nowFn().UTC().Format(time.RFC3339)
	}
	lvl := strings.ToUpper(SanitizeLogValue(ev.Level))
	switch lvl {
	case "INFO", "WARN", "ERROR":
	default:
		lvl = "INFO"
	}
	cmd := SanitizeLogValue(ev.Command)
	if cmd == "" {
		cmd = "acme"
	}
	return AuditEvent{
		Timestamp:       ts,
		Level:           lvl,
		Command:         cmd,
		Cert:            SanitizeLogValue(ev.Cert),
		Stage:           SanitizeLogValue(ev.Stage),
		Status:          SanitizeLogValue(ev.Status),
		Outcome:         SanitizeLogValue(ev.Outcome),
		Serial:          SanitizeLogValue(ev.Serial),
		OldSerial:       SanitizeLogValue(ev.OldSerial),
		Expires:         SanitizeLogValue(ev.Expires),
		DaysRemaining:   ev.DaysRemaining,
		Target:          SanitizeLogValue(ev.Target),
		LiveVerified:    ev.LiveVerified,
		LiveSerialMatch: ev.LiveSerialMatch,
		RolledBack:      ev.RolledBack,
		DurationMs:      ev.DurationMs,
		Detail:          SanitizeLogValue(ev.Detail),
		Error:           SanitizeLogValue(ev.Error),
	}
}

func formatAuditEventLogfmt(ev AuditEvent) string {
	var b strings.Builder
	writeKV := func(k, v string) {
		if v == "" {
			return
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(formatLogfmtValue(v))
	}

	writeKV("timestamp", ev.Timestamp)
	writeKV("level", ev.Level)
	writeKV("cmd", ev.Command)
	writeKV("cert", ev.Cert)
	writeKV("stage", ev.Stage)
	writeKV("status", ev.Status)
	writeKV("outcome", ev.Outcome)
	writeKV("serial", ev.Serial)
	writeKV("old_serial", ev.OldSerial)
	writeKV("expires", ev.Expires)
	if ev.DaysRemaining != nil {
		writeKV("days_remaining", strconv.Itoa(*ev.DaysRemaining))
	}
	writeKV("target", ev.Target)
	if ev.LiveVerified != nil {
		writeKV("live_verified", strconv.FormatBool(*ev.LiveVerified))
	}
	if ev.LiveSerialMatch != nil {
		writeKV("live_serial_match", strconv.FormatBool(*ev.LiveSerialMatch))
	}
	if ev.RolledBack != nil {
		writeKV("rolled_back", strconv.FormatBool(*ev.RolledBack))
	}
	if ev.DurationMs > 0 {
		writeKV("duration_ms", strconv.FormatInt(ev.DurationMs, 10))
	}
	writeKV("detail", ev.Detail)
	writeKV("error", ev.Error)

	return b.String()
}

func formatLogfmtValue(s string) string {
	if s == "" {
		return `""`
	}
	needsQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '"' || c == '=' || c == '\\' || c < 0x20 || c > 0x7e {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return s
	}
	return strconv.QuoteToASCII(s)
}

// checkAuditLogWritable verifies that the audit log file (or its nearest existing
// ancestor directory) is writable without creating stray files on disk.
func checkAuditLogWritable(logPath string, format AuditLogFormat) PreflightCheckResult {
	cleaned := filepath.Clean(logPath)
	info, err := os.Lstat(cleaned)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return PreflightCheckResult{
				Component: "logging",
				Name:      "audit_log",
				OK:        false,
				Error:     fmt.Sprintf("refusing symlink as audit log %q", cleaned),
			}
		}
		if info.IsDir() {
			return PreflightCheckResult{
				Component: "logging",
				Name:      "audit_log",
				OK:        false,
				Error:     fmt.Sprintf("audit log path %q is a directory", cleaned),
			}
		}
		if !info.Mode().IsRegular() {
			return PreflightCheckResult{
				Component: "logging",
				Name:      "audit_log",
				OK:        false,
				Error:     fmt.Sprintf("audit log %q is not a regular file", cleaned),
			}
		}
		f, openErr := os.OpenFile(cleaned, os.O_WRONLY|os.O_APPEND, 0640)
		if openErr != nil {
			return PreflightCheckResult{
				Component: "logging",
				Name:      "audit_log",
				OK:        false,
				Error:     fmt.Sprintf("audit log %q is not writable: %v", cleaned, openErr),
			}
		}
		_ = f.Close()
		return PreflightCheckResult{
			Component: "logging",
			Name:      "audit_log",
			OK:        true,
			Detail:    fmt.Sprintf("writable (%s, format=%s)", cleaned, format),
		}
	}
	if !os.IsNotExist(err) {
		return PreflightCheckResult{
			Component: "logging",
			Name:      "audit_log",
			OK:        false,
			Error:     fmt.Sprintf("cannot access audit log %q: %v", cleaned, err),
		}
	}

	parent := filepath.Dir(cleaned)
	if pInfo, pErr := os.Stat(parent); pErr == nil {
		if !pInfo.IsDir() {
			return PreflightCheckResult{
				Component: "logging",
				Name:      "audit_log",
				OK:        false,
				Error:     fmt.Sprintf("audit log parent %q is not a directory", parent),
			}
		}
		if wErr := probeAuditDirWritable(parent); wErr != nil {
			return PreflightCheckResult{
				Component: "logging",
				Name:      "audit_log",
				OK:        false,
				Error:     fmt.Sprintf("audit log directory %q is not writable: %v", parent, wErr),
			}
		}
		return PreflightCheckResult{
			Component: "logging",
			Name:      "audit_log",
			OK:        true,
			Detail:    fmt.Sprintf("writable (%s, format=%s)", cleaned, format),
		}
	} else if !os.IsNotExist(pErr) {
		return PreflightCheckResult{
			Component: "logging",
			Name:      "audit_log",
			OK:        false,
			Error:     fmt.Sprintf("cannot access audit log parent %q: %v", parent, pErr),
		}
	} else if _, lErr := os.Lstat(parent); lErr == nil {
		return PreflightCheckResult{
			Component: "logging",
			Name:      "audit_log",
			OK:        false,
			Error:     fmt.Sprintf("audit log parent %q is a broken symlink", parent),
		}
	}

	ancestor := parent
	for {
		next := filepath.Dir(ancestor)
		if next == ancestor {
			break
		}
		ancestor = next
		if st, sErr := os.Stat(ancestor); sErr == nil {
			if !st.IsDir() {
				return PreflightCheckResult{
					Component: "logging",
					Name:      "audit_log",
					OK:        false,
					Error:     fmt.Sprintf("audit log ancestor %q is not a directory", ancestor),
				}
			}
			if wErr := probeAuditDirWritable(ancestor); wErr != nil {
				return PreflightCheckResult{
					Component: "logging",
					Name:      "audit_log",
					OK:        false,
					Error:     fmt.Sprintf("audit log directory %q does not exist and parent %q is not writable: %v", parent, ancestor, wErr),
				}
			}
			return PreflightCheckResult{
				Component: "logging",
				Name:      "audit_log",
				OK:        true,
				Detail:    fmt.Sprintf("creatable under %s (%s, format=%s)", ancestor, cleaned, format),
			}
		} else if !os.IsNotExist(sErr) {
			return PreflightCheckResult{
				Component: "logging",
				Name:      "audit_log",
				OK:        false,
				Error:     fmt.Sprintf("cannot access audit log ancestor %q: %v", ancestor, sErr),
			}
		} else if _, lErr := os.Lstat(ancestor); lErr == nil {
			return PreflightCheckResult{
				Component: "logging",
				Name:      "audit_log",
				OK:        false,
				Error:     fmt.Sprintf("audit log ancestor %q is a broken symlink", ancestor),
			}
		}
	}

	return PreflightCheckResult{
		Component: "logging",
		Name:      "audit_log",
		OK:        false,
		Error:     fmt.Sprintf("cannot verify writable parent directory for audit log %q", cleaned),
	}
}

func probeAuditDirWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".peep-acme-logcheck-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}
