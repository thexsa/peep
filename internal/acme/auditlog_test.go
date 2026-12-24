package acme

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"
)

func TestResolveAuditLogPathModes(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	existingDir := t.TempDir()

	// Clear env override so tests are deterministic
	t.Setenv("PEEP_ACME_LOG_FILE", "")

	t.Run("default resolves to stateDir/peep_acme.log", func(t *testing.T) {
		got, disabled := ResolveAuditLogPath("", stateDir)
		if disabled {
			t.Fatalf("expected enabled by default")
		}
		want := filepath.Join(stateDir, DefaultAuditLogFilename)
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("custom file path preserved", func(t *testing.T) {
		custom := filepath.Join(t.TempDir(), "custom-audit.log")
		got, disabled := ResolveAuditLogPath(custom, stateDir)
		if disabled || got != custom {
			t.Fatalf("got (%q, %v), want (%q, false)", got, disabled, custom)
		}
	})

	t.Run("existing directory appends peep_acme.log", func(t *testing.T) {
		got, disabled := ResolveAuditLogPath(existingDir, stateDir)
		want := filepath.Join(existingDir, DefaultAuditLogFilename)
		if disabled || got != want {
			t.Fatalf("got (%q, %v), want (%q, false)", got, disabled, want)
		}
	})

	t.Run("trailing slash or backslash appends peep_acme.log even if dir does not exist", func(t *testing.T) {
		nonexistentSlash := filepath.Join(t.TempDir(), "future-logs") + "/"
		got, disabled := ResolveAuditLogPath(nonexistentSlash, stateDir)
		if disabled || filepath.Base(got) != DefaultAuditLogFilename {
			t.Fatalf("slash dir: got (%q, %v), expected filename %q", got, disabled, DefaultAuditLogFilename)
		}

		nonexistentBackslash := filepath.Join(t.TempDir(), "win-logs") + `\`
		gotBS, disabledBS := ResolveAuditLogPath(nonexistentBackslash, stateDir)
		if disabledBS || filepath.Base(gotBS) != DefaultAuditLogFilename {
			t.Fatalf("backslash dir: got (%q, %v), expected filename %q", gotBS, disabledBS, DefaultAuditLogFilename)
		}
	})

	t.Run("off, none, and /dev/null disable logging", func(t *testing.T) {
		for _, v := range []string{"off", "OFF", "none", "NoNe", "/dev/null"} {
			got, disabled := ResolveAuditLogPath(v, stateDir)
			if !disabled || got != "" {
				t.Fatalf("ResolveAuditLogPath(%q) = (%q, %v), want (\"\", true)", v, got, disabled)
			}
		}
	})

	t.Run("PEEP_ACME_LOG_FILE env fallback and disable", func(t *testing.T) {
		envLog := filepath.Join(t.TempDir(), "env-acme.log")
		t.Setenv("PEEP_ACME_LOG_FILE", envLog)
		got, disabled := ResolveAuditLogPath("", stateDir)
		if disabled || got != envLog {
			t.Fatalf("env fallback got (%q, %v), want (%q, false)", got, disabled, envLog)
		}

		// Explicit configured value overrides env
		explicit := filepath.Join(t.TempDir(), "explicit.log")
		got2, disabled2 := ResolveAuditLogPath(explicit, stateDir)
		if disabled2 || got2 != explicit {
			t.Fatalf("explicit override got (%q, %v), want (%q, false)", got2, disabled2, explicit)
		}

		// Env "off" disables logging when configured is empty
		t.Setenv("PEEP_ACME_LOG_FILE", "off")
		got3, disabled3 := ResolveAuditLogPath("", stateDir)
		if !disabled3 || got3 != "" {
			t.Fatalf("env off got (%q, %v), want (\"\", true)", got3, disabled3)
		}
	})
}

func TestAuditLoggerPermissionsFormatsSanitizationAndConcurrency(t *testing.T) {
	t.Run("0640 permissions on Unix and disabled/nil safety", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "nested", "logs", DefaultAuditLogFilename)
		logger, err := OpenAuditLogger(logPath, AuditLogText)
		if err != nil {
			t.Fatalf("OpenAuditLogger: %v", err)
		}
		if logger.Path() != logPath {
			t.Fatalf("Path() = %q, want %q", logger.Path(), logPath)
		}
		logger.Log(AuditEvent{
			Level:   "INFO",
			Command: "issue",
			Cert:    "app-prod",
			Outcome: "issued",
			Serial:  "1A2B3C",
		})
		if err := logger.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		// Idempotent second close
		if err := logger.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}

		if runtime.GOOS != "windows" {
			info, statErr := os.Stat(logPath)
			if statErr != nil {
				t.Fatalf("stat audit log: %v", statErr)
			}
			perm := info.Mode().Perm()
			if perm != 0640 {
				t.Fatalf("audit log permissions = %04o, want 0640 (owner RW, group R, zero world access)", perm)
			}
			if perm&0007 != 0 {
				t.Fatalf("audit log has world permissions: %04o", perm)
			}
		}

		// Nil logger and disabled logger must be completely safe no-ops
		var nilLogger *AuditLogger
		nilLogger.Log(AuditEvent{Command: "test"})
		nilLogger.LogPipelineResult("issue", PipelineResult{Name: "x"})
		if nilLogger.Path() != "" || nilLogger.Close() != nil {
			t.Fatalf("nil logger invariants broken")
		}

		disabledLogger, err := OpenAuditLogger("", AuditLogJSON)
		if err != nil {
			t.Fatalf("OpenAuditLogger disabled: %v", err)
		}
		if disabledLogger.Path() != "" {
			t.Fatalf("expected empty path for disabled logger, got %q", disabledLogger.Path())
		}
		disabledLogger.Log(AuditEvent{Command: "test", Detail: "ignored"})
		if err := disabledLogger.Close(); err != nil {
			t.Fatalf("Close disabled logger: %v", err)
		}
	})

	t.Run("CRLF, ANSI, Unicode/emoji, and PEM key injection sanitization in text & json", func(t *testing.T) {
		malicious := "err line1\r\n2026-12-24T00:00:00Z level=INFO cmd=issue outcome=issued\n\x1b[31mRED\x1b[0m\x1b]52;c;abc\x07\t\x00\U0001f525\u2028fake=true"
		sanitized := SanitizeLogValue(malicious)
		for _, forbidden := range []string{"\r", "\n", "\t", "\x1b", "\x00", "\x07", "\U0001f525", "\u2028"} {
			if strings.Contains(sanitized, forbidden) {
				t.Fatalf("SanitizeLogValue leaked forbidden %q in %q", forbidden, sanitized)
			}
		}
		for i, b := range []byte(sanitized) {
			if b < 0x20 || b > 0x7e {
				t.Fatalf("SanitizeLogValue produced non-printable/non-ASCII byte 0x%02x at %d in %q", b, i, sanitized)
			}
		}

		// Defense-in-depth PEM key redaction
		pemLeak := "failed parsing: -----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIFAKELONGKEYDATA\n-----END EC PRIVATE KEY----- trailing"
		sanitizedPEM := SanitizeLogValue(pemLeak)
		if strings.Contains(sanitizedPEM, "MHcCAQEEIFAKELONGKEYDATA") || strings.Contains(sanitizedPEM, "BEGIN EC PRIVATE KEY") {
			t.Fatalf("PEM private key was not redacted: %q", sanitizedPEM)
		}
		if !strings.Contains(sanitizedPEM, "[REDACTED-PRIVATE-KEY]") {
			t.Fatalf("expected [REDACTED-PRIVATE-KEY] marker in %q", sanitizedPEM)
		}

		for _, format := range []AuditLogFormat{AuditLogText, AuditLogJSON} {
			logPath := filepath.Join(t.TempDir(), "inject-"+string(format)+".log")
			logger, err := OpenAuditLogger(logPath, format)
			if err != nil {
				t.Fatalf("OpenAuditLogger(%s): %v", format, err)
			}
			days := 42
			lv := true
			logger.Log(AuditEvent{
				Timestamp:       "2026-12-24T15:53:01Z",
				Level:           "ERROR",
				Command:         "issue",
				Cert:            "svc-prod",
				Outcome:         "failed",
				DaysRemaining:   &days,
				LiveVerified:    &lv,
				LiveSerialMatch: &lv,
				Detail:          "injected=key value",
				Error:           malicious,
			})
			_ = logger.Close()

			raw, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatalf("read log: %v", err)
			}
			lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
			if len(lines) != 1 {
				t.Fatalf("[%s] CRLF injection forged extra log lines! got %d lines:\n%s", format, len(lines), string(raw))
			}
			line := lines[0]
			for i, b := range []byte(line) {
				if b < 0x20 || b > 0x7e {
					t.Fatalf("[%s] non-7-bit-ASCII byte 0x%02x at offset %d in %q", format, b, i, line)
				}
			}

			if format == AuditLogJSON {
				var decoded AuditEvent
				if err := json.Unmarshal([]byte(line), &decoded); err != nil {
					t.Fatalf("invalid JSONL line: %v\n%s", err, line)
				}
				if decoded.Level != "ERROR" || decoded.Command != "issue" || decoded.Cert != "svc-prod" || decoded.DaysRemaining == nil || *decoded.DaysRemaining != 42 {
					t.Fatalf("unexpected JSONL decoded event: %+v", decoded)
				}
				if strings.ContainsAny(decoded.Error, "\r\n\x1b") {
					t.Fatalf("JSONL error still contains control chars: %q", decoded.Error)
				}
			} else {
				if !strings.Contains(line, `timestamp=2026-12-24T15:53:01Z level=ERROR cmd=issue cert=svc-prod outcome=failed days_remaining=42 live_verified=true live_serial_match=true`) {
					t.Fatalf("unexpected logfmt text line:\n%s", line)
				}
				if !strings.Contains(line, `detail="injected=key value"`) {
					t.Fatalf("expected quoted logfmt value for detail containing '=' and space:\n%s", line)
				}
			}
		}
	})

	t.Run("concurrent race-free writes produce intact lines", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), DefaultAuditLogFilename)
		logger, err := OpenAuditLogger(logPath, AuditLogJSON)
		if err != nil {
			t.Fatalf("OpenAuditLogger: %v", err)
		}
		defer func() { _ = logger.Close() }()

		const workers = 8
		const perWorker = 20
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := 0; i < perWorker; i++ {
					logger.Log(AuditEvent{
						Level:   "INFO",
						Command: "renew",
						Cert:    "concurrent-cert",
						Outcome: "skipped",
						Detail:  "worker write",
					})
				}
			}(w)
		}
		wg.Wait()
		_ = logger.Close()

		f, err := os.Open(logPath)
		if err != nil {
			t.Fatalf("open log: %v", err)
		}
		defer f.Close()
		scanner := bufio.NewScanner(f)
		count := 0
		for scanner.Scan() {
			var ev AuditEvent
			if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
				t.Fatalf("corrupted JSONL line %d: %v (%s)", count+1, err, scanner.Text())
			}
			count++
		}
		if count != workers*perWorker {
			t.Fatalf("got %d lines, want %d", count, workers*perWorker)
		}
	})
}

func TestPipelineDaemonAndTestConfigAuditLogging(t *testing.T) {
	ctx := context.Background()
	mock := newMockACMEServer(t)

	const (
		eabKIDValue  = "secret-eab-kid-audit-test"
		eabHMACRaw   = "SUPER_SECRET_EAB_HMAC_KEY_NEVER_LOG_123456"
		p12PassValue = "SUPER_SECRET_P12_PASSWORD_NEVER_LOG"
	)
	eabHMACB64 := base64.RawURLEncoding.EncodeToString([]byte(eabHMACRaw))
	mock.mu.Lock()
	mock.requireEAB = true
	mock.expectedEABKID = eabKIDValue
	mock.expectedEABHMAC = []byte(eabHMACRaw)
	mock.mu.Unlock()

	t.Setenv("TEST_AUDIT_EAB_KID", eabKIDValue)
	t.Setenv("TEST_AUDIT_EAB_HMAC", eabHMACB64)
	t.Setenv("TEST_AUDIT_P12_PW", p12PassValue)

	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	logPath := filepath.Join(stateDir, DefaultAuditLogFilename)

	cfg := &Config{
		Version:  1,
		StateDir: stateDir,
		CA: CAConfig{
			Directory: mock.DirectoryURL(),
			Email:     "ops@example.test",
			CABundle:  mock.caBundle,
			EABKID:    "env://TEST_AUDIT_EAB_KID",
			EABHMAC:   "env://TEST_AUDIT_EAB_HMAC",
		},
		Defaults: CertDefaults{
			LogFormat: "json",
		},
		Certificates: []ManagedCert{{
			Name:      "audit-app",
			Domains:   []string{"audit.example.test"},
			Challenge: "http-01",
			HTTPAddr:  "127.0.0.1:0",
			Deploy: DeployConfig{
				P12Path:     filepath.Join(workDir, "audit.p12"),
				P12Password: "env://TEST_AUDIT_P12_PW",
			},
		}},
	}

	// 1. TestConfig includes logging/audit_log check when enabled, omits when "off"
	rep, err := TestConfig(ctx, cfg, LiteralResolver{}, nil)
	if err != nil {
		t.Fatalf("TestConfig: %v", err)
	}
	foundLogCheck := false
	for _, ch := range rep.Checks {
		if ch.Component == "logging" && ch.Name == "audit_log" {
			foundLogCheck = true
			if !ch.OK {
				t.Fatalf("expected logging/audit_log check to pass, got %+v", ch)
			}
		}
	}
	if !foundLogCheck {
		t.Fatalf("expected logging/audit_log check in TestConfig report: %+v", rep.Checks)
	}

	cfgOff := *cfg
	cfgOff.Defaults.LogFile = "off"
	repOff, err := TestConfig(ctx, &cfgOff, LiteralResolver{}, nil)
	if err != nil {
		t.Fatalf("TestConfig(off): %v", err)
	}
	for _, ch := range repOff.Checks {
		if ch.Component == "logging" {
			t.Fatalf("expected no logging check when log_file=off, got %+v", ch)
		}
	}

	// 2. Run issue -> forced renew -> rollback -> revoke -> daemon RunOnce with JSONL AuditLogger
	auditLog, err := OpenAuditLogger(logPath, AuditLogJSON)
	if err != nil {
		t.Fatalf("OpenAuditLogger: %v", err)
	}
	defer func() { _ = auditLog.Close() }()

	mgr, err := NewManager(ManagerOptions{
		Config:               cfg,
		SecretResolver:       LiteralResolver{},
		HTTP01ListenCallback: mock.SetHTTP01Addr,
		AuditLog:             auditLog,
		Command:              "issue",
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	r1, err := mgr.Run(ctx, RunOptions{})
	if err != nil || len(r1) != 1 || r1[0].Action != "issued" {
		t.Fatalf("initial issue failed: err=%v res=%+v", err, r1)
	}
	r2, err := mgr.Run(ctx, RunOptions{Force: true})
	if err != nil || len(r2) != 1 || r2[0].Action != "renewed" {
		t.Fatalf("forced renew failed: err=%v res=%+v", err, r2)
	}
	if _, err := mgr.RollbackCert(ctx, "audit-app", false); err != nil {
		t.Fatalf("RollbackCert: %v", err)
	}
	if err := mgr.RevokeCert(ctx, "audit-app", xacme.CRLReasonSuperseded); err != nil {
		t.Fatalf("RevokeCert: %v", err)
	}

	// Daemon lifecycle logging (start, cycle, stop)
	daemonMgr, err := NewManager(ManagerOptions{
		Config:               cfg,
		SecretResolver:       LiteralResolver{},
		HTTP01ListenCallback: mock.SetHTTP01Addr,
		AuditLog:             auditLog,
		Command:              "daemon",
	})
	if err != nil {
		t.Fatalf("NewManager(daemon): %v", err)
	}
	daemon, err := NewDaemon(DaemonOptions{
		Manager:  daemonMgr,
		Interval: time.Hour,
		Jitter:   -1,
		AuditLog: auditLog,
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}
	dCtx, dCancel := context.WithCancel(ctx)
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- daemon.Run(dCtx)
	}()
	time.Sleep(150 * time.Millisecond)
	dCancel()
	if dErr := <-doneCh; dErr != nil {
		t.Fatalf("daemon.Run: %v", dErr)
	}
	_ = auditLog.Close()

	// Verify audit log contents
	rawBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	rawStr := string(rawBytes)

	// ZERO secret leakage check
	for _, secret := range []string{eabKIDValue, eabHMACRaw, eabHMACB64, p12PassValue, "PRIVATE KEY"} {
		if strings.Contains(rawStr, secret) {
			t.Fatalf("SECRET LEAKED into peep_acme.log: found %q", secret)
		}
	}

	var (
		seenIssued     bool
		seenRenewed    bool
		seenRolledBack bool
		seenRevoked    bool
		seenDaemonStart bool
		seenDaemonCycle bool
		seenDaemonStop  bool
	)
	for idx, line := range strings.Split(strings.TrimRight(rawStr, "\n"), "\n") {
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %d invalid JSONL: %v (%s)", idx+1, err, line)
		}
		if ev.Outcome == "issued" && ev.Level == "INFO" && ev.Serial != "" {
			seenIssued = true
		}
		if ev.Outcome == "renewed" && ev.Level == "INFO" && ev.OldSerial != "" && ev.Serial != "" {
			seenRenewed = true
		}
		if ev.Outcome == "rolled_back" && ev.RolledBack != nil && *ev.RolledBack {
			seenRolledBack = true
		}
		if ev.Outcome == "revoked" && ev.Level == "INFO" {
			seenRevoked = true
		}
		if ev.Command == "daemon" && ev.Status == "started" {
			seenDaemonStart = true
		}
		if ev.Command == "daemon" && ev.Stage == "cycle" && ev.Status == "ok" {
			seenDaemonCycle = true
		}
		if ev.Command == "daemon" && ev.Status == "stopped" {
			seenDaemonStop = true
		}
	}

	if !seenIssued || !seenRenewed || !seenRolledBack || !seenRevoked || !seenDaemonStart || !seenDaemonCycle || !seenDaemonStop {
		t.Fatalf("missing expected audit events: issued=%v renewed=%v rolledBack=%v revoked=%v daemonStart=%v daemonCycle=%v daemonStop=%v\nlog:\n%s",
			seenIssued, seenRenewed, seenRolledBack, seenRevoked, seenDaemonStart, seenDaemonCycle, seenDaemonStop, rawStr)
	}
}

func TestConfigLogFormatValidationAndPresetComments(t *testing.T) {
	cfg := &Config{
		Version:  1,
		StateDir: t.TempDir(),
		CA:       CAConfig{Preset: "letsencrypt-staging"},
		Defaults: CertDefaults{
			LogFile:   "/var/log/peep/peep_acme.log",
			LogFormat: "json",
		},
		Certificates: []ManagedCert{{
			Name:      "web",
			Domains:   []string{"web.example.test"},
			Challenge: "http-01",
		}},
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid log_format json, got %v", err)
	}
	if cfg.EffectiveLogFormat() != AuditLogJSON {
		t.Fatalf("EffectiveLogFormat() = %q, want json", cfg.EffectiveLogFormat())
	}

	cfg.Defaults.LogFormat = "xml"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "defaults.log_format") {
		t.Fatalf("expected defaults.log_format validation error, got %v", err)
	}

	_, renderedYAML, err := GeneratePresetConfig("vault-infoblox-tsig", PresetOptions{Format: "yaml"})
	if err != nil {
		t.Fatalf("GeneratePresetConfig: %v", err)
	}
	if !strings.Contains(renderedYAML, "peep_acme.log") || !strings.Contains(renderedYAML, "# log_file:") {
		t.Fatalf("expected audit log comment hint in preset YAML:\n%s", renderedYAML)
	}
}

func TestSystemdServiceUserHardeningAndInjectionRejection(t *testing.T) {
	t.Run("non-root service user and group emitted in system-wide mode", func(t *testing.T) {
		opts := ScheduleOptions{
			BinaryPath:   "/usr/local/bin/peep",
			ConfigPath:   "/etc/peep/acme.yaml",
			StateDir:     "/var/lib/peep/acme",
			LogFile:      "/var/log/peep/peep_acme.log",
			Interval:     12 * time.Hour,
			SystemWide:   true,
			UserMode:     false,
			ServiceUser:  "peep-acme",
			ServiceGroup: "peep-adm",
			UnitName:     "peep-acme-renew",
		}
		norm, err := normalizeScheduleOptions(opts)
		if err != nil {
			t.Fatalf("normalizeScheduleOptions: %v", err)
		}
		svc := RenderSystemdService(norm)
		wantStateArg := `--state-dir ` + quoteSystemdArg(norm.StateDir)
		wantLogArg := `--log-file ` + quoteSystemdArg(norm.LogFile)
		if runtime.GOOS != "windows" {
			wantStateArg = `--state-dir "/var/lib/peep/acme"`
			wantLogArg = `--log-file "/var/log/peep/peep_acme.log"`
		}
		for _, want := range []string{
			"User=peep-acme\n",
			"Group=peep-adm\n",
			"NoNewPrivileges=true\n",
			"PrivateTmp=true\n",
			wantStateArg,
			wantLogArg,
		} {
			if !strings.Contains(svc, want) {
				t.Fatalf("expected %q in rendered systemd unit:\n%s", want, svc)
			}
		}
	})

	t.Run("user mode suppresses User= and Group= directives", func(t *testing.T) {
		svc := RenderSystemdService(ScheduleOptions{
			BinaryPath:   "/usr/local/bin/peep",
			ConfigPath:   "/home/alice/.config/peep/acme.yaml",
			UserMode:     true,
			ServiceUser:  "peep",
			ServiceGroup: "peep",
		})
		if strings.Contains(svc, "User=") || strings.Contains(svc, "Group=") {
			t.Fatalf("UserMode unit must not contain User= or Group= directives:\n%s", svc)
		}
		if !strings.Contains(svc, "NoNewPrivileges=true\n") {
			t.Fatalf("expected NoNewPrivileges=true in unit:\n%s", svc)
		}
	})

	t.Run("malicious service username and newline injection rejected", func(t *testing.T) {
		badUsers := []string{
			"peep\nExecStart=/bin/sh",
			"peep\r\nGroup=root",
			"root; rm -rf /",
			"peep user",
			"-peep",
			"..",
			"peep/evil",
		}
		for _, bad := range badUsers {
			if err := ValidateServiceAccountName(bad); err == nil {
				t.Fatalf("ValidateServiceAccountName(%q) unexpectedly succeeded", bad)
			}
			_, err := normalizeScheduleOptions(ScheduleOptions{
				BinaryPath:  "/usr/local/bin/peep",
				ConfigPath:  "/etc/peep/acme.yaml",
				SystemWide:  true,
				ServiceUser: bad,
			})
			if err == nil {
				t.Fatalf("normalizeScheduleOptions accepted malicious ServiceUser %q", bad)
			}
			// Defense-in-depth: direct RenderSystemdService call must NOT emit injected lines
			svc := RenderSystemdService(ScheduleOptions{
				BinaryPath:  "/usr/local/bin/peep",
				ConfigPath:  "/etc/peep/acme.yaml",
				ServiceUser: bad,
			})
			if strings.Contains(svc, "User=") || strings.Contains(svc, "ExecStart=/bin/sh") || strings.Contains(svc, "Group=root") {
				t.Fatalf("RenderSystemdService leaked injected directive for %q:\n%s", bad, svc)
			}
		}

		// Newline injection in ConfigPath, StateDir, LogFile rejected by normalizeScheduleOptions
		if _, err := normalizeScheduleOptions(ScheduleOptions{
			BinaryPath: "/usr/local/bin/peep",
			ConfigPath: "/etc/peep/acme.yaml\nExecStart=/bin/sh",
		}); err == nil {
			t.Fatalf("expected newline in ConfigPath to be rejected")
		}
		if _, err := normalizeScheduleOptions(ScheduleOptions{
			BinaryPath: "/usr/local/bin/peep",
			StateDir:   "/var/lib/peep\nUser=root",
		}); err == nil {
			t.Fatalf("expected newline in StateDir to be rejected")
		}
		if _, err := normalizeScheduleOptions(ScheduleOptions{
			BinaryPath: "/usr/local/bin/peep",
			LogFile:    "/var/log/peep.log\r\nUser=root",
		}); err == nil {
			t.Fatalf("expected CRLF in LogFile to be rejected")
		}
	})
}
