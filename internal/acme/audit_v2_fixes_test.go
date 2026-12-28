package acme

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestBUG11_OptionA_UncommittedFirstIssuanceResume(t *testing.T) {
	ctx := context.Background()

	t.Run("Stage 4 external deploy failure resumes without second OrderAndIssue", func(t *testing.T) {
		mock := newMockACMEServer(t)
		workDir := t.TempDir()
		deployDir := filepath.Join(workDir, "deploy")
		fullchainPath := filepath.Join(deployDir, "app.fullchain.pem")
		goodKeyPath := filepath.Join(deployDir, "app.key")
		brokenKeyDir := filepath.Join(deployDir, "key-is-a-dir")
		if err := os.MkdirAll(brokenKeyDir, 0755); err != nil {
			t.Fatal(err)
		}
		triggerFile := filepath.Join(workDir, "reload.trigger")

		liveSrv := startReloadableTLSServer(t, tls.Certificate{})
		watchCertReloadFile(t, triggerFile, fullchainPath, goodKeyPath, liveSrv)

		hookCmd := fmt.Sprintf("echo reload > %q", triggerFile)
		if runtime.GOOS == "windows" {
			hookCmd = fmt.Sprintf(`echo reload > "%s"`, triggerFile)
		}

		cfg := &Config{
			Version:  1,
			StateDir: filepath.Join(workDir, "state"),
			CA: CAConfig{
				Directory: mock.DirectoryURL(),
				CABundle:  mock.caBundle,
			},
			Defaults: CertDefaults{
				VerifyRetries: 15,
				VerifyDelay:   "40ms",
			},
			Certificates: []ManagedCert{{
				Name:      "resume-s4",
				Domains:   []string{"s4.example.test"},
				Challenge: "http-01",
				HTTPAddr:  "127.0.0.1:0",
				Deploy: DeployConfig{
					FullchainPath: fullchainPath,
					KeyPath:       brokenKeyDir, // Fails in Stage 4 prep.WriteAll() AFTER live/ is written
				},
				PostHook:     hookCmd,
				VerifyTarget: liveSrv.Addr(),
				VerifySNI:    "s4.example.test",
			}},
		}

		mgr1, err := NewManager(ManagerOptions{
			Config:               cfg,
			HTTP01ListenCallback: mock.SetHTTP01Addr,
		})
		if err != nil {
			t.Fatalf("NewManager #1: %v", err)
		}

		// Run #1: issues from CA, writes live/ & archive/, fails Stage 4 external deploy
		r1, err := mgr1.Run(ctx, RunOptions{})
		if err != nil {
			t.Fatalf("Run #1: %v", err)
		}
		if r1[0].Action != "failed" || r1[0].RolledBack {
			t.Fatalf("expected Stage 4 failure without rollback on first issuance, got: %+v", r1[0])
		}
		issuedSerial := r1[0].NewSerial
		if issuedSerial == "" {
			t.Fatalf("expected issued serial on Run #1")
		}
		mock.mu.Lock()
		ordersAfterRun1 := len(mock.orders)
		mock.mu.Unlock()
		if ordersAfterRun1 != 1 {
			t.Fatalf("expected 1 ACME order on Run #1, got %d", ordersAfterRun1)
		}
		if st, _ := mgr1.Store().LoadCertState("resume-s4"); st != nil && st.LastRenewed != nil {
			t.Fatalf("expected LastRenewed == nil after Stage 4 failure, got %+v", st)
		}

		// Fix external deploy path and re-run WITHOUT Force: must NOT skip and must NOT call OrderAndIssue!
		cfg.Certificates[0].Deploy.KeyPath = goodKeyPath
		mgr2, err := NewManager(ManagerOptions{
			Config:               cfg,
			HTTP01ListenCallback: mock.SetHTTP01Addr,
		})
		if err != nil {
			t.Fatalf("NewManager #2: %v", err)
		}
		r2, err := mgr2.Run(ctx, RunOptions{})
		if err != nil {
			t.Fatalf("Run #2: %v", err)
		}
		if r2[0].Action != "issued" || r2[0].NewSerial != issuedSerial || r2[0].OldSerial != "" {
			t.Fatalf("expected clean resumed 'issued' outcome for serial %s, got: %+v", issuedSerial, r2[0])
		}
		if !r2[0].PreAuditPassed || !r2[0].HookExecuted || !r2[0].LiveVerified || !r2[0].LiveSerialMatch {
			t.Fatalf("expected Stages 3-6 to run during resume, got: %+v", r2[0])
		}
		mock.mu.Lock()
		ordersAfterRun2 := len(mock.orders)
		mock.mu.Unlock()
		if ordersAfterRun2 != 1 {
			t.Fatalf("resume burned an extra ACME order! got %d orders, want 1", ordersAfterRun2)
		}

		st2, err := mgr2.Store().LoadCertState("resume-s4")
		if err != nil || st2 == nil || st2.LastRenewed == nil || st2.PreviousGeneration != "" {
			t.Fatalf("expected committed state.json with LastRenewed != nil and empty PreviousGeneration, got err=%v st=%+v", err, st2)
		}
		gens, err := mgr2.Store().ListGenerations("resume-s4")
		if err != nil || len(gens) != 1 {
			t.Fatalf("expected exactly 1 archived generation (no duplicate/orphan), got %v (err=%v)", gens, err)
		}

		// Run #3: now committed -> must return "skipped"
		r3, err := mgr2.Run(ctx, RunOptions{})
		if err != nil || r3[0].Action != "skipped" {
			t.Fatalf("expected Run #3 to skip committed cert, got err=%v res=%+v", err, r3)
		}
	})

	t.Run("Stage 5 post_hook failure and Stage 6 live_verify failure resume cleanly without re-issuing", func(t *testing.T) {
		mock := newMockACMEServer(t)
		workDir := t.TempDir()
		deployDir := filepath.Join(workDir, "deploy")
		fullchainPath := filepath.Join(deployDir, "app.fullchain.pem")
		keyPath := filepath.Join(deployDir, "app.key")
		triggerFile := filepath.Join(workDir, "reload.trigger")

		liveSrv := startReloadableTLSServer(t, tls.Certificate{})
		watchCertReloadFile(t, triggerFile, fullchainPath, keyPath, liveSrv)

		goodHook := fmt.Sprintf("echo reload > %q", triggerFile)
		if runtime.GOOS == "windows" {
			goodHook = fmt.Sprintf(`echo reload > "%s"`, triggerFile)
		}

		cfg := &Config{
			Version:  1,
			StateDir: filepath.Join(workDir, "state"),
			CA: CAConfig{
				Directory: mock.DirectoryURL(),
				CABundle:  mock.caBundle,
			},
			Defaults: CertDefaults{
				VerifyRetries: 3,
				VerifyDelay:   "25ms",
			},
			Certificates: []ManagedCert{{
				Name:      "resume-s5-s6",
				Domains:   []string{"s5.example.test"},
				Challenge: "http-01",
				HTTPAddr:  "127.0.0.1:0",
				Deploy: DeployConfig{
					FullchainPath: fullchainPath,
					KeyPath:       keyPath,
				},
				PostHook:     "exit 1",
				VerifyTarget: liveSrv.Addr(),
				VerifySNI:    "s5.example.test",
			}},
		}

		// 1. First issuance fails in Stage 5 (broken PostHook)
		mgr1, err := NewManager(ManagerOptions{Config: cfg, HTTP01ListenCallback: mock.SetHTTP01Addr})
		if err != nil {
			t.Fatal(err)
		}
		r1, err := mgr1.Run(ctx, RunOptions{})
		if err != nil || r1[0].Action != "failed" || r1[0].RolledBack {
			t.Fatalf("expected Stage 5 failure on Run #1, got err=%v res=%+v", err, r1)
		}
		issuedSerial := r1[0].NewSerial

		// 2. Fix PostHook, but freeze live server so Stage 6 fails (still 0 extra ACME orders!)
		liveSrv.SetFrozen(true)
		cfg.Certificates[0].PostHook = goodHook
		cfg.Defaults.VerifyRetries = 2
		mgr2, err := NewManager(ManagerOptions{Config: cfg, HTTP01ListenCallback: mock.SetHTTP01Addr})
		if err != nil {
			t.Fatal(err)
		}
		r2, err := mgr2.Run(ctx, RunOptions{})
		if err != nil || r2[0].Action != "failed" || r2[0].RolledBack {
			t.Fatalf("expected Stage 6 failure on Run #2, got err=%v res=%+v", err, r2)
		}

		// 3. Unfreeze live server and re-run -> Stage 5 triggers reload, Stage 6 verifies, Stage 7 commits!
		liveSrv.SetFrozen(false)
		cfg.Defaults.VerifyRetries = 15
		mgr3, err := NewManager(ManagerOptions{Config: cfg, HTTP01ListenCallback: mock.SetHTTP01Addr})
		if err != nil {
			t.Fatal(err)
		}
		r3, err := mgr3.Run(ctx, RunOptions{})
		if err != nil || r3[0].Action != "issued" || r3[0].NewSerial != issuedSerial || !r3[0].LiveVerified || !r3[0].LiveSerialMatch {
			t.Fatalf("expected full resumed commit on Run #3, got err=%v res=%+v", err, r3)
		}

		mock.mu.Lock()
		totalOrders := len(mock.orders)
		mock.mu.Unlock()
		if totalOrders != 1 {
			t.Fatalf("expected only 1 ACME order across all 3 runs, got %d", totalOrders)
		}
		gens, _ := mgr3.Store().ListGenerations("resume-s5-s6")
		if len(gens) != 1 {
			t.Fatalf("expected 1 archived generation after multi-stage resume, got %v", gens)
		}
	})

	t.Run("key_alg drift on uncommitted bundle re-issues and prunes uncommitted generation", func(t *testing.T) {
		mock := newMockACMEServer(t)
		cfg := &Config{
			Version:  1,
			StateDir: t.TempDir(),
			CA: CAConfig{
				Directory: mock.DirectoryURL(),
				CABundle:  mock.caBundle,
			},
			Certificates: []ManagedCert{{
				Name:      "drift-uncommitted",
				Domains:   []string{"drift.example.test"},
				Challenge: "http-01",
				HTTPAddr:  "127.0.0.1:0",
				KeyAlg:    "ecdsa-p256",
				PostHook:  "exit 1",
			}},
		}
		mgr1, err := NewManager(ManagerOptions{Config: cfg, HTTP01ListenCallback: mock.SetHTTP01Addr})
		if err != nil {
			t.Fatal(err)
		}
		r1, _ := mgr1.Run(ctx, RunOptions{})
		if r1[0].Action != "failed" {
			t.Fatalf("expected Run #1 failure, got %+v", r1[0])
		}

		// Switch key_alg to rsa-2048 and remove failing hook -> must re-issue and leave no orphan rollback target
		cfg.Certificates[0].KeyAlg = "rsa-2048"
		cfg.Certificates[0].PostHook = ""
		mgr2, err := NewManager(ManagerOptions{Config: cfg, HTTP01ListenCallback: mock.SetHTTP01Addr})
		if err != nil {
			t.Fatal(err)
		}
		r2, err := mgr2.Run(ctx, RunOptions{})
		if err != nil || r2[0].Action != "issued" || r2[0].NewSerial == r1[0].NewSerial {
			t.Fatalf("expected replacement issuance for key_alg drift, got err=%v res=%+v", err, r2)
		}
		gens, _ := mgr2.Store().ListGenerations("drift-uncommitted")
		if len(gens) != 1 {
			t.Fatalf("expected orphan uncommitted generation pruned, got %v", gens)
		}
	})
}

func TestSEC04AndBUG59_AuditLogSymlinkPermissionsAndAncestors(t *testing.T) {
	dir := t.TempDir()

	// BUG-59: regular file in ancestor path must report OK=false
	regFile := filepath.Join(dir, "regular-file")
	if err := os.WriteFile(regFile, []byte("not-a-dir"), 0600); err != nil {
		t.Fatal(err)
	}
	chk := checkAuditLogWritable(filepath.Join(regFile, "nested", "peep_acme.log"), AuditLogText)
	if chk.OK {
		t.Fatalf("expected checkAuditLogWritable to reject regular-file ancestor, got %+v", chk)
	}

	if runtime.GOOS == "windows" {
		return
	}

	// SEC-04: reject symlink as audit log target in OpenAuditLogger and checkAuditLogWritable
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("original"), 0644); err != nil {
		t.Fatal(err)
	}
	symLog := filepath.Join(dir, "symlink.log")
	if err := os.Symlink(victim, symLog); err != nil {
		t.Fatal(err)
	}
	if logger, err := OpenAuditLogger(symLog, AuditLogText); err == nil {
		_ = logger.Close()
		t.Fatalf("expected OpenAuditLogger to refuse symlink %q", symLog)
	}
	if symChk := checkAuditLogWritable(symLog, AuditLogText); symChk.OK {
		t.Fatalf("expected checkAuditLogWritable to refuse symlink %q", symLog)
	}

	// SEC-04: tighten loose 0644 existing log to 0640, and NEVER widen stricter 0600 log
	looseLog := filepath.Join(dir, "loose.log")
	if err := os.WriteFile(looseLog, []byte(""), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(looseLog, 0644); err != nil {
		t.Fatal(err)
	}
	l1, err := OpenAuditLogger(looseLog, AuditLogText)
	if err != nil {
		t.Fatalf("OpenAuditLogger(looseLog): %v", err)
	}
	_ = l1.Close()
	if info, err := os.Stat(looseLog); err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("expected loose 0644 log tightened to 0640, got %04o (err=%v)", info.Mode().Perm(), err)
	}

	strictLog := filepath.Join(dir, "strict.log")
	if err := os.WriteFile(strictLog, []byte(""), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(strictLog, 0600); err != nil {
		t.Fatal(err)
	}
	l2, err := OpenAuditLogger(strictLog, AuditLogText)
	if err != nil {
		t.Fatalf("OpenAuditLogger(strictLog): %v", err)
	}
	_ = l2.Close()
	if info, err := os.Stat(strictLog); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("expected strict 0600 log not widened, got %04o (err=%v)", info.Mode().Perm(), err)
	}

	// BUG-59: dangling symlink parent / ancestor must report OK=false
	dangling := filepath.Join(dir, "dangling-dir")
	if err := os.Symlink(filepath.Join(dir, "does-not-exist"), dangling); err != nil {
		t.Fatal(err)
	}
	if dChk1 := checkAuditLogWritable(filepath.Join(dangling, "peep_acme.log"), AuditLogText); dChk1.OK {
		t.Fatalf("expected dangling symlink parent to fail preflight, got %+v", dChk1)
	}
	if dChk2 := checkAuditLogWritable(filepath.Join(dangling, "sub", "peep_acme.log"), AuditLogText); dChk2.OK {
		t.Fatalf("expected dangling symlink ancestor to fail preflight, got %+v", dChk2)
	}
}

func TestSEC07_BUG27_BUG62_ScheduleHardening(t *testing.T) {
	// SEC-07: $ escaped to $$ in systemd ExecStart
	svc := RenderSystemdService(ScheduleOptions{
		BinaryPath: "/opt/$APP_DIR/peep",
		ConfigPath: "/etc/peep/${ENV}_acme.yaml",
	})
	if !strings.Contains(svc, `"/opt/$$APP_DIR/peep"`) || !strings.Contains(svc, `"/etc/peep/$${ENV}_acme.yaml"`) {
		t.Fatalf("expected $ doubled to $$ in systemd unit:\n%s", svc)
	}

	// BUG-27: UserMode takes precedence over SystemWide
	norm, err := normalizeScheduleOptions(ScheduleOptions{
		BinaryPath: "/usr/local/bin/peep",
		SystemWide: true,
		UserMode:   true,
	})
	if err != nil {
		t.Fatalf("normalizeScheduleOptions: %v", err)
	}
	if norm.SystemWide {
		t.Fatalf("expected normalizeScheduleOptions to clear SystemWide when UserMode is true")
	}
	schArgs := RenderSchtasksArgs(ScheduleOptions{
		BinaryPath: `C:\peep\peep.exe`,
		SystemWide: true,
		UserMode:   true,
		UnitName:   "peep-acme-renew",
	})
	if strings.Contains(strings.Join(schArgs, " "), "/RU SYSTEM") {
		t.Fatalf("expected UserMode to suppress /RU SYSTEM in schtasks args: %v", schArgs)
	}
	if runtime.GOOS == "darwin" {
		plan, err := PlanSchedule(ScheduleOptions{
			BinaryPath: "/usr/local/bin/peep",
			SystemWide: true,
			UserMode:   true,
		})
		if err != nil {
			t.Fatalf("PlanSchedule: %v", err)
		}
		if len(plan.Files) == 0 || !strings.Contains(plan.Files[0].Path, "LaunchAgents") {
			t.Fatalf("expected macOS UserMode+SystemWide to use LaunchAgents, got %+v", plan.Files)
		}
	}

	// BUG-62: sub-hour and fractional-hour intervals preserved in RenderSystemdTimer
	tmr30m := RenderSystemdTimer(ScheduleOptions{Interval: 30 * time.Minute})
	if !strings.Contains(tmr30m, "OnUnitActiveSec=30m\n") {
		t.Fatalf("expected OnUnitActiveSec=30m, got:\n%s", tmr30m)
	}
	tmr90m := RenderSystemdTimer(ScheduleOptions{Interval: 90 * time.Minute})
	if !strings.Contains(tmr90m, "OnUnitActiveSec=90m\n") {
		t.Fatalf("expected OnUnitActiveSec=90m, got:\n%s", tmr90m)
	}
}

func TestSEC08_FetchRenewalInfoRejectsHTTPDirectoryURL(t *testing.T) {
	mock := newMockACMEServer(t)
	_, err := FetchRenewalInfo(context.Background(), nil, "http://insecure.example.com/directory", mock.interCert)
	if err == nil || !strings.Contains(err.Error(), "insecure http://") {
		t.Fatalf("expected exported FetchRenewalInfo to reject http:// directory URL, got: %v", err)
	}
}

func TestBUG23_BUG28_BUG29_BUG30_BUG24_PipelineFixes(t *testing.T) {
	ctx := context.Background()
	mock := newMockACMEServer(t)

	// 1. Issue v1 and record account CreatedAt
	stateDir := t.TempDir()
	logPath := filepath.Join(t.TempDir(), "wh.log")
	auditLog, err := OpenAuditLogger(logPath, AuditLogText)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = auditLog.Close() }()

	// Webhook server returning HTTP 503 to verify BUG-30 non-2xx warning log
	wh503 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer wh503.Close()

	caBundle := filepath.Join(t.TempDir(), "ca.pem")
	mockCABytes, _ := os.ReadFile(mock.caBundle)
	whPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wh503.Certificate().Raw})
	if err := os.WriteFile(caBundle, append(mockCABytes, whPEM...), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{
		Version:  1,
		StateDir: stateDir,
		CA: CAConfig{
			Directory: mock.DirectoryURL(),
			Email:     "ops@example.test",
			CABundle:  caBundle,
		},
		Defaults: CertDefaults{
			WebhookURL:    wh503.URL,
			VerifyRetries: 1,
			VerifyDelay:   "10ms",
		},
		Certificates: []ManagedCert{{
			Name:      "fix-cert",
			Domains:   []string{"fix.example.test"},
			Challenge: "http-01",
			HTTPAddr:  "127.0.0.1:0",
		}},
	}

	mgr, err := NewManager(ManagerOptions{
		Config:               cfg,
		HTTP01ListenCallback: mock.SetHTTP01Addr,
		AuditLog:             auditLog,
	})
	if err != nil {
		t.Fatal(err)
	}

	r1, err := mgr.Run(ctx, RunOptions{})
	if err != nil || r1[0].Action != "issued" {
		t.Fatalf("v1 issue failed: err=%v res=%+v", err, r1)
	}

	acct1, err := mgr.Store().LoadAccountRecord(mock.DirectoryURL())
	if err != nil || acct1 == nil || acct1.CreatedAt.IsZero() {
		t.Fatalf("LoadAccountRecord #1: err=%v rec=%+v", err, acct1)
	}
	origCreatedAt := acct1.CreatedAt

	// Set ARI window on v1 so renewal triggers via ARI -> BUG-23 requires v2's state.json NOT to inherit v1's ARIWindow!
	v1Certs, _ := mgr.Store().LoadLiveCert("fix-cert")
	v1CertID, _ := ComputeCertID(v1Certs[0])
	mock.SetARIWindow(v1CertID, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Minute), "https://ca.example/ari")

	time.Sleep(15 * time.Millisecond)
	r2, err := mgr.Run(ctx, RunOptions{})
	if err != nil || r2[0].Action != "renewed" {
		t.Fatalf("v2 ARI renewal failed: err=%v res=%+v", err, r2)
	}

	// BUG-23: v2 state.json must have nil ARIWindow and nil LastARICheck
	st2, err := mgr.Store().LoadCertState("fix-cert")
	if err != nil || st2 == nil {
		t.Fatalf("LoadCertState: err=%v st=%+v", err, st2)
	}
	if st2.ARIWindow != nil || st2.LastARICheck != nil {
		t.Fatalf("BUG-23: expected old cert ARIWindow cleared on new cert state, got %+v", st2)
	}

	// BUG-23: RollbackTo must also clear stale ARIWindow, LastARICheck, and CertURL
	now := time.Now().UTC()
	st2.ARIWindow = &ARIWindow{Start: now, End: now.Add(time.Hour)}
	st2.LastARICheck = &now
	st2.CertURL = "https://ca.example/cert/stale"
	if err := mgr.Store().SaveCertState("fix-cert", st2); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RollbackCert(ctx, "fix-cert", false); err != nil {
		t.Fatalf("RollbackCert: %v", err)
	}
	stRB, _ := mgr.Store().LoadCertState("fix-cert")
	if stRB.ARIWindow != nil || stRB.LastARICheck != nil || stRB.CertURL != "" {
		t.Fatalf("BUG-23: expected ARIWindow/LastARICheck/CertURL cleared after rollback, got %+v", stRB)
	}

	// BUG-28: account.json CreatedAt preserved across renewals, and stale account URI clears KID cleanly
	acct2, err := mgr.Store().LoadAccountRecord(mock.DirectoryURL())
	if err != nil || !acct2.CreatedAt.Equal(origCreatedAt) {
		t.Fatalf("BUG-28: expected account CreatedAt %v preserved, got %v (err=%v)", origCreatedAt, acct2.CreatedAt, err)
	}
	staleRec := *acct2
	staleRec.URI = mock.server.URL + "/acct/nonexistent-stale-kid"
	if err := mgr.Store().SaveAccountRecord(mock.DirectoryURL(), &staleRec); err != nil {
		t.Fatal(err)
	}
	r3, err := mgr.Run(ctx, RunOptions{Force: true})
	if err != nil || r3[0].Action != "renewed" {
		t.Fatalf("BUG-28: renewal with stale account KID failed: err=%v res=%+v", err, r3)
	}

	// BUG-30: non-2xx webhook logged warning
	_ = auditLog.Close()
	whLogBytes, _ := os.ReadFile(logPath)
	if !strings.Contains(string(whLogBytes), "webhook returned HTTP 503") {
		t.Fatalf("BUG-30: expected 'webhook returned HTTP 503' warning in audit log, got:\n%s", string(whLogBytes))
	}

	// BUG-29: runLiveVerification reports LiveSerialMatch=true when leaf serial matches even if chain/trust fails
	liveCerts, _ := mgr.Store().LoadLiveCert("fix-cert")
	liveKey, _, err := mgr.Store().LoadLiveKey("fix-cert")
	if err != nil {
		t.Fatal(err)
	}
	// Serve ONLY the leaf certificate (omitting intermediate CA so chain verification fails!)
	leafOnlyTLS := tls.Certificate{
		Certificate: [][]byte{liveCerts[0].Raw},
		PrivateKey:  liveKey,
	}
	leafOnlySrv := startReloadableTLSServer(t, leafOnlyTLS)
	verifyCert := cfg.Certificates[0]
	verifyCert.VerifyTarget = leafOnlySrv.Addr()
	verifyCert.VerifySNI = "fix.example.test"
	_, serialMatched, verifyErr := mgr.runLiveVerification(ctx, verifyCert, liveCerts[0])
	if verifyErr == nil {
		t.Fatalf("expected chain verification failure when intermediate CA is omitted")
	}
	if !serialMatched {
		t.Fatalf("BUG-29: expected serialMatched=true when leaf matches despite missing intermediate (err=%v)", verifyErr)
	}

	// BUG-24: CheckStatus honors pre-cancelled context before probing
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	cfgWithVerify := *cfg
	cfgWithVerify.Certificates = []ManagedCert{verifyCert}
	if _, err := CheckStatus(cancelCtx, &cfgWithVerify, true); !errors.Is(err, context.Canceled) {
		t.Fatalf("BUG-24: expected context.Canceled from CheckStatus, got %v", err)
	}
}

func TestBUG32_StateLockSymlinkCanonicalization(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink lock canonicalization test")
	}
	base := t.TempDir()
	realState := filepath.Join(base, "real-state")
	if err := os.MkdirAll(realState, 0700); err != nil {
		t.Fatal(err)
	}
	symState := filepath.Join(base, "sym-state")
	if err := os.Symlink(realState, symState); err != nil {
		t.Fatal(err)
	}

	lock1, err := TryAcquireStateLock(realState)
	if err != nil {
		t.Fatalf("TryAcquireStateLock(realState): %v", err)
	}
	defer func() { _ = lock1.Release() }()

	if lock2, err := TryAcquireStateLock(symState); !errors.Is(err, ErrLockBusy) {
		if lock2 != nil {
			_ = lock2.Release()
		}
		t.Fatalf("BUG-32: expected ErrLockBusy via symlinked stateDir, got %v", err)
	}
}

func TestBUG60_LiteralResolverTildeAndIPv6Resolvers(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)

	secretPath := filepath.Join(fakeHome, "my-secret.txt")
	if err := os.WriteFile(secretPath, []byte("tilde-secret-val\r\n"), 0600); err != nil {
		t.Fatal(err)
	}

	got, err := (LiteralResolver{}).Resolve(context.Background(), "file://~/my-secret.txt")
	if err != nil || got != "tilde-secret-val" {
		t.Fatalf("LiteralResolver tilde file:// = (%q, %v), want (\"tilde-secret-val\", nil)", got, err)
	}

	norm := normalizeResolvers([]string{"2001:db8::53", "[2001:db8::54]", "[2001:db8::55]:5353", "192.0.2.53:5353", "192.0.2.54"})
	want := []string{"[2001:db8::53]:53", "[2001:db8::54]:53", "[2001:db8::55]:5353", "192.0.2.53:5353", "192.0.2.54:53"}
	if strings.Join(norm, ",") != strings.Join(want, ",") {
		t.Fatalf("normalizeResolvers = %v, want %v", norm, want)
	}

	for _, preset := range []string{"vault-infoblox-tsig", "vault-msdns"} {
		cfgV6, _, err := GeneratePresetConfig(preset, PresetOptions{DNSHost: "2001:db8::53"})
		if err != nil {
			t.Fatalf("GeneratePresetConfig(%s, IPv6): %v", preset, err)
		}
		if len(cfgV6.DNS.Resolvers) != 1 || cfgV6.DNS.Resolvers[0] != "[2001:db8::53]:53" {
			t.Fatalf("GeneratePresetConfig(%s, IPv6) resolvers = %v, want [[2001:db8::53]:53]", preset, cfgV6.DNS.Resolvers)
		}

		cfgHP, _, err := GeneratePresetConfig(preset, PresetOptions{DNSHost: "192.0.2.53:5353"})
		if err != nil {
			t.Fatalf("GeneratePresetConfig(%s, host:port): %v", preset, err)
		}
		if len(cfgHP.DNS.Resolvers) != 1 || cfgHP.DNS.Resolvers[0] != "192.0.2.53:5353" {
			t.Fatalf("GeneratePresetConfig(%s, host:port) resolvers = %v, want [192.0.2.53:5353]", preset, cfgHP.DNS.Resolvers)
		}
	}
}
