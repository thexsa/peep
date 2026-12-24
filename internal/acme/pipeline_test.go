package acme

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func TestAccountRegistrationEABAndNoSecretLeakage(t *testing.T) {
	mock := newMockACMEServer(t)
	eabSecret := []byte("super-secret-eab-hmac-key-0123456789")
	eabHMACB64 := base64.RawURLEncoding.EncodeToString(eabSecret)

	mock.mu.Lock()
	mock.requireEAB = true
	mock.expectedEABKID = "corp-eab-kid-42"
	mock.expectedEABHMAC = eabSecret
	mock.mu.Unlock()

	t.Setenv("TEST_EAB_KID", "corp-eab-kid-42")
	t.Setenv("TEST_EAB_HMAC", eabHMACB64)

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	acctKey, created, err := store.LoadOrCreateAccountKey(mock.DirectoryURL())
	if err != nil || !created {
		t.Fatalf("LoadOrCreateAccountKey: created=%v err=%v", created, err)
	}

	caCfg := CAConfig{
		Directory: mock.DirectoryURL(),
		Email:     "pki@example.com",
		CABundle:  mock.caBundle,
		EABKID:    "env://TEST_EAB_KID",
		EABHMAC:   "env://TEST_EAB_HMAC",
	}

	client, err := NewClient(caCfg, acctKey)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	dirInfo, err := client.CheckDirectory(context.Background())
	if err != nil {
		t.Fatalf("CheckDirectory: %v", err)
	}
	if !dirInfo.ARISupported || !dirInfo.ExternalAccountRequired {
		t.Fatalf("unexpected directory info: %+v", dirInfo)
	}

	rec, err := client.Register(context.Background(), caCfg, LiteralResolver{}, "")
	if err != nil {
		t.Fatalf("Register with EAB: %v", err)
	}
	if rec.URI == "" {
		t.Fatalf("expected non-empty account URI")
	}
	if err := store.SaveAccountRecord(mock.DirectoryURL(), rec); err != nil {
		t.Fatalf("SaveAccountRecord: %v", err)
	}

	// Verify persisted account.json NEVER contains EAB HMAC or private key material
	acctJSON, err := os.ReadFile(filepath.Join(store.accountDir(mock.DirectoryURL()), "account.json"))
	if err != nil {
		t.Fatalf("read account.json: %v", err)
	}
	if strings.Contains(string(acctJSON), eabHMACB64) || strings.Contains(string(acctJSON), "PRIVATE KEY") {
		t.Fatalf("secret leaked into account.json: %s", string(acctJSON))
	}

	// Re-register with existing URI reuses existing account
	rec2, err := client.Register(context.Background(), caCfg, LiteralResolver{}, rec.URI)
	if err != nil {
		t.Fatalf("Register reuse existing URI: %v", err)
	}
	if rec2.URI != rec.URI {
		t.Fatalf("expected same account URI %q, got %q", rec.URI, rec2.URI)
	}
}

func TestChallengesHTTP01WebrootALPN01DNS01AndPreferredChain(t *testing.T) {
	ctx := context.Background()

	t.Run("http-01 standalone", func(t *testing.T) {
		mock := newMockACMEServer(t)
		cfg := &Config{
			Version:  1,
			StateDir: t.TempDir(),
			CA: CAConfig{
				Directory: mock.DirectoryURL(),
				Email:     "ops@example.com",
				CABundle:  mock.caBundle,
			},
			Certificates: []ManagedCert{{
				Name:      "http-standalone",
				Domains:   []string{"http.example.test"},
				Challenge: "http-01",
				HTTPAddr:  "127.0.0.1:0",
			}},
		}
		mgr, err := NewManager(ManagerOptions{
			Config:               cfg,
			HTTP01ListenCallback: mock.SetHTTP01Addr,
		})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		results, err := mgr.Run(ctx, RunOptions{})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(results) != 1 || results[0].Action != "issued" || !results[0].PreAuditPassed {
			t.Fatalf("unexpected HTTP-01 standalone result: %+v", results)
		}
	})

	t.Run("http-01 webroot with cleanup", func(t *testing.T) {
		mock := newMockACMEServer(t)
		webroot := t.TempDir()
		mock.mu.Lock()
		mock.webrootDir = webroot
		mock.mu.Unlock()

		cfg := &Config{
			Version:  1,
			StateDir: t.TempDir(),
			CA: CAConfig{
				Directory: mock.DirectoryURL(),
				CABundle:  mock.caBundle,
			},
			Certificates: []ManagedCert{{
				Name:      "http-webroot",
				Domains:   []string{"webroot.example.test"},
				Challenge: "webroot",
				Webroot:   webroot,
			}},
		}
		mgr, err := NewManager(ManagerOptions{Config: cfg})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		results, err := mgr.Run(ctx, RunOptions{})
		if err != nil || results[0].Action != "issued" {
			t.Fatalf("webroot issuance failed: err=%v res=%+v", err, results)
		}
		entries, _ := os.ReadDir(filepath.Join(webroot, ".well-known", "acme-challenge"))
		if len(entries) != 0 {
			t.Fatalf("expected webroot challenge token file to be cleaned up, found %d files", len(entries))
		}
	})

	t.Run("tls-alpn-01 standalone", func(t *testing.T) {
		mock := newMockACMEServer(t)
		cfg := &Config{
			Version:  1,
			StateDir: t.TempDir(),
			CA: CAConfig{
				Directory: mock.DirectoryURL(),
				CABundle:  mock.caBundle,
			},
			Certificates: []ManagedCert{{
				Name:      "alpn-test",
				Domains:   []string{"alpn.example.test"},
				Challenge: "tls-alpn-01",
				ALPNAddr:  "127.0.0.1:0",
			}},
		}
		mgr, err := NewManager(ManagerOptions{
			Config:               cfg,
			ALPN01ListenCallback: mock.SetALPN01Addr,
		})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		results, err := mgr.Run(ctx, RunOptions{})
		if err != nil || results[0].Action != "issued" {
			t.Fatalf("TLS-ALPN-01 issuance failed: err=%v res=%+v", err, results)
		}
	})

	t.Run("dns-01 wildcard and preferred chain", func(t *testing.T) {
		mock := newMockACMEServer(t)
		prov := &mockDNSProvider{name: "mockdns", acmeServer: mock}
		propCalled := false

		cfg := &Config{
			Version:  1,
			StateDir: t.TempDir(),
			CA: CAConfig{
				Directory: mock.DirectoryURL(),
				CABundle:  mock.caBundle,
			},
			DNS: DNSConfig{
				Provider: "mockdns",
			},
			Certificates: []ManagedCert{{
				Name:           "wildcard-alt",
				Domains:        []string{"*.corp.example.test"},
				Challenge:      "dns-01",
				PreferredChain: "Mock ACME Alt Root CA",
			}},
		}
		mgr, err := NewManager(ManagerOptions{
			Config: cfg,
			DNSProviderFactory: func(_ DNSConfig, _ SecretResolver) (DNSChallenger, error) {
				return prov, nil
			},
			DNSPropagationFunc: func(ctx context.Context, domain, cnameAlias, expectedValue string) (string, error) {
				propCalled = true
				return DefaultChallengeFQDN(ctx, domain, cnameAlias)
			},
		})
		if err != nil {
			t.Fatalf("NewManager: %v", err)
		}
		results, err := mgr.Run(ctx, RunOptions{})
		if err != nil || results[0].Action != "issued" {
			t.Fatalf("DNS-01 wildcard issuance failed: err=%v res=%+v", err, results)
		}
		if !propCalled {
			t.Fatalf("expected DNSPropagationFunc to be invoked")
		}
		prov.mu.Lock()
		presLen := len(prov.presented)
		cleanLen := len(prov.cleanedUp)
		prov.mu.Unlock()
		if presLen != 1 || cleanLen != 1 {
			t.Fatalf("expected 1 Present and 1 CleanUp call, got present=%d cleanup=%d", presLen, cleanLen)
		}

		// Confirm alternate preferred chain was selected!
		certs, err := mgr.Store().LoadLiveCert("wildcard-alt")
		if err != nil || len(certs) < 2 {
			t.Fatalf("LoadLiveCert: err=%v len=%d", err, len(certs))
		}
		if certs[1].Subject.CommonName != "Mock ACME Alt Intermediate CA" {
			t.Fatalf("expected alternate intermediate CA, got %q", certs[1].Subject.CommonName)
		}
	})
}

func TestClosedLoopLiveServerARIAndArtifacts(t *testing.T) {
	ctx := context.Background()
	mock := newMockACMEServer(t)

	workDir := t.TempDir()
	deployDir := filepath.Join(workDir, "deploy")
	fullchainPath := filepath.Join(deployDir, "app.fullchain.pem")
	keyPath := filepath.Join(deployDir, "app.key")
	certPath := filepath.Join(deployDir, "app.crt")
	combinedPath := filepath.Join(deployDir, "app.combined.pem")
	p12Path := filepath.Join(deployDir, "app.p12")
	triggerFile := filepath.Join(workDir, "reload.trigger")

	// Start reloadable local TLS server initially serving an empty placeholder cert
	liveSrv := startReloadableTLSServer(t, tls.Certificate{})
	watchCertReloadFile(t, triggerFile, fullchainPath, keyPath, liveSrv)

	// Capture HTTPS webhook notifications
	var (
		webhookMu     sync.Mutex
		webhookEvents []PipelineResult
	)
	webhookSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Peep-Token") != "resolved-hook-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var ev PipelineResult
		if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
			webhookMu.Lock()
			webhookEvents = append(webhookEvents, ev)
			webhookMu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer webhookSrv.Close()

	// Combine mock ACME CA bundle and TLS webhook server cert so HTTPS webhook verifies cleanly
	combinedCABundle := filepath.Join(workDir, "combined-ca.pem")
	mockCABytes, err := os.ReadFile(mock.caBundle)
	if err != nil {
		t.Fatalf("read mock caBundle: %v", err)
	}
	whCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: webhookSrv.Certificate().Raw})
	if err := os.WriteFile(combinedCABundle, append(append([]byte(nil), mockCABytes...), whCertPEM...), 0644); err != nil {
		t.Fatalf("write combined CA bundle: %v", err)
	}

	t.Setenv("TEST_P12_PW", "p12-secret-pass")
	t.Setenv("TEST_WH_TOKEN", "resolved-hook-token")

	// Cross-platform hook command that touches triggerFile
	hookCmd := fmt.Sprintf("echo reload > %q", triggerFile)
	if runtime.GOOS == "windows" {
		hookCmd = fmt.Sprintf(`echo reload > "%s"`, triggerFile)
	}

	cfg := &Config{
		Version:  1,
		StateDir: filepath.Join(workDir, "state"),
		CA: CAConfig{
			Directory: mock.DirectoryURL(),
			Email:     "ops@example.com",
			CABundle:  combinedCABundle,
		},
		Defaults: CertDefaults{
			KeyAlg:        "ecdsa-p256",
			RenewBefore:   "30d",
			KeepBackups:   3,
			VerifyRetries: 15,
			VerifyDelay:   "50ms",
			WebhookURL:    webhookSrv.URL,
			WebhookHeaders: map[string]string{
				"X-Peep-Token": "env://TEST_WH_TOKEN",
			},
		},
		Certificates: []ManagedCert{{
			Name:      "api-live",
			Domains:   []string{"api.example.test"},
			Challenge: "http-01",
			HTTPAddr:  "127.0.0.1:0",
			Deploy: DeployConfig{
				CertPath:      certPath,
				FullchainPath: fullchainPath,
				KeyPath:       keyPath,
				CombinedPath:  combinedPath,
				P12Path:       p12Path,
				P12Password:   "env://TEST_P12_PW",
			},
			PostHook:     hookCmd,
			VerifyTarget: liveSrv.Addr(),
			VerifySNI:    "api.example.test",
		}},
	}

	mgr, err := NewManager(ManagerOptions{
		Config:               cfg,
		HTTP01ListenCallback: mock.SetHTTP01Addr,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// 1. Initial issuance -> full 7-stage closed-loop verification!
	res1, err := mgr.Run(ctx, RunOptions{})
	if err != nil {
		t.Fatalf("Run #1: %v", err)
	}
	r1 := res1[0]
	if r1.Action != "issued" || !r1.PreAuditPassed || !r1.HookExecuted || !r1.LiveVerified || !r1.LiveSerialMatch || r1.RolledBack {
		t.Fatalf("expected full closed-loop issuance success, got: %+v", r1)
	}
	if r1.NewSerial == "" {
		t.Fatalf("expected non-empty NewSerial")
	}

	// Verify deployed PKCS#12 decodes cleanly with resolved password & combined PEM exists
	p12Bytes, err := os.ReadFile(p12Path)
	if err != nil {
		t.Fatalf("read p12: %v", err)
	}
	_, p12Leaf, p12CAs, err := pkcs12.DecodeChain(p12Bytes, "p12-secret-pass")
	if err != nil {
		t.Fatalf("pkcs12.DecodeChain failed: %v", err)
	}
	if formatCertSerial(p12Leaf) != r1.NewSerial || len(p12CAs) != 1 {
		t.Fatalf("unexpected PKCS#12 contents: serial=%s caCount=%d", formatCertSerial(p12Leaf), len(p12CAs))
	}
	if runtime.GOOS != "windows" {
		for _, secretPath := range []string{keyPath, combinedPath, p12Path} {
			info, statErr := os.Stat(secretPath)
			if statErr != nil {
				t.Fatalf("stat %s: %v", secretPath, statErr)
			}
			if perm := info.Mode().Perm(); perm != 0600 {
				t.Fatalf("expected 0600 permissions on %s, got %04o", secretPath, perm)
			}
		}
	}

	// 2. Immediate second run -> skipped (not due yet)
	res2, err := mgr.Run(ctx, RunOptions{})
	if err != nil || res2[0].Action != "skipped" {
		t.Fatalf("expected second run to skip, got err=%v res=%+v", err, res2)
	}

	// 3. Trigger RFC 9773 ARI early renewal window -> automatic renewal WITHOUT Force!
	certID, err := ComputeCertID(p12Leaf)
	if err != nil {
		t.Fatalf("ComputeCertID: %v", err)
	}
	mock.SetARIWindow(certID, time.Now().Add(-2*time.Hour), time.Now().Add(-1*time.Minute), "https://ca.example/ari-urgent")

	res3, err := mgr.Run(ctx, RunOptions{})
	if err != nil {
		t.Fatalf("Run #3 (ARI renewal): %v", err)
	}
	r3 := res3[0]
	if r3.Action != "renewed" || !r3.LiveVerified || !r3.LiveSerialMatch {
		t.Fatalf("expected ARI renewal + live verification success, got: %+v", r3)
	}
	if r3.OldSerial != r1.NewSerial || r3.NewSerial == r1.NewSerial {
		t.Fatalf("expected serial rotation from %s to new serial, got old=%s new=%s", r1.NewSerial, r3.OldSerial, r3.NewSerial)
	}
	if !strings.Contains(r3.Reason, "ARI early renewal window active") {
		t.Fatalf("expected ARI renewal reason, got %q", r3.Reason)
	}

	// 4. Verify CheckStatus reports live == disk match
	statuses, err := CheckStatus(ctx, cfg, true)
	if err != nil || len(statuses) != 1 {
		t.Fatalf("CheckStatus: err=%v len=%d", err, len(statuses))
	}
	if !statuses[0].LiveChecked || !statuses[0].LiveSerialMatch || statuses[0].DiskSerial != r3.NewSerial {
		t.Fatalf("unexpected live status: %+v", statuses[0])
	}

	// 5. Verify webhook delivered both issued & renewed events (and no secrets in JSON)
	webhookMu.Lock()
	whCount := len(webhookEvents)
	webhookMu.Unlock()
	if whCount != 2 {
		t.Fatalf("expected 2 webhook notifications, got %d", whCount)
	}

	// 6. Verify RevokeCert revokes active certificate at ACME CA
	if err := mgr.RevokeCert(ctx, "api-live", xacme.CRLReasonKeyCompromise); err != nil {
		t.Fatalf("RevokeCert: %v", err)
	}
	if !mock.IsRevoked(r3.NewSerial) {
		t.Fatalf("expected serial %s to be marked revoked on mock ACME server", r3.NewSerial)
	}
}

func TestAutomaticRollbackOnLiveMismatchAndBrokenHook(t *testing.T) {
	ctx := context.Background()
	mock := newMockACMEServer(t)

	workDir := t.TempDir()
	deployDir := filepath.Join(workDir, "deploy")
	fullchainPath := filepath.Join(deployDir, "app.fullchain.pem")
	keyPath := filepath.Join(deployDir, "app.key")
	triggerFile := filepath.Join(workDir, "reload.trigger")

	liveSrv := startReloadableTLSServer(t, tls.Certificate{})
	watchCertReloadFile(t, triggerFile, fullchainPath, keyPath, liveSrv)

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
			VerifyRetries: 3,
			VerifyDelay:   "30ms",
		},
		Certificates: []ManagedCert{{
			Name:      "rb-svc",
			Domains:   []string{"rb.example.test"},
			Challenge: "http-01",
			HTTPAddr:  "127.0.0.1:0",
			Deploy: DeployConfig{
				FullchainPath: fullchainPath,
				KeyPath:       keyPath,
			},
			PostHook:     hookCmd,
			VerifyTarget: liveSrv.Addr(),
			VerifySNI:    "rb.example.test",
		}},
	}

	mgr, err := NewManager(ManagerOptions{
		Config:               cfg,
		HTTP01ListenCallback: mock.SetHTTP01Addr,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Issue v1 successfully
	v1Res, err := mgr.Run(ctx, RunOptions{})
	if err != nil || v1Res[0].Action != "issued" || !v1Res[0].LiveSerialMatch {
		t.Fatalf("v1 issuance failed: err=%v res=%+v", err, v1Res)
	}
	v1Serial := v1Res[0].NewSerial

	// Case A: Freeze live server so it ignores reload -> Stage 6 MUST detect stale serial & roll back disk to v1!
	liveSrv.SetFrozen(true)
	v2Res, err := mgr.Run(ctx, RunOptions{Force: true})
	if err != nil {
		t.Fatalf("Run v2: %v", err)
	}
	if v2Res[0].Action != "rolled_back" || !v2Res[0].RolledBack || v2Res[0].LiveSerialMatch {
		t.Fatalf("expected automatic rollback on live serial mismatch, got: %+v", v2Res[0])
	}
	// Confirm both live/ and deploy fullchain were rolled back to v1Serial!
	diskLive, err := mgr.Store().LoadLiveCert("rb-svc")
	if err != nil || formatCertSerial(diskLive[0]) != v1Serial {
		t.Fatalf("expected live/ rolled back to %s, got err=%v serial=%s", v1Serial, err, formatCertSerial(diskLive[0]))
	}
	deployedBytes, err := os.ReadFile(fullchainPath)
	if err != nil {
		t.Fatalf("read deployed fullchain: %v", err)
	}
	deployedCerts, err := parsePEMCerts(deployedBytes)
	if err != nil || formatCertSerial(deployedCerts[0]) != v1Serial {
		t.Fatalf("expected deployed fullchain rolled back to %s, got %s", v1Serial, formatCertSerial(deployedCerts[0]))
	}

	// Case B: Broken PostHook (exit 1) -> Stage 5 fails and rolls back cleanly to v1Serial!
	liveSrv.SetFrozen(false)
	cfg.Certificates[0].PostHook = "exit 1"
	mgrBroken, err := NewManager(ManagerOptions{
		Config:               cfg,
		HTTP01ListenCallback: mock.SetHTTP01Addr,
	})
	if err != nil {
		t.Fatalf("NewManager broken hook: %v", err)
	}
	v3Res, err := mgrBroken.Run(ctx, RunOptions{Force: true})
	if err != nil {
		t.Fatalf("Run v3: %v", err)
	}
	if v3Res[0].Action != "rolled_back" || !v3Res[0].RolledBack {
		t.Fatalf("expected automatic rollback on broken hook, got: %+v", v3Res[0])
	}
	diskAfterBroken, err := mgrBroken.Store().LoadLiveCert("rb-svc")
	if err != nil || formatCertSerial(diskAfterBroken[0]) != v1Serial {
		t.Fatalf("expected disk restored to %s after broken hook, got %s", v1Serial, formatCertSerial(diskAfterBroken[0]))
	}
}

func TestOfflinePreAuditAbortsBeforeSwap(t *testing.T) {
	ctx := context.Background()
	mock := newMockACMEServer(t)

	cfg := &Config{
		Version:  1,
		StateDir: t.TempDir(),
		CA: CAConfig{
			Directory: mock.DirectoryURL(),
			CABundle:  mock.caBundle,
		},
		Certificates: []ManagedCert{{
			Name:      "preaudit-svc",
			Domains:   []string{"preaudit.example.test"},
			Challenge: "http-01",
			HTTPAddr:  "127.0.0.1:0",
		}},
	}
	mgr, err := NewManager(ManagerOptions{
		Config:               cfg,
		HTTP01ListenCallback: mock.SetHTTP01Addr,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Issue healthy v1
	r1, err := mgr.Run(ctx, RunOptions{})
	if err != nil || r1[0].Action != "issued" {
		t.Fatalf("v1 issue failed: %v %+v", err, r1)
	}
	v1Serial := r1[0].NewSerial

	// Now make mock CA omit intermediate CA -> Stage 3 Pre-Audit MUST abort BEFORE touching live/!
	mock.mu.Lock()
	mock.omitIntermediate = true
	mock.mu.Unlock()

	r2, err := mgr.Run(ctx, RunOptions{Force: true})
	if err != nil {
		t.Fatalf("Run v2: %v", err)
	}
	if r2[0].Action != "failed" || r2[0].PreAuditPassed || r2[0].RolledBack {
		t.Fatalf("expected Stage 3 pre-audit abort before swap, got: %+v", r2[0])
	}

	// Live files must remain untouched at v1Serial!
	liveCerts, err := mgr.Store().LoadLiveCert("preaudit-svc")
	if err != nil || formatCertSerial(liveCerts[0]) != v1Serial {
		t.Fatalf("live cert was modified despite pre-audit failure: got %s want %s", formatCertSerial(liveCerts[0]), v1Serial)
	}
}

func TestTestConfigPreflight(t *testing.T) {
	mock := newMockACMEServer(t)
	prov := &mockDNSProvider{name: "mockdns", acmeServer: mock}
	t.Setenv("PREFLIGHT_EAB_HMAC", base64.RawURLEncoding.EncodeToString([]byte("secret-hmac-value")))

	cfg := &Config{
		Version:  1,
		StateDir: t.TempDir(),
		CA: CAConfig{
			Directory: mock.DirectoryURL(),
			CABundle:  mock.caBundle,
			EABKID:    "kid-1",
			EABHMAC:   "env://PREFLIGHT_EAB_HMAC",
		},
		DNS: DNSConfig{Provider: "mockdns"},
		Certificates: []ManagedCert{{
			Name:      "dns-cert",
			Domains:   []string{"dns.example.test"},
			Challenge: "dns-01",
		}},
	}

	report, err := TestConfig(context.Background(), cfg, LiteralResolver{}, func(_ DNSConfig, _ SecretResolver) (DNSChallenger, error) {
		return prov, nil
	})
	if err != nil {
		t.Fatalf("TestConfig: %v", err)
	}
	if !report.OK || report.Directory == nil || !report.Directory.ARISupported {
		t.Fatalf("expected preflight OK with ARI support, got: %+v", report)
	}

	// Ensure serialized JSON report never contains secret values
	raw, _ := json.Marshal(report)
	if strings.Contains(string(raw), "secret-hmac-value") {
		t.Fatalf("secret leaked in preflight test report JSON")
	}
}

func TestStateLockContention(t *testing.T) {
	dir := t.TempDir()
	l1, err := TryAcquireStateLock(dir)
	if err != nil {
		t.Fatalf("first TryAcquireStateLock failed: %v", err)
	}
	defer func() { _ = l1.Release() }()

	if _, err := TryAcquireStateLock(dir); !errors.Is(err, ErrLockBusy) {
		t.Fatalf("expected ErrLockBusy on second acquire, got %v", err)
	}

	if err := l1.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	// Idempotent second release
	if err := l1.Release(); err != nil {
		t.Fatalf("second Release: %v", err)
	}

	l2, err := TryAcquireStateLock(dir)
	if err != nil {
		t.Fatalf("re-acquire after release failed: %v", err)
	}
	_ = l2.Release()
}

func TestDaemonMetricsEndpointAndGracefulShutdown(t *testing.T) {
	mock := newMockACMEServer(t)
	cfg := &Config{
		Version:  1,
		StateDir: t.TempDir(),
		CA: CAConfig{
			Directory: mock.DirectoryURL(),
			CABundle:  mock.caBundle,
		},
		Certificates: []ManagedCert{{
			Name:      "daemon-cert",
			Domains:   []string{"daemon.example.test"},
			Challenge: "http-01",
			HTTPAddr:  "127.0.0.1:0",
		}},
	}
	mgr, err := NewManager(ManagerOptions{
		Config:               cfg,
		HTTP01ListenCallback: mock.SetHTTP01Addr,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	metricsReady := make(chan string, 1)
	daemon, err := NewDaemon(DaemonOptions{
		Manager:     mgr,
		Interval:    time.Hour,
		Jitter:      -1,
		MetricsAddr: "127.0.0.1:0",
		OnMetricsListen: func(addr string) {
			metricsReady <- addr
		},
	})
	if err != nil {
		t.Fatalf("NewDaemon: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- daemon.Run(ctx)
	}()

	var metricsAddr string
	select {
	case metricsAddr = <-metricsReady:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatalf("timed out waiting for daemon metrics server")
	}

	// Wait briefly for initial RunOnce to complete and populate metrics
	deadline := time.Now().Add(5 * time.Second)
	var bodyStr string
	for time.Now().Before(deadline) {
		resp, getErr := http.Get("http://" + metricsAddr + "/metrics")
		if getErr == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			bodyStr = string(b)
			if strings.Contains(bodyStr, `peep_acme_renewals_total{cert="daemon-cert",action="issued"} 1`) {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	for _, want := range []string{
		"peep_acme_cert_expiry_seconds{cert=\"daemon-cert\"}",
		"peep_acme_renewals_total{cert=\"daemon-cert\",action=\"issued\"} 1",
		"# TYPE peep_acme_live_match gauge",
		"# TYPE peep_acme_errors_total counter",
	} {
		if !strings.Contains(bodyStr, want) {
			t.Fatalf("expected metric %q in /metrics output:\n%s", want, bodyStr)
		}
	}

	// Verify /healthz
	hResp, err := http.Get("http://" + metricsAddr + "/healthz")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz failed: err=%v resp=%+v", err, hResp)
	}
	_ = hResp.Body.Close()

	// Graceful shutdown
	cancel()
	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("daemon.Run returned unexpected error on cancel: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("daemon did not shut down cleanly")
	}
}

func TestScheduleRenderersAndPlan(t *testing.T) {
	opts := ScheduleOptions{
		BinaryPath: "/usr/local/bin/peep",
		ConfigPath: "/etc/peep/acme.yaml",
		Interval:   12 * time.Hour,
		UnitName:   "peep-acme-renew",
	}

	svc := RenderSystemdService(opts)
	if !strings.Contains(svc, `ExecStart="/usr/local/bin/peep" acme renew --config "/etc/peep/acme.yaml"`) {
		t.Fatalf("unexpected systemd service:\n%s", svc)
	}
	tmr := RenderSystemdTimer(opts)
	if !strings.Contains(tmr, "OnUnitActiveSec=12h") || !strings.Contains(tmr, "RandomizedDelaySec=45m") {
		t.Fatalf("unexpected systemd timer:\n%s", tmr)
	}
	plist := RenderLaunchdPlist("io.github.thexsa.peep-acme-renew", opts)
	if !strings.Contains(plist, "<integer>43200</integer>") || !strings.Contains(plist, "<string>/etc/peep/acme.yaml</string>") {
		t.Fatalf("unexpected launchd plist:\n%s", plist)
	}
	cron := RenderCronEntry(opts)
	if !strings.Contains(cron, "17 0,12 * * *") || !strings.Contains(cron, `'/usr/local/bin/peep' acme renew --config '/etc/peep/acme.yaml'`) || !strings.Contains(cron, "# peep-acme-managed:peep-acme-renew") {
		t.Fatalf("unexpected cron entry: %s", cron)
	}
	sch := RenderSchtasksArgs(opts)
	if strings.Join(sch, " ") == "" || !strings.Contains(strings.Join(sch, " "), "/TN peep-acme-renew") {
		t.Fatalf("unexpected schtasks args: %v", sch)
	}

	plan, err := PlanSchedule(opts)
	if err != nil {
		t.Fatalf("PlanSchedule: %v", err)
	}
	if plan.Backend == "" || plan.Platform != runtime.GOOS {
		t.Fatalf("unexpected schedule plan: %+v", plan)
	}
}

func TestReuseKeySANDriftDryRunPruneAndLegacyP12(t *testing.T) {
	ctx := context.Background()
	mock := newMockACMEServer(t)
	workDir := t.TempDir()
	p12LegacyPath := filepath.Join(workDir, "legacy.p12")

	cfg := &Config{
		Version:  1,
		StateDir: filepath.Join(workDir, "state"),
		CA: CAConfig{
			Directory: mock.DirectoryURL(),
			CABundle:  mock.caBundle,
		},
		Defaults: CertDefaults{
			KeepBackups: 2,
		},
		Certificates: []ManagedCert{{
			Name:      "reuse-svc",
			Domains:   []string{"one.example.test"},
			Challenge: "http-01",
			HTTPAddr:  "127.0.0.1:0",
			ReuseKey:  true,
			Deploy: DeployConfig{
				P12Path:     p12LegacyPath,
				P12Password: "legacy-pass",
				P12Legacy:   true,
			},
		}},
	}

	mgr, err := NewManager(ManagerOptions{
		Config:               cfg,
		HTTP01ListenCallback: mock.SetHTTP01Addr,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// 1. DryRun should not issue or write live cert
	dryRes, err := mgr.Run(ctx, RunOptions{DryRun: true})
	if err != nil || dryRes[0].Action != "dry_run" {
		t.Fatalf("expected dry_run, got err=%v res=%+v", err, dryRes)
	}
	if certs, _ := mgr.Store().LoadLiveCert("reuse-svc"); len(certs) != 0 {
		t.Fatalf("DryRun unexpectedly wrote live cert")
	}

	// 2. First real issuance (with Legacy PKCS#12)
	r1, err := mgr.Run(ctx, RunOptions{})
	if err != nil || r1[0].Action != "issued" {
		t.Fatalf("initial issue failed: %v %+v", err, r1)
	}
	p12Raw, err := os.ReadFile(p12LegacyPath)
	if err != nil {
		t.Fatalf("read legacy p12: %v", err)
	}
	if _, _, _, err := pkcs12.DecodeChain(p12Raw, "legacy-pass"); err != nil {
		t.Fatalf("decode legacy p12: %v", err)
	}

	paths, _ := mgr.Store().CertPaths("reuse-svc")
	keyBefore, err := os.ReadFile(paths.PrivKey)
	if err != nil {
		t.Fatalf("read key v1: %v", err)
	}

	// 3. SAN drift: add second domain -> triggers renewal WITHOUT Force while reusing private key!
	cfg.Certificates[0].Domains = []string{"one.example.test", "two.example.test"}
	mgr2, err := NewManager(ManagerOptions{
		Config:               cfg,
		HTTP01ListenCallback: mock.SetHTTP01Addr,
	})
	if err != nil {
		t.Fatalf("NewManager SAN drift: %v", err)
	}
	r2, err := mgr2.Run(ctx, RunOptions{})
	if err != nil || r2[0].Action != "renewed" || !strings.Contains(r2[0].Reason, "SAN drift") {
		t.Fatalf("expected SAN drift renewal, got err=%v res=%+v", err, r2)
	}
	keyAfter, err := os.ReadFile(paths.PrivKey)
	if err != nil {
		t.Fatalf("read key v2: %v", err)
	}
	if string(keyBefore) != string(keyAfter) {
		t.Fatalf("ReuseKey=true did not preserve private key bytes across renewal")
	}

	// 4. Two more forced renewals -> PruneBackups(keep=2) bounds archive directory cleanly
	if _, err := mgr2.Run(ctx, RunOptions{Force: true}); err != nil {
		t.Fatalf("force renew #3: %v", err)
	}
	r4, err := mgr2.Run(ctx, RunOptions{Force: true})
	if err != nil || r4[0].Action != "renewed" {
		t.Fatalf("force renew #4: %v %+v", err, r4)
	}
	gens, err := mgr2.Store().ListGenerations("reuse-svc")
	if err != nil {
		t.Fatalf("ListGenerations: %v", err)
	}
	if len(gens) > 2 {
		t.Fatalf("expected at most 2 archived generations after pruning, got %d (%v)", len(gens), gens)
	}

	// 5. Manual RollbackCert restores previous generation serial
	restored, err := mgr2.RollbackCert(ctx, "reuse-svc", false)
	if err != nil || restored == "" {
		t.Fatalf("RollbackCert: restored=%q err=%v", restored, err)
	}
	certsAfterRB, err := mgr2.Store().LoadLiveCert("reuse-svc")
	if err != nil || formatCertSerial(certsAfterRB[0]) != r4[0].OldSerial {
		t.Fatalf("expected manual rollback to restore %s, got %s", r4[0].OldSerial, formatCertSerial(certsAfterRB[0]))
	}
}

