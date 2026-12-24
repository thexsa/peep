package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"
)

func TestWebrootSymlinkConfinement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}

	acctKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	client := &xacme.Client{Key: acctKey}
	chal := &xacme.Challenge{Token: "ValidToken0123456789_abcdef"}

	t.Run("rejects symlink at .well-known", func(t *testing.T) {
		outside := t.TempDir()
		webroot := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(webroot, ".well-known")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		solver := &HTTP01WebrootSolver{Webroot: webroot}
		if cleanup, err := solver.Solve(context.Background(), client, nil, chal); err == nil {
			cleanup()
			t.Fatalf("expected symlink at .well-known to be rejected")
		}
		entries, _ := os.ReadDir(outside)
		if len(entries) != 0 {
			t.Fatalf("solver wrote outside webroot via .well-known symlink: %v", entries)
		}
	})

	t.Run("rejects symlink at .well-known/acme-challenge", func(t *testing.T) {
		outside := t.TempDir()
		webroot := t.TempDir()
		wk := filepath.Join(webroot, ".well-known")
		if err := os.MkdirAll(wk, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(wk, "acme-challenge")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		solver := &HTTP01WebrootSolver{Webroot: webroot}
		if cleanup, err := solver.Solve(context.Background(), client, nil, chal); err == nil {
			cleanup()
			t.Fatalf("expected symlink at acme-challenge to be rejected")
		}
		entries, _ := os.ReadDir(outside)
		if len(entries) != 0 {
			t.Fatalf("solver wrote outside webroot via acme-challenge symlink: %v", entries)
		}
	})

	t.Run("rejects symlink at target challenge file", func(t *testing.T) {
		outsideDir := t.TempDir()
		victim := filepath.Join(outsideDir, "victim.txt")
		if err := os.WriteFile(victim, []byte("keep-me"), 0644); err != nil {
			t.Fatal(err)
		}
		webroot := t.TempDir()
		chalDir := filepath.Join(webroot, ".well-known", "acme-challenge")
		if err := os.MkdirAll(chalDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, filepath.Join(chalDir, chal.Token)); err != nil {
			t.Fatal(err)
		}
		solver := &HTTP01WebrootSolver{Webroot: webroot}
		if cleanup, err := solver.Solve(context.Background(), client, nil, chal); err == nil {
			cleanup()
			t.Fatalf("expected symlink at challenge file to be rejected")
		}
		got, _ := os.ReadFile(victim)
		if string(got) != "keep-me" {
			t.Fatalf("victim file modified: %q", string(got))
		}
	})

	t.Run("cleanup refuses to remove swapped symlink", func(t *testing.T) {
		outsideDir := t.TempDir()
		victim := filepath.Join(outsideDir, "important.txt")
		if err := os.WriteFile(victim, []byte("do-not-delete"), 0644); err != nil {
			t.Fatal(err)
		}
		webroot := t.TempDir()
		solver := &HTTP01WebrootSolver{Webroot: webroot}
		cleanup, err := solver.Solve(context.Background(), client, nil, chal)
		if err != nil {
			t.Fatalf("Solve: %v", err)
		}
		tokenPath := filepath.Join(webroot, ".well-known", "acme-challenge", chal.Token)
		if err := os.Remove(tokenPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, tokenPath); err != nil {
			t.Fatal(err)
		}
		cleanup()
		// Symlink itself should remain untouched (not unlinked) and victim preserved
		if _, err := os.Lstat(tokenPath); err != nil {
			t.Fatalf("cleanup unlinked swapped symlink unexpectedly: %v", err)
		}
		if got, err := os.ReadFile(victim); err != nil || string(got) != "do-not-delete" {
			t.Fatalf("victim file altered: err=%v got=%q", err, string(got))
		}
	})
}

func TestStage4PreBuildPartialFailurePreSnapshotAndDoubleRollback(t *testing.T) {
	ctx := context.Background()
	mock := newMockACMEServer(t)

	t.Run("Stage 4 pre-builds PKCS#12 before touching live or deploy targets", func(t *testing.T) {
		workDir := t.TempDir()
		deployDir := filepath.Join(workDir, "deploy")
		certPath := filepath.Join(deployDir, "app.crt")
		p12Path := filepath.Join(deployDir, "app.p12")

		t.Setenv("STAGE4_P12_PW", "initial-pw")

		cfg := &Config{
			Version:  1,
			StateDir: filepath.Join(workDir, "state"),
			CA: CAConfig{
				Directory: mock.DirectoryURL(),
				CABundle:  mock.caBundle,
			},
			Certificates: []ManagedCert{{
				Name:      "prebuild-svc",
				Domains:   []string{"prebuild.example.test"},
				Challenge: "http-01",
				HTTPAddr:  "127.0.0.1:0",
				Deploy: DeployConfig{
					CertPath:    certPath,
					P12Path:     p12Path,
					P12Password: "env://STAGE4_P12_PW",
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

		r1, err := mgr.Run(ctx, RunOptions{})
		if err != nil || r1[0].Action != "issued" {
			t.Fatalf("v1 issue failed: err=%v res=%+v", err, r1)
		}
		v1Serial := r1[0].NewSerial

		// Break PKCS#12 password resolution before gen 2: MUST fail BEFORE touching live/ or certPath!
		t.Setenv("STAGE4_P12_PW", "")
		r2, err := mgr.Run(ctx, RunOptions{Force: true})
		if err != nil {
			t.Fatalf("Run v2: %v", err)
		}
		if r2[0].Action != "failed" || r2[0].RolledBack {
			t.Fatalf("expected clean pre-swap failure without rollback, got: %+v", r2[0])
		}

		liveCerts, err := mgr.Store().LoadLiveCert("prebuild-svc")
		if err != nil || formatCertSerial(liveCerts[0]) != v1Serial {
			t.Fatalf("live/ was modified despite PKCS#12 pre-build failure: got %s want %s", formatCertSerial(liveCerts[0]), v1Serial)
		}
		certRaw, err := os.ReadFile(certPath)
		if err != nil {
			t.Fatalf("read certPath: %v", err)
		}
		deployedCerts, err := parsePEMCerts(certRaw)
		if err != nil || formatCertSerial(deployedCerts[0]) != v1Serial {
			t.Fatalf("cert_path was overwritten despite PKCS#12 pre-build failure: got %s want %s", formatCertSerial(deployedCerts[0]), v1Serial)
		}
	})

	t.Run("Stage 4 partial write failure on gen 2 and gen 3 rolls back specifically to prevGen", func(t *testing.T) {
		workDir := t.TempDir()
		store, err := NewStore(filepath.Join(workDir, "state"))
		if err != nil {
			t.Fatal(err)
		}

		makeBundle := func(serial int64) (keyPEM, leafPEM, chainPEM, fullPEM []byte, serHex string) {
			k, kp, err := GeneratePrivateKey("ecdsa-p256")
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(serial),
				Subject:      pkix.Name{CommonName: "rb4.example.test"},
				DNSNames:     []string{"rb4.example.test"},
				NotBefore:    now.Add(-time.Hour),
				NotAfter:     now.Add(90 * 24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, mock.interCert, k.Public(), mock.interKey)
			if err != nil {
				t.Fatal(err)
			}
			leafCert, err := x509.ParseCertificate(leafDER)
			if err != nil {
				t.Fatal(err)
			}
			lp, cp, fp := EncodeCertChainPEM([]*x509.Certificate{leafCert, mock.interCert})
			return kp, lp, cp, fp, formatCertSerial(leafCert)
		}

		deployDir := filepath.Join(workDir, "deploy")
		certPath := filepath.Join(deployDir, "app.crt")
		keyPath := filepath.Join(deployDir, "app.key")
		deployOK := DeployConfig{CertPath: certPath, KeyPath: keyPath}

		// Gen 1 succeeds
		k1, l1, c1, f1, ser1 := makeBundle(1)
		gen1, _, err := store.StageAndSwap(ctx, "s4", k1, l1, c1, f1, deployOK, LiteralResolver{})
		if err != nil {
			t.Fatalf("gen1 swap: %v", err)
		}

		// Gen 2 fails partway during Stage 4 external deploy (cert_path succeeds, brokenPath is a directory!)
		brokenPath := filepath.Join(deployDir, "dir-not-file")
		if err := os.MkdirAll(brokenPath, 0755); err != nil {
			t.Fatal(err)
		}
		k2, l2, c2, f2, _ := makeBundle(2)
		gen2, prev2, swapErr := store.StageAndSwap(ctx, "s4", k2, l2, c2, f2, DeployConfig{
			CertPath: certPath,
			KeyPath:  brokenPath, // fails AFTER live/ and certPath were overwritten with gen2!
		}, LiteralResolver{})
		if swapErr == nil {
			t.Fatalf("expected StageAndSwap to fail on directory key_path")
		}
		if gen2 == "" || prev2 != gen1 {
			t.Fatalf("expected gen2!=empty and prev2=%q, got gen2=%q prev2=%q", gen1, gen2, prev2)
		}

		// Explicit RollbackTo(prev2) MUST restore gen1 (NOT failed gen2!)
		restored, rbErr := store.RollbackTo(ctx, "s4", prev2, deployOK, LiteralResolver{})
		if rbErr != nil || restored != gen1 {
			t.Fatalf("RollbackTo(gen1): restored=%q err=%v", restored, rbErr)
		}
		_ = store.RemoveGeneration("s4", gen2)
		liveCerts, _ := store.LoadLiveCert("s4")
		if formatCertSerial(liveCerts[0]) != ser1 {
			t.Fatalf("expected live restored to gen1 (%s), got %s", ser1, formatCertSerial(liveCerts[0]))
		}
		certRaw, _ := os.ReadFile(certPath)
		dc, _ := parsePEMCerts(certRaw)
		if formatCertSerial(dc[0]) != ser1 {
			t.Fatalf("expected cert_path restored to gen1 (%s), got %s", ser1, formatCertSerial(dc[0]))
		}

		// Now commit gen2 cleanly -> Active=gen2, Previous=gen1
		k2b, l2b, c2b, f2b, ser2 := makeBundle(22)
		gen2Good, prev2Good, err := store.StageAndSwap(ctx, "s4", k2b, l2b, c2b, f2b, deployOK, LiteralResolver{})
		if err != nil || prev2Good != gen1 {
			t.Fatalf("gen2 good swap: err=%v prev=%q", err, prev2Good)
		}

		// Gen 3 fails partway in Stage 4 -> explicit RollbackTo(prev3) MUST restore gen2Good (NOT gen1, 2 gens old!)
		k3, l3, c3, f3, _ := makeBundle(3)
		gen3, prev3, swapErr3 := store.StageAndSwap(ctx, "s4", k3, l3, c3, f3, DeployConfig{
			CertPath: certPath,
			KeyPath:  brokenPath,
		}, LiteralResolver{})
		if swapErr3 == nil || gen3 == "" || prev3 != gen2Good {
			t.Fatalf("expected gen3 partial failure with prev3=%q, got gen3=%q prev3=%q err=%v", gen2Good, gen3, prev3, swapErr3)
		}
		restored3, rbErr3 := store.RollbackTo(ctx, "s4", prev3, deployOK, LiteralResolver{})
		if rbErr3 != nil || restored3 != gen2Good {
			t.Fatalf("RollbackTo(gen2Good): restored=%q err=%v", restored3, rbErr3)
		}
		liveCerts3, _ := store.LoadLiveCert("s4")
		if formatCertSerial(liveCerts3[0]) != ser2 {
			t.Fatalf("expected gen3 rollback to restore gen2 (%s), NOT gen1 (%s); got %s", ser2, ser1, formatCertSerial(liveCerts3[0]))
		}
	})

	t.Run("pre-snapshot sorts oldest, prunes properly, and double rollback never restores failed gen", func(t *testing.T) {
		store, err := NewStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}

		nextSer := int64(500)
		genCert := func() (kp, lp, cp, fp []byte, ser string) {
			nextSer++
			k, keyPEM, err := GeneratePrivateKey("ecdsa-p256")
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(nextSer),
				Subject:      pkix.Name{CommonName: "snap.example.test"},
				DNSNames:     []string{"snap.example.test"},
				NotBefore:    now.Add(-time.Hour),
				NotAfter:     now.Add(90 * 24 * time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, mock.interCert, k.Public(), mock.interKey)
			if err != nil {
				t.Fatal(err)
			}
			c, _ := x509.ParseCertificate(der)
			l, ch, f := EncodeCertChainPEM([]*x509.Certificate{c, mock.interCert})
			return keyPEM, l, ch, f, formatCertSerial(c)
		}

		// Seed live/ without state.json so StageAndSwap creates a pre-snapshot
		paths, _ := store.CertPaths("snap-svc")
		_ = os.MkdirAll(paths.LiveDir, 0700)
		k0, l0, c0, f0, ser0 := genCert()
		if err := writeCertBundleDir(paths.LiveDir, k0, l0, c0, f0); err != nil {
			t.Fatal(err)
		}

		k1, l1, c1, f1, ser1 := genCert()
		gen1, preGen, err := store.StageAndSwap(ctx, "snap-svc", k1, l1, c1, f1, DeployConfig{}, LiteralResolver{})
		if err != nil {
			t.Fatalf("swap 1: %v", err)
		}
		if !strings.HasPrefix(preGen, "0000-pre-") {
			t.Fatalf("expected preGen to have 0000-pre- prefix, got %q", preGen)
		}
		if !(preGen < gen1) {
			t.Fatalf("expected preGen %q to sort chronologically older than gen1 %q", preGen, gen1)
		}

		k2, l2, c2, f2, ser2 := genCert()
		gen2, prev2, err := store.StageAndSwap(ctx, "snap-svc", k2, l2, c2, f2, DeployConfig{}, LiteralResolver{})
		if err != nil || prev2 != gen1 {
			t.Fatalf("swap 2: err=%v prev2=%q", err, prev2)
		}

		// Archive ordering newest-first must be [gen2, gen1, 0000-pre-...]
		gens, err := store.ListGenerations("snap-svc")
		if err != nil || len(gens) != 3 {
			t.Fatalf("ListGenerations = %v, err=%v", gens, err)
		}
		if gens[0] != gen2 || gens[1] != gen1 || gens[2] != preGen {
			t.Fatalf("unexpected generation order: %v (want [%s, %s, %s])", gens, gen2, gen1, preGen)
		}

		// Double rollback from gen2 -> gen1 -> preGen -> error (NEVER jumping back to gen2 or gen1!)
		rb1, err := store.Rollback(ctx, "snap-svc", DeployConfig{}, LiteralResolver{})
		if err != nil || rb1 != gen1 {
			t.Fatalf("rollback #1: got (%q, %v), want %q", rb1, err, gen1)
		}
		st1, _ := store.LoadCertState("snap-svc")
		if st1.ActiveGeneration != gen1 || st1.PreviousGeneration != preGen || st1.ActiveGeneration == st1.PreviousGeneration {
			t.Fatalf("unexpected state after rollback #1: %+v", st1)
		}
		certs1, _ := store.LoadLiveCert("snap-svc")
		if formatCertSerial(certs1[0]) != ser1 {
			t.Fatalf("serial after rollback #1 = %s, want %s", formatCertSerial(certs1[0]), ser1)
		}

		rb2, err := store.Rollback(ctx, "snap-svc", DeployConfig{}, LiteralResolver{})
		if err != nil || rb2 != preGen {
			t.Fatalf("rollback #2: got (%q, %v), want %q", rb2, err, preGen)
		}
		st2, _ := store.LoadCertState("snap-svc")
		if st2.ActiveGeneration != preGen || st2.PreviousGeneration != "" {
			t.Fatalf("unexpected state after rollback #2: %+v", st2)
		}
		certs2, _ := store.LoadLiveCert("snap-svc")
		if formatCertSerial(certs2[0]) != ser0 {
			t.Fatalf("serial after rollback #2 = %s, want %s", formatCertSerial(certs2[0]), ser0)
		}

		// Third rollback MUST fail and NEVER restore gen2 (the newer generation we rolled back from)!
		if rb3, err := store.Rollback(ctx, "snap-svc", DeployConfig{}, LiteralResolver{}); err == nil {
			t.Fatalf("third rollback unexpectedly restored %q (live serial would revert to failed/newer gen)", rb3)
		}

		// Now test pruning removes 0000-pre-* once 2 newer real generations exist
		k3, l3, c3, f3, _ := genCert()
		_, _, err = store.StageAndSwap(ctx, "snap-svc", k3, l3, c3, f3, DeployConfig{}, LiteralResolver{})
		if err != nil {
			t.Fatalf("swap 3: %v", err)
		}
		k4, l4, c4, f4, _ := genCert()
		_, _, err = store.StageAndSwap(ctx, "snap-svc", k4, l4, c4, f4, DeployConfig{}, LiteralResolver{})
		if err != nil {
			t.Fatalf("swap 4: %v", err)
		}
		if err := store.PruneBackups("snap-svc", 2); err != nil {
			t.Fatalf("PruneBackups: %v", err)
		}
		afterPrune, _ := store.ListGenerations("snap-svc")
		for _, g := range afterPrune {
			if g == preGen {
				t.Fatalf("0000-pre-* snapshot %q was not pruned: remaining=%v", preGen, afterPrune)
			}
		}
		_ = ser2
	})

	t.Run("performRollback refreshes PipelineResult.NotAfter and DaysRemaining from restored cert", func(t *testing.T) {
		mockLocal := newMockACMEServer(t)
		mockLocal.mu.Lock()
		mockLocal.certLifetime = 15 * 24 * time.Hour
		mockLocal.mu.Unlock()

		cfg := &Config{
			Version:  1,
			StateDir: t.TempDir(),
			CA: CAConfig{
				Directory: mockLocal.DirectoryURL(),
				CABundle:  mockLocal.caBundle,
			},
			Certificates: []ManagedCert{{
				Name:      "refresh-rb",
				Domains:   []string{"refresh-rb.example.test"},
				Challenge: "http-01",
				HTTPAddr:  "127.0.0.1:0",
			}},
		}
		mgr, err := NewManager(ManagerOptions{
			Config:               cfg,
			HTTP01ListenCallback: mockLocal.SetHTTP01Addr,
		})
		if err != nil {
			t.Fatal(err)
		}
		r1, err := mgr.Run(ctx, RunOptions{})
		if err != nil || r1[0].Action != "issued" {
			t.Fatalf("v1 issue failed: err=%v res=%+v", err, r1)
		}
		v1NotAfter := *r1[0].NotAfter

		// Switch CA to 90-day certs and inject a failing post_hook to trigger rollback
		mockLocal.mu.Lock()
		mockLocal.certLifetime = 90 * 24 * time.Hour
		mockLocal.mu.Unlock()
		cfg.Certificates[0].PostHook = "exit 1"
		mgr2, err := NewManager(ManagerOptions{
			Config:               cfg,
			HTTP01ListenCallback: mockLocal.SetHTTP01Addr,
		})
		if err != nil {
			t.Fatal(err)
		}
		r2, err := mgr2.Run(ctx, RunOptions{Force: true})
		if err != nil || r2[0].Action != "rolled_back" || !r2[0].RolledBack {
			t.Fatalf("expected rollback, got err=%v res=%+v", err, r2)
		}
		if r2[0].NotAfter == nil || !r2[0].NotAfter.Equal(v1NotAfter) {
			t.Fatalf("expected rolled-back NotAfter=%v (v1), got %v", v1NotAfter, r2[0].NotAfter)
		}
		if r2[0].DaysRemaining > 20 {
			t.Fatalf("expected DaysRemaining to reflect restored 15-day cert, got %d", r2[0].DaysRemaining)
		}
	})
}

func TestBuildHTTPClientRedirectAndWebhookControls(t *testing.T) {
	t.Run("blocks https to http downgrade", func(t *testing.T) {
		httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer httpTarget.Close()

		httpsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, httpTarget.URL, http.StatusFound)
		}))
		defer httpsOrigin.Close()

		caPath := filepath.Join(t.TempDir(), "ca.pem")
		caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: httpsOrigin.Certificate().Raw})
		if err := os.WriteFile(caPath, caPEM, 0644); err != nil {
			t.Fatal(err)
		}

		hc, err := BuildHTTPClient(caPath, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer hc.CloseIdleConnections()

		resp, err := hc.Get(httpsOrigin.URL)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "downgrade") {
			t.Fatalf("expected https->http redirect downgrade error, got %v", err)
		}
	})

	t.Run("strips credentials on cross-origin GET and blocks cross-origin POST", func(t *testing.T) {
		var sawAuth, sawToken, sawAPIKey string
		target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawAuth = r.Header.Get("Authorization")
			sawToken = r.Header.Get("X-Vault-Token")
			sawAPIKey = r.Header.Get("X-API-Key")
			w.WriteHeader(http.StatusOK)
		}))
		defer target.Close()

		origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/dest", http.StatusTemporaryRedirect)
		}))
		defer origin.Close()

		caPath := filepath.Join(t.TempDir(), "ca.pem")
		var caBuf []byte
		caBuf = append(caBuf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: origin.Certificate().Raw})...)
		caBuf = append(caBuf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: target.Certificate().Raw})...)
		if err := os.WriteFile(caPath, caBuf, 0644); err != nil {
			t.Fatal(err)
		}

		hc, err := BuildHTTPClient(caPath, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer hc.CloseIdleConnections()

		// Cross-origin GET strips credential headers
		req, _ := http.NewRequest(http.MethodGet, origin.URL+"/start", nil)
		req.Header.Set("Authorization", "Bearer secret")
		req.Header.Set("X-Vault-Token", "hvs.secret")
		req.Header.Set("X-API-Key", "api-secret")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("cross-origin GET failed: %v", err)
		}
		_ = resp.Body.Close()
		if sawAuth != "" || sawToken != "" || sawAPIKey != "" {
			t.Fatalf("credentials leaked across origins: auth=%q token=%q apikey=%q", sawAuth, sawToken, sawAPIKey)
		}

		// Cross-origin POST 307 is blocked outright
		postReq, _ := http.NewRequest(http.MethodPost, origin.URL+"/post", strings.NewReader(`{"secret":"body"}`))
		postResp, postErr := hc.Do(postReq)
		if postResp != nil {
			_ = postResp.Body.Close()
		}
		if postErr == nil || !strings.Contains(postErr.Error(), "blocked cross-origin POST redirect") {
			t.Fatalf("expected cross-origin POST redirect block, got %v", postErr)
		}
	})

	t.Run("webhook blocks redirects and aborts when header secret resolution fails", func(t *testing.T) {
		var redirectTargetHits int32
		redirectTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			atomic.AddInt32(&redirectTargetHits, 1)
			w.WriteHeader(http.StatusOK)
		}))
		defer redirectTarget.Close()

		var originHits int32
		webhookOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&originHits, 1)
			http.Redirect(w, r, redirectTarget.URL, http.StatusTemporaryRedirect)
		}))
		defer webhookOrigin.Close()

		caPath := filepath.Join(t.TempDir(), "wh-ca.pem")
		var caBuf []byte
		caBuf = append(caBuf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: webhookOrigin.Certificate().Raw})...)
		caBuf = append(caBuf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: redirectTarget.Certificate().Raw})...)
		if err := os.WriteFile(caPath, caBuf, 0644); err != nil {
			t.Fatal(err)
		}

		logPath := filepath.Join(t.TempDir(), "wh-audit.log")
		auditLog, err := OpenAuditLogger(logPath, AuditLogText)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = auditLog.Close() }()

		t.Setenv("WH_VALID_TOKEN", "secret-token")
		cfg := &Config{
			Version:  1,
			StateDir: t.TempDir(),
			CA:       CAConfig{Preset: "letsencrypt-staging", CABundle: caPath},
			Defaults: CertDefaults{
				WebhookURL: webhookOrigin.URL,
				WebhookHeaders: map[string]string{
					"X-API-Key": "env://WH_VALID_TOKEN",
				},
			},
			Certificates: []ManagedCert{{Name: "wh", Domains: []string{"wh.example.test"}, Challenge: "http-01"}},
		}
		mgr, err := NewManager(ManagerOptions{Config: cfg, AuditLog: auditLog})
		if err != nil {
			t.Fatal(err)
		}

		// 1. Redirect is NOT followed so secret header never reaches redirectTarget
		mgr.dispatchWebhook(context.Background(), PipelineResult{Name: "wh", Action: "issued"})
		if atomic.LoadInt32(&originHits) != 1 || atomic.LoadInt32(&redirectTargetHits) != 0 {
			t.Fatalf("webhook followed redirect unexpectedly: origin=%d target=%d", originHits, redirectTargetHits)
		}

		// 2. Unresolvable secret aborts delivery completely and logs WARN
		t.Setenv("WH_VALID_TOKEN", "")
		mgr.dispatchWebhook(context.Background(), PipelineResult{Name: "wh", Action: "issued"})
		if atomic.LoadInt32(&originHits) != 1 {
			t.Fatalf("webhook was sent unauthenticated after header secret resolution failure! originHits=%d", originHits)
		}
		_ = auditLog.Close()
		logBytes, _ := os.ReadFile(logPath)
		if !strings.Contains(string(logBytes), "aborted webhook delivery") {
			t.Fatalf("expected webhook abort warning in audit log, got:\n%s", string(logBytes))
		}
	})
}

func TestScheduleEscapingJitterAndAIXCron(t *testing.T) {
	t.Run("cron single-quoting, percent escaping, AIX-portable hour lists, and jitter", func(t *testing.T) {
		maliciousPath := `/opt/$(id)/` + "`whoami`" + `/$HOME/it's 100%/acme.yaml`
		opts := ScheduleOptions{
			BinaryPath: `/usr/local/bin/peep`,
			ConfigPath: maliciousPath,
			Interval:   12 * time.Hour,
			Jitter:     30 * time.Minute,
			UnitName:   "peep-acme-renew",
		}
		entry := RenderCronEntry(opts)
		if !strings.HasPrefix(entry, "17 0,12 * * * ") {
			t.Fatalf("expected AIX-portable '17 0,12 * * *' schedule, got: %s", entry)
		}
		if strings.Contains(entry, "*/") {
			t.Fatalf("cron entry must not use non-AIX '*/' step syntax: %s", entry)
		}
		if !strings.Contains(entry, `it'\''s 100\%/acme.yaml`) {
			t.Fatalf("expected POSIX single-quote and %% escaping in cron entry: %s", entry)
		}
		if !strings.Contains(entry, "--jitter 30m") {
			t.Fatalf("expected --jitter 30m in cron entry: %s", entry)
		}

		// Check 6h, 1h, and 24h AIX hour lists
		if got := RenderCronEntry(ScheduleOptions{BinaryPath: "/bin/peep", Interval: 6 * time.Hour, UnitName: "u"}); !strings.HasPrefix(got, "17 0,6,12,18 * * * ") {
			t.Fatalf("6h AIX cron = %q", got)
		}
		if got := RenderCronEntry(ScheduleOptions{BinaryPath: "/bin/peep", Interval: time.Hour, UnitName: "u"}); !strings.HasPrefix(got, "17 * * * * ") {
			t.Fatalf("1h AIX cron = %q", got)
		}
		if got := RenderCronEntry(ScheduleOptions{BinaryPath: "/bin/peep", Interval: 24 * time.Hour, UnitName: "u"}); !strings.HasPrefix(got, "17 3 * * * ") {
			t.Fatalf("24h AIX cron = %q", got)
		}
	})

	t.Run("schtasks escapes quotes/trailing backslashes, supports DAILY >= 24h, and wires jitter", func(t *testing.T) {
		opts := ScheduleOptions{
			BinaryPath: `C:\Program Files\peep\peep.exe`,
			ConfigPath: `C:\peep\weird"dir\acme.yaml`,
			StateDir:   `C:\peep\state\`,
			Interval:   24 * time.Hour,
			Jitter:     20 * time.Minute,
			SystemWide: true,
			UnitName:   "peep-acme-renew",
		}
		args := RenderSchtasksArgs(opts)
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "/SC DAILY /MO 1") {
			t.Fatalf("expected /SC DAILY /MO 1 for 24h interval, got: %v", args)
		}
		if !strings.Contains(joined, "/RU SYSTEM") {
			t.Fatalf("expected /RU SYSTEM for SystemWide, got: %v", args)
		}
		var trVal string
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "/TR" {
				trVal = args[i+1]
			}
		}
		if !strings.Contains(trVal, `\"dir\acme.yaml"`) {
			t.Fatalf("expected embedded quote escaped in /TR: %s", trVal)
		}
		if !strings.Contains(trVal, `C:\peep\state\\"`) {
			t.Fatalf("expected trailing backslash doubled before closing quote in /TR: %s", trVal)
		}
		if !strings.Contains(trVal, "--jitter 20m") {
			t.Fatalf("expected --jitter 20m in /TR: %s", trVal)
		}

		// 48h -> /SC DAILY /MO 2
		args48 := RenderSchtasksArgs(ScheduleOptions{BinaryPath: "peep.exe", Interval: 48 * time.Hour, UnitName: "u"})
		if !strings.Contains(strings.Join(args48, " "), "/SC DAILY /MO 2") {
			t.Fatalf("expected /SC DAILY /MO 2 for 48h, got: %v", args48)
		}
	})

	t.Run("systemd doubles percent specifiers and wires custom/disabled jitter", func(t *testing.T) {
		svc := RenderSystemdService(ScheduleOptions{
			BinaryPath: "/usr/local/bin/peep",
			ConfigPath: "/etc/peep/100%safe/%u/acme.yaml",
			UnitName:   "peep-acme-renew",
		})
		if !strings.Contains(svc, `"/etc/peep/100%%safe/%%u/acme.yaml"`) {
			t.Fatalf("expected %% doubled to %%%% in systemd ExecStart:\n%s", svc)
		}

		tmr15 := RenderSystemdTimer(ScheduleOptions{Interval: 12 * time.Hour, Jitter: 15 * time.Minute})
		if !strings.Contains(tmr15, "RandomizedDelaySec=15m") {
			t.Fatalf("expected RandomizedDelaySec=15m:\n%s", tmr15)
		}
		tmrDisabled := RenderSystemdTimer(ScheduleOptions{Interval: 12 * time.Hour, Jitter: -1})
		if strings.Contains(tmrDisabled, "RandomizedDelaySec=") {
			t.Fatalf("expected RandomizedDelaySec omitted when Jitter < 0:\n%s", tmrDisabled)
		}
	})

	t.Run("launchd plist wires --jitter", func(t *testing.T) {
		plist := RenderLaunchdPlist("io.github.thexsa.peep-acme-renew", ScheduleOptions{
			BinaryPath: "/usr/local/bin/peep",
			ConfigPath: "/etc/peep/acme.yaml",
			Interval:   12 * time.Hour,
			Jitter:     30 * time.Minute,
		})
		if !strings.Contains(plist, "<string>--jitter</string>\n    <string>30m</string>") {
			t.Fatalf("expected --jitter 30m in launchd plist:\n%s", plist)
		}
	})
}

func TestTLSALPN01CleanupCancelsSlowloris(t *testing.T) {
	acctKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &xacme.Client{Key: acctKey}
	authz := &xacme.Authorization{Identifier: xacme.AuthzID{Type: "dns", Value: "alpn.example.test"}}
	chal := &xacme.Challenge{Token: "ValidToken0123456789_abcdef"}

	addrCh := make(chan string, 1)
	solver := &TLSALPN01Solver{
		Addr: "127.0.0.1:0",
		OnListen: func(addr string) {
			addrCh <- addr
		},
	}
	cleanup, err := solver.Solve(context.Background(), client, authz, chal)
	if err != nil {
		t.Fatalf("Solve: %v", err)
	}
	addr := <-addrCh

	// Open a slowloris TCP connection that never sends a TLS ClientHello
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		cleanup()
		t.Fatalf("dial ALPN listener: %v", err)
	}
	defer conn.Close()

	start := time.Now()
	cleanup()
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("TLSALPN01Solver cleanup hung for %v waiting on slowloris connection (want < 2s)", elapsed)
	}
}

func TestWildcardOnlyStage6LiveVerify(t *testing.T) {
	ctx := context.Background()
	mock := newMockACMEServer(t)
	prov := &mockDNSProvider{name: "mockdns", acmeServer: mock}

	workDir := t.TempDir()
	deployDir := filepath.Join(workDir, "deploy")
	fullchainPath := filepath.Join(deployDir, "wild.fullchain.pem")
	keyPath := filepath.Join(deployDir, "wild.key")
	triggerFile := filepath.Join(workDir, "reload.trigger")

	liveSrv := startReloadableTLSServer(t, tls.Certificate{})
	watchCertReloadFile(t, triggerFile, fullchainPath, keyPath, liveSrv)

	hookCmd := fmt.Sprintf("echo reload > %q", triggerFile)
	if runtime.GOOS == "windows" {
		hookCmd = fmt.Sprintf(`echo reload > "%s"`, triggerFile)
	}

	// Wildcard-only domain with VerifySNI intentionally omitted!
	cfg := &Config{
		Version:  1,
		StateDir: filepath.Join(workDir, "state"),
		CA: CAConfig{
			Directory: mock.DirectoryURL(),
			CABundle:  mock.caBundle,
		},
		DNS: DNSConfig{Provider: "mockdns"},
		Defaults: CertDefaults{
			VerifyRetries: 15,
			VerifyDelay:   "50ms",
		},
		Certificates: []ManagedCert{{
			Name:      "wild-only",
			Domains:   []string{"*.wild.example.test"},
			Challenge: "dns-01",
			Deploy: DeployConfig{
				FullchainPath: fullchainPath,
				KeyPath:       keyPath,
			},
			PostHook:     hookCmd,
			VerifyTarget: liveSrv.Addr(),
			VerifySNI:    "", // MUST derive peep-check.wild.example.test, NOT apex wild.example.test
		}},
	}
	mgr, err := NewManager(ManagerOptions{
		Config: cfg,
		DNSProviderFactory: func(_ DNSConfig, _ SecretResolver) (DNSChallenger, error) {
			return prov, nil
		},
		DNSPropagationFunc: func(ctx context.Context, domain, cnameAlias, _ string) (string, error) {
			return DefaultChallengeFQDN(ctx, domain, cnameAlias)
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	res, err := mgr.Run(ctx, RunOptions{})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res[0].Action != "issued" || !res[0].LiveVerified || !res[0].LiveSerialMatch || res[0].RolledBack {
		t.Fatalf("wildcard-only Stage 6 live_verify failed unexpectedly: %+v", res[0])
	}
}

func TestDaemonMetricsDynamicExpiryCountdown(t *testing.T) {
	cfg := &Config{
		Version:  1,
		StateDir: t.TempDir(),
		CA:       CAConfig{Preset: "letsencrypt-staging"},
		Certificates: []ManagedCert{{
			Name:      "dyn-cert",
			Domains:   []string{"dyn.example.test"},
			Challenge: "http-01",
		}},
	}
	mgr, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	daemon, err := NewDaemon(DaemonOptions{Manager: mgr, Interval: time.Hour, Jitter: -1})
	if err != nil {
		t.Fatal(err)
	}

	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	curNow := baseNow
	daemon.nowFn = func() time.Time { return curNow }
	daemon.mu.Lock()
	daemon.certNotAfter["dyn-cert"] = baseNow.Add(3600 * time.Second)
	daemon.mu.Unlock()

	scrape := func() string {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		daemon.MetricsHandler().ServeHTTP(rr, req)
		return rr.Body.String()
	}

	s1 := scrape()
	if !strings.Contains(s1, `peep_acme_cert_expiry_seconds{cert="dyn-cert"} 3600`) {
		t.Fatalf("expected 3600s at T0, got:\n%s", s1)
	}

	// Advance clock by 600s without calling RunOnce -> gauge MUST dynamically recompute to 3000s!
	curNow = baseNow.Add(600 * time.Second)
	s2 := scrape()
	if !strings.Contains(s2, `peep_acme_cert_expiry_seconds{cert="dyn-cert"} 3000`) {
		t.Fatalf("expected dynamically computed 3000s at T0+600s, got:\n%s", s2)
	}
}

func TestPostHookTimeoutKillsProcessGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX process-group kill test")
	}

	cfg := &Config{
		Version:  1,
		StateDir: t.TempDir(),
		CA:       CAConfig{Preset: "letsencrypt-staging"},
		Defaults: CertDefaults{
			HookTimeout: "200ms",
		},
		Certificates: []ManagedCert{{
			Name:      "hook-pg",
			Domains:   []string{"hook.example.test"},
			Challenge: "http-01",
		}},
	}
	mgr, err := NewManager(ManagerOptions{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	_, err = mgr.runPostHook(context.Background(), cfg.Certificates[0], "sleep 30 & wait", "ABC", "renewed")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected hook timeout error")
	}
	if elapsed > 4*time.Second {
		t.Fatalf("runPostHook hung for %v instead of terminating process group promptly", elapsed)
	}
}

func TestRevokeCertOutOfOrderChainUsesLeafRaw(t *testing.T) {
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
			Name:      "ooo-revoke",
			Domains:   []string{"ooo.example.test"},
			Challenge: "http-01",
			HTTPAddr:  "127.0.0.1:0",
		}},
	}
	mgr, err := NewManager(ManagerOptions{
		Config:               cfg,
		HTTP01ListenCallback: mock.SetHTTP01Addr,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := mgr.Run(ctx, RunOptions{})
	if err != nil || res[0].Action != "issued" {
		t.Fatalf("issue failed: err=%v res=%+v", err, res)
	}
	leafSerial := res[0].NewSerial

	// Rewrite live/fullchain.pem with intermediate FIRST and leaf SECOND (out-of-order chain)
	paths, _ := mgr.Store().CertPaths("ooo-revoke")
	certs, err := mgr.Store().LoadLiveCert("ooo-revoke")
	if err != nil || len(certs) < 2 {
		t.Fatalf("LoadLiveCert: err=%v len=%d", err, len(certs))
	}
	var reversed []byte
	reversed = append(reversed, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[1].Raw})...)
	reversed = append(reversed, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs[0].Raw})...)
	if err := os.WriteFile(paths.Fullchain, reversed, 0644); err != nil {
		t.Fatal(err)
	}

	if err := mgr.RevokeCert(ctx, "ooo-revoke", xacme.CRLReasonSuperseded); err != nil {
		t.Fatalf("RevokeCert: %v", err)
	}
	if !mock.IsRevoked(leafSerial) {
		t.Fatalf("expected leaf serial %s to be revoked, not intermediate %s", leafSerial, formatCertSerial(certs[1]))
	}
	if mock.IsRevoked(formatCertSerial(certs[1])) {
		t.Fatalf("intermediate CA cert was erroneously revoked instead of leaf")
	}
}
