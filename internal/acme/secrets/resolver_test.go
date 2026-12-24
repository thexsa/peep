package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHelpers_IsReferenceRedactZeroBytes(t *testing.T) {
	if !IsReference("env://MY_SECRET") || !IsReference("file:///tmp/s") || !IsReference("vault://secret/data/a#b") {
		t.Fatal("expected IsReference to return true for env://, file://, and vault://")
	}
	if IsReference("plain-secret") || IsReference("") || IsReference("https://example.com") {
		t.Fatal("expected IsReference to return false for non-reference strings")
	}

	if got := Redact(""); got != "" {
		t.Fatalf("Redact(\"\") = %q, want empty", got)
	}
	if got := Redact("vault://secret/data/dns#pass"); got != "vault://secret/data/dns#pass" {
		t.Fatalf("Redact(vault ref) = %q, want preserved ref", got)
	}
	if got := Redact("env://DNS_PASSWORD"); got != "env://DNS_PASSWORD" {
		t.Fatalf("Redact(env ref) = %q, want preserved ref", got)
	}
	if got := Redact("super-secret-password"); got != "[REDACTED]" {
		t.Fatalf("Redact(literal) = %q, want [REDACTED]", got)
	}

	buf := []byte("top-secret-bytes")
	ZeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("ZeroBytes left non-zero byte at index %d: %d", i, b)
		}
	}
}

func TestResolve_EnvFileAndLiteral(t *testing.T) {
	ctx := context.Background()
	r, err := NewResolver(VaultConfig{})
	if err != nil {
		t.Fatalf("NewResolver failed: %v", err)
	}

	// Plain literal
	got, err := r.Resolve(ctx, "literal-value")
	if err != nil || got != "literal-value" {
		t.Fatalf("Resolve(literal) = (%q, %v), want (literal-value, nil)", got, err)
	}

	// env://
	t.Setenv("PEEP_TEST_SECRET_VAR", "env-secret-value")
	got, err = r.Resolve(ctx, "env://PEEP_TEST_SECRET_VAR")
	if err != nil || got != "env-secret-value" {
		t.Fatalf("Resolve(env) = (%q, %v), want (env-secret-value, nil)", got, err)
	}
	if _, err := r.Resolve(ctx, "env://PEEP_DEFINITELY_UNSET_VAR_12345"); err == nil {
		t.Fatal("expected error for unset env var")
	}

	// file:// trimming trailing CRLF
	tmpDir := t.TempDir()
	secretFile := filepath.Join(tmpDir, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("file-secret-value\r\n\n"), 0o600); err != nil {
		t.Fatalf("write temp secret file: %v", err)
	}
	b, err := r.ResolveBytes(ctx, "file://"+secretFile)
	if err != nil {
		t.Fatalf("ResolveBytes(file) failed: %v", err)
	}
	if string(b) != "file-secret-value" {
		t.Fatalf("ResolveBytes(file) = %q, want file-secret-value", string(b))
	}
	ZeroBytes(b)

	// file:// > 64KB rejected
	bigFile := filepath.Join(tmpDir, "big.bin")
	if err := os.WriteFile(bigFile, make([]byte, maxSecretFileBytes+10), 0o600); err != nil {
		t.Fatalf("write big file: %v", err)
	}
	if _, err := r.Resolve(ctx, "file://"+bigFile); err == nil {
		t.Fatal("expected error when secret file exceeds 64 KB cap")
	}
}

func TestVault_AppRole_KVv2_KVv1_Shorthand_Namespace_Caching(t *testing.T) {
	const (
		wantRoleID    = "role-1234"
		wantSecretID  = "secret-id-ultra-sensitive"
		wantNamespace = "corp/pki"
		issuedToken1  = "hvs.approle-token-1"
		issuedToken2  = "hvs.approle-token-2"
	)

	var loginCalls atomic.Int32
	var revokeOnce atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotNS := r.Header.Get("X-Vault-Namespace"); gotNS != wantNamespace {
			http.Error(w, `{"errors":["missing namespace"]}`, http.StatusBadRequest)
			return
		}

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/custom-approle/login":
			var body struct {
				RoleID   string `json:"role_id"`
				SecretID string `json:"secret_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, `{"errors":["bad json"]}`, http.StatusBadRequest)
				return
			}
			if body.RoleID != wantRoleID || body.SecretID != wantSecretID {
				http.Error(w, `{"errors":["invalid role_id or secret_id"]}`, http.StatusBadRequest)
				return
			}
			n := loginCalls.Add(1)
			tok := issuedToken1
			if n > 1 {
				tok = issuedToken2
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{
					"client_token":   tok,
					"lease_duration": 3600,
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/secret/data/acme/infoblox":
			tok := r.Header.Get("X-Vault-Token")
			if revokeOnce.CompareAndSwap(true, false) && tok == issuedToken1 {
				http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
				return
			}
			if tok != issuedToken1 && tok != issuedToken2 {
				http.Error(w, `{"errors":["invalid token"]}`, http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data": map[string]any{
						"username": "infoblox-svc",
						"password": "ibx-secret-password",
					},
					"metadata": map[string]any{"version": 3},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/secret/acme/infoblox":
			// Simulate Vault KV v2 returning 404 when /data/ is omitted.
			http.Error(w, `{"errors":[]}`, http.StatusNotFound)

		case r.Method == http.MethodGet && r.URL.Path == "/v1/kv1/dns/tsig":
			if r.Header.Get("X-Vault-Token") == "" {
				http.Error(w, `{"errors":["missing token"]}`, http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"tsig_secret": "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=",
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/token/lookup-self":
			if r.Header.Get("X-Vault-Token") != issuedToken2 {
				http.Error(w, `{"errors":["invalid token"]}`, http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"ttl": 3550,
				},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	secretIDFile := filepath.Join(t.TempDir(), "secret_id")
	if err := os.WriteFile(secretIDFile, []byte(wantSecretID+"\n"), 0o600); err != nil {
		t.Fatalf("write secret_id file: %v", err)
	}
	t.Setenv("TEST_VAULT_ROLE_ID", wantRoleID)

	res, err := NewResolver(VaultConfig{
		Addr:         srv.URL,
		Auth:         "approle",
		Namespace:    wantNamespace,
		RoleID:       "env://TEST_VAULT_ROLE_ID",
		SecretID:     "file://" + secretIDFile,
		AppRoleMount: "custom-approle",
	})
	if err != nil {
		t.Fatalf("NewResolver failed: %v", err)
	}
	defer res.Close()

	ctx := context.Background()

	// 1. Direct KV v2 path
	pass, err := res.Resolve(ctx, "vault://secret/data/acme/infoblox#password")
	if err != nil || pass != "ibx-secret-password" {
		t.Fatalf("KV v2 direct resolve = (%q, %v)", pass, err)
	}

	// 2. Shorthand KV v2 path (retries with /data/)
	user, err := res.Resolve(ctx, "vault://secret/acme/infoblox#username")
	if err != nil || user != "infoblox-svc" {
		t.Fatalf("KV v2 shorthand resolve = (%q, %v)", user, err)
	}

	// 3. KV v1 path
	tsig, err := res.Resolve(ctx, "vault://kv1/dns/tsig#tsig_secret")
	if err != nil || tsig != "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=" {
		t.Fatalf("KV v1 resolve = (%q, %v)", tsig, err)
	}

	if got := loginCalls.Load(); got != 1 {
		t.Fatalf("expected cached token to reuse 1 AppRole login, got %d logins", got)
	}

	// 4. Simulated token revocation triggers single re-login
	revokeOnce.Store(true)
	pass2, err := res.Resolve(ctx, "vault://secret/data/acme/infoblox#password")
	if err != nil || pass2 != "ibx-secret-password" {
		t.Fatalf("re-auth resolve failed: (%q, %v)", pass2, err)
	}
	if got := loginCalls.Load(); got != 2 {
		t.Fatalf("expected 2 AppRole logins after revocation retry, got %d", got)
	}

	// 5. TestVault verifies token without exposing it
	status, err := res.TestVault(ctx)
	if err != nil {
		t.Fatalf("TestVault failed: %v", err)
	}
	if !status.Authenticated || status.AuthMethod != "approle" || status.Namespace != wantNamespace || status.TokenTTLSeconds != 3550 {
		t.Fatalf("unexpected VaultStatus: %+v", status)
	}
	statusJSON, _ := json.Marshal(status)
	if strings.Contains(string(statusJSON), issuedToken1) || strings.Contains(string(statusJSON), issuedToken2) || strings.Contains(string(statusJSON), wantSecretID) {
		t.Fatalf("VaultStatus JSON leaked secret material: %s", string(statusJSON))
	}
}

func TestVault_TokenAndKubernetesAuth(t *testing.T) {
	const (
		k8sJWT       = "eyJhbGciOiJSUzI1NiJ9.mock-k8s-jwt.sig"
		k8sToken     = "hvs.k8s-session-token"
		staticToken  = "hvs.static-secret-token"
		secretResult = "resolved-k8s-secret"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/kubernetes/login":
			var body struct {
				Role string `json:"role"`
				JWT  string `json:"jwt"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Role != "peep-cert-bot" || body.JWT != k8sJWT {
				http.Error(w, `{"errors":["unauthorized k8s jwt"]}`, http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{"client_token": k8sToken, "lease_duration": 600},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/secret/data/k8s/dns":
			tok := r.Header.Get("X-Vault-Token")
			if tok != k8sToken && tok != staticToken {
				http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data":     map[string]any{"api_token": secretResult},
					"metadata": map[string]any{"version": 1},
				},
			})

		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/token/lookup-self":
			if r.Header.Get("X-Vault-Token") != staticToken {
				http.Error(w, `{"errors":["bad token"]}`, http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"ttl": 1800},
			})

		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Kubernetes auth
	jwtFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwtFile, []byte(k8sJWT+"\n"), 0o600); err != nil {
		t.Fatalf("write jwt file: %v", err)
	}
	k8sRes, err := NewResolver(VaultConfig{
		Addr:       srv.URL,
		Auth:       "auto",
		K8sRole:    "peep-cert-bot",
		K8sJWTPath: jwtFile,
	})
	if err != nil {
		t.Fatalf("NewResolver(k8s) failed: %v", err)
	}
	defer k8sRes.Close()

	got, err := k8sRes.Resolve(context.Background(), "vault://secret/data/k8s/dns#api_token")
	if err != nil || got != secretResult {
		t.Fatalf("k8s resolve = (%q, %v), want (%q, nil)", got, err, secretResult)
	}

	// Token via VAULT_ADDR / VAULT_TOKEN / VAULT_NAMESPACE env fallbacks
	t.Setenv("VAULT_ADDR", srv.URL)
	t.Setenv("VAULT_TOKEN", staticToken)
	envRes, err := NewResolver(VaultConfig{})
	if err != nil {
		t.Fatalf("NewResolver(env) failed: %v", err)
	}
	defer envRes.Close()
	stEnv, err := envRes.TestVault(context.Background())
	if err != nil || !stEnv.Authenticated || stEnv.AuthMethod != "token" {
		t.Fatalf("TestVault(env) = (%+v, %v)", stEnv, err)
	}

	// Token file auth
	t.Setenv("VAULT_TOKEN", "")
	tokFile := filepath.Join(t.TempDir(), ".vault-token")
	if err := os.WriteFile(tokFile, []byte(staticToken+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	tokRes, err := NewResolver(VaultConfig{
		Addr:      srv.URL,
		Auth:      "token",
		TokenFile: tokFile,
	})
	if err != nil {
		t.Fatalf("NewResolver(token) failed: %v", err)
	}
	defer tokRes.Close()

	st, err := tokRes.TestVault(context.Background())
	if err != nil {
		t.Fatalf("TestVault(token) failed: %v", err)
	}
	if !st.Authenticated || st.AuthMethod != "token" || st.TokenTTLSeconds != 1800 {
		t.Fatalf("unexpected token VaultStatus: %+v", st)
	}
}

func TestVault_CustomCA_AndNoSecretLeaksInErrors(t *testing.T) {
	const leakedTokenCandidate = "hvs.MUST_NEVER_APPEAR_IN_ERROR"

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/secret/data/forbidden" {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data":     map[string]any{"key": "tls-verified-secret"},
				"metadata": map[string]any{"version": 1},
			},
		})
	}))
	defer tlsSrv.Close()

	// Write server self-signed CA cert to PEM bundle
	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: tlsSrv.Certificate().Raw,
	})
	caFile := filepath.Join(t.TempDir(), "vault-ca.pem")
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatalf("write CA bundle: %v", err)
	}

	// Without CA bundle, TLS verification must fail.
	noCARes, err := NewResolver(VaultConfig{
		Addr:    tlsSrv.URL,
		Auth:    "token",
		Token:   leakedTokenCandidate,
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewResolver(noCA) failed: %v", err)
	}
	if _, err := noCARes.Resolve(context.Background(), "vault://secret/data/ok#key"); err == nil {
		t.Fatal("expected TLS verification failure without CA bundle")
	} else if strings.Contains(err.Error(), leakedTokenCandidate) {
		t.Fatalf("TLS error leaked Vault token: %v", err)
	}

	// With CA bundle, TLS succeeds.
	caRes, err := NewResolver(VaultConfig{
		Addr:     tlsSrv.URL,
		Auth:     "token",
		Token:    leakedTokenCandidate,
		CABundle: caFile,
	})
	if err != nil {
		t.Fatalf("NewResolver(CA) failed: %v", err)
	}
	got, err := caRes.Resolve(context.Background(), "vault://secret/data/ok#key")
	if err != nil || got != "tls-verified-secret" {
		t.Fatalf("CA-verified resolve = (%q, %v)", got, err)
	}

	// Permission denied error must never leak token.
	_, err = caRes.Resolve(context.Background(), "vault://secret/data/forbidden#key")
	if err == nil {
		t.Fatal("expected 403 error")
	}
	if strings.Contains(err.Error(), leakedTokenCandidate) {
		t.Fatalf("403 error leaked Vault token: %v", err)
	}
	if !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("expected clean Vault error message, got: %v", err)
	}
}

func TestVault_ConcurrentResolve(t *testing.T) {
	var loginCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/approle/login" {
			loginCalls.Add(1)
			time.Sleep(40 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{"client_token": "hvs.concurrent", "lease_duration": 300},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data":     map[string]any{"val": "ok-concurrent"},
				"metadata": map[string]any{"version": 1},
			},
		})
	}))
	defer srv.Close()

	res, err := NewResolver(VaultConfig{
		Addr:     srv.URL,
		RoleID:   "r1",
		SecretID: "s1",
	})
	if err != nil {
		t.Fatalf("NewResolver failed: %v", err)
	}
	defer res.Close()

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := res.Resolve(context.Background(), "vault://secret/data/c#val")
			if err != nil {
				errs <- err
				return
			}
			if v != "ok-concurrent" {
				errs <- os.ErrInvalid
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent resolve error: %v", err)
	}
	if got := loginCalls.Load(); got != 1 {
		t.Fatalf("expected single-flight AppRole login (1 call), got %d", got)
	}
}

func TestVault_RedirectPolicy_And_HAStandby307(t *testing.T) {
	const secretToken = "hvs.never-leak-on-redirect"
	const secretID = "approle-secret-id-do-not-leak"

	var targetHits atomic.Int32
	var receivedTokens sync.Mutex
	var leakedTokens []string

	// Active Vault TLS node (redirect target)
	activeTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		if tok := r.Header.Get("X-Vault-Token"); tok != "" {
			receivedTokens.Lock()
			leakedTokens = append(leakedTokens, tok)
			receivedTokens.Unlock()
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/auth/approle/login" {
			var body struct {
				RoleID   string `json:"role_id"`
				SecretID string `json:"secret_id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.RoleID != "role-ha" || body.SecretID != secretID {
				http.Error(w, `{"errors":["bad creds"]}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{"client_token": secretToken, "lease_duration": 300},
			})
			return
		}
		if r.URL.Path == "/v1/secret/data/ha" && r.Header.Get("X-Vault-Token") == secretToken {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data":     map[string]any{"val": "from-active-node"},
					"metadata": map[string]any{"version": 1},
				},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer activeTLS.Close()

	// Plain HTTP server to test https -> http downgrade rejection
	var plainHits atomic.Int32
	plainHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer plainHTTP.Close()

	// Standby TLS node returning configurable redirects
	var redirectStatus atomic.Int32
	var redirectBase atomic.Value
	redirectStatus.Store(http.StatusTemporaryRedirect)
	redirectBase.Store(activeTLS.URL)

	standbyTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := redirectBase.Load().(string)
		http.Redirect(w, r, base+r.URL.RequestURI(), int(redirectStatus.Load()))
	}))
	defer standbyTLS.Close()

	// Write combined CA bundle trusting both standby and active TLS servers
	var caBuf bytes.Buffer
	_ = pem.Encode(&caBuf, &pem.Block{Type: "CERTIFICATE", Bytes: standbyTLS.Certificate().Raw})
	_ = pem.Encode(&caBuf, &pem.Block{Type: "CERTIFICATE", Bytes: activeTLS.Certificate().Raw})
	caFile := filepath.Join(t.TempDir(), "ha-ca.pem")
	if err := os.WriteFile(caFile, caBuf.Bytes(), 0o600); err != nil {
		t.Fatalf("write CA bundle: %v", err)
	}

	ctx := context.Background()

	// 1. Default (FollowStandbyRedirects: false) blocks cross-origin 307 and never hits active target.
	defaultRes, err := NewResolver(VaultConfig{
		Addr:     standbyTLS.URL,
		Auth:     "token",
		Token:    secretToken,
		CABundle: caFile,
	})
	if err != nil {
		t.Fatalf("NewResolver(default) failed: %v", err)
	}
	defer defaultRes.Close()

	_, err = defaultRes.Resolve(ctx, "vault://secret/data/ha#val")
	if err == nil {
		t.Fatal("expected cross-origin redirect to be blocked by default")
	}
	if !strings.Contains(err.Error(), "follow_standby_redirects: true") || !strings.Contains(err.Error(), "Vault HA standby") {
		t.Fatalf("expected actionable HA standby error message, got: %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("cross-origin target should not be contacted when blocked, got %d hits", targetHits.Load())
	}

	// 2. Opt-in (FollowStandbyRedirects: true) permits HTTPS 307 for both AppRole POST and secret GET.
	haRes, err := NewResolver(VaultConfig{
		Addr:                   standbyTLS.URL,
		Auth:                   "approle",
		RoleID:                 "role-ha",
		SecretID:               secretID,
		CABundle:               caFile,
		FollowStandbyRedirects: true,
	})
	if err != nil {
		t.Fatalf("NewResolver(ha) failed: %v", err)
	}
	defer haRes.Close()

	got, err := haRes.Resolve(ctx, "vault://secret/data/ha#val")
	if err != nil || got != "from-active-node" {
		t.Fatalf("HA standby 307 resolve = (%q, %v), want (from-active-node, nil)", got, err)
	}

	// 3. Opt-in STILL blocks 302 cross-origin redirects (only 307/308 allowed).
	redirectStatus.Store(http.StatusFound)
	_, err = haRes.Resolve(ctx, "vault://secret/data/ha#val")
	if err == nil || !strings.Contains(err.Error(), "307/308") {
		t.Fatalf("expected 302 standby redirect to be blocked, got: %v", err)
	}

	// 4. Opt-in ALWAYS blocks https -> http downgrade even on 307.
	redirectStatus.Store(http.StatusTemporaryRedirect)
	redirectBase.Store(plainHTTP.URL)
	_, err = haRes.Resolve(ctx, "vault://secret/data/ha#val")
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "downgrade") {
		t.Fatalf("expected https->http downgrade error, got: %v", err)
	}
	if plainHits.Load() != 0 {
		t.Fatalf("downgraded http target must never be contacted, got %d hits", plainHits.Load())
	}

	// 5. Hop limit (>3 redirects) is rejected even with FollowStandbyRedirects: true.
	var loopSrv *httptest.Server
	loopSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, loopSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer loopSrv.Close()
	loopRes, err := NewResolver(VaultConfig{
		Addr:                   loopSrv.URL,
		Auth:                   "token",
		Token:                  secretToken,
		InsecureSkipVerify:     true,
		FollowStandbyRedirects: true,
	})
	if err != nil {
		t.Fatalf("NewResolver(loop) failed: %v", err)
	}
	defer loopRes.Close()
	if _, err := loopRes.Resolve(ctx, "vault://secret/data/loop#k"); err == nil || !strings.Contains(err.Error(), "maximum limit") {
		t.Fatalf("expected redirect hop limit error, got: %v", err)
	}
}

func TestVault_PathTraversal_MountValidation_And_HTTPSAddrEnforcement(t *testing.T) {
	ctx := context.Background()

	// Non-loopback http:// rejected unless InsecureSkipVerify is set.
	rPlain, err := NewResolver(VaultConfig{
		Addr:  "http://vault.corp.example:8200",
		Auth:  "token",
		Token: "hvs.tok",
	})
	if err != nil {
		t.Fatalf("NewResolver failed: %v", err)
	}
	if _, err := rPlain.Resolve(ctx, "vault://secret/data/a#b"); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("expected non-loopback http:// addr error, got: %v", err)
	}

	// Invalid AppRoleMount and K8sMount rejected at construction.
	badMounts := []string{
		"../sys",
		"approle%2e%2e/sys",
		"approle?foo=bar",
		"approle#frag",
		"approle//nested",
		`approle\bad`,
		"approle\x00null",
	}
	for _, m := range badMounts {
		if _, err := NewResolver(VaultConfig{AppRoleMount: m}); err == nil {
			t.Fatalf("expected AppRoleMount %q to be rejected", m)
		}
		if _, err := NewResolver(VaultConfig{K8sMount: m}); err == nil {
			t.Fatalf("expected K8sMount %q to be rejected", m)
		}
	}

	// Disallowed vault:// secret paths rejected before making any network call.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.NotFound(w, r)
	}))
	defer srv.Close()

	res, err := NewResolver(VaultConfig{
		Addr:  srv.URL,
		Auth:  "token",
		Token: "hvs.tok",
	})
	if err != nil {
		t.Fatalf("NewResolver failed: %v", err)
	}
	defer res.Close()

	badRefs := []string{
		"vault://secret/../sys/health#initialized",
		"vault://secret/%2e%2e/sys/health#initialized",
		"vault://secret/data/a?version=2#pass",
		"vault://secret/data/a#pass#extra",
		"vault://secret//data/a#pass",
		`vault://secret\data\a#pass`,
		"vault://secret/data/a\n#pass",
		"vault://auth/token/lookup-self#id",
		"vault://sys/health#initialized",
		"vault://AUTH/approle/role/x#id",
		"vault://SYS/seal-status#sealed",
	}
	for _, ref := range badRefs {
		if _, err := res.Resolve(ctx, ref); err == nil {
			t.Fatalf("expected vault ref %q to be rejected", ref)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP hits for rejected vault:// paths, got %d", hits.Load())
	}
}

func TestVault_TokenFilePrecedence_TildeExpansion_And_403Rotation(t *testing.T) {
	const (
		envToken      = "hvs.ambient-env-token-should-lose"
		fileTokenV1   = "hvs.file-token-v1"
		fileTokenV2   = "hvs.file-token-v2"
	)

	var activeTok atomic.Value
	activeTok.Store(fileTokenV1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := activeTok.Load().(string)
		if r.Header.Get("X-Vault-Token") != want {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		if r.URL.Path == "/v1/auth/token/lookup-self" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"ttl": 900}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data":     map[string]any{"secret": "rotated-ok"},
				"metadata": map[string]any{"version": 1},
			},
		})
	}))
	defer srv.Close()

	// Set ambient VAULT_TOKEN to a different value; explicit TokenFile MUST win.
	t.Setenv("VAULT_TOKEN", envToken)

	// Also verify ~/ expansion in cfg.TokenFile using a temporary HOME.
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)

	tokPath := filepath.Join(fakeHome, ".custom-vault-token")
	if err := os.WriteFile(tokPath, []byte(fileTokenV1+"\n"), 0o600); err != nil {
		t.Fatalf("write token file v1: %v", err)
	}

	res, err := NewResolver(VaultConfig{
		Addr:      srv.URL,
		Auth:      "auto",
		TokenFile: "~/.custom-vault-token",
	})
	if err != nil {
		t.Fatalf("NewResolver failed: %v", err)
	}
	defer res.Close()

	ctx := context.Background()
	got, err := res.Resolve(ctx, "vault://secret/data/app#secret")
	if err != nil || got != "rotated-ok" {
		t.Fatalf("initial TokenFile resolve failed (TokenFile should take precedence over VAULT_TOKEN): (%q, %v)", got, err)
	}

	// Simulate Vault Agent rotating token_file on disk while revoking v1 token.
	activeTok.Store(fileTokenV2)
	if err := os.WriteFile(tokPath, []byte(fileTokenV2+"\n"), 0o600); err != nil {
		t.Fatalf("write token file v2: %v", err)
	}

	got, err = res.Resolve(ctx, "vault://secret/data/app#secret")
	if err != nil || got != "rotated-ok" {
		t.Fatalf("Resolve after token_file rotation failed: (%q, %v)", got, err)
	}

	// TestVault should also reload token_file on 403 rotation.
	const fileTokenV3 = "hvs.file-token-v3"
	activeTok.Store(fileTokenV3)
	if err := os.WriteFile(tokPath, []byte(fileTokenV3+"\n"), 0o600); err != nil {
		t.Fatalf("write token file v3: %v", err)
	}
	st, err := res.TestVault(ctx)
	if err != nil || !st.Authenticated || st.TokenTTLSeconds != 900 {
		t.Fatalf("TestVault after token_file rotation = (%+v, %v)", st, err)
	}
}

func TestVault_KVv1WithMetadataKey_And_RegularFileCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/kv1/with-meta":
			// KV v1 secret that happens to store a string field named "metadata".
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"metadata": "prod-us-east",
					"password": "kv1-password-ok",
				},
			})
		case "/v1/secret/data/deleted":
			// KV v2 deleted secret: metadata is map, data is null.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"data":     nil,
					"metadata": map[string]any{"version": 2, "destroyed": true},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := NewResolver(VaultConfig{
		Addr:  srv.URL,
		Auth:  "token",
		Token: "hvs.kv1",
	})
	if err != nil {
		t.Fatalf("NewResolver failed: %v", err)
	}
	defer res.Close()

	ctx := context.Background()
	pw, err := res.Resolve(ctx, "vault://kv1/with-meta#password")
	if err != nil || pw != "kv1-password-ok" {
		t.Fatalf("KV v1 with string metadata key resolve = (%q, %v)", pw, err)
	}
	metaVal, err := res.Resolve(ctx, "vault://kv1/with-meta#metadata")
	if err != nil || metaVal != "prod-us-east" {
		t.Fatalf("KV v1 reading metadata field directly = (%q, %v)", metaVal, err)
	}
	if _, err := res.Resolve(ctx, "vault://secret/data/deleted#password"); err == nil || !strings.Contains(err.Error(), "empty or deleted") {
		t.Fatalf("expected KV v2 deleted error, got: %v", err)
	}

	// Non-regular file (directory) must be rejected by readBoundedSecretFile.
	dir := t.TempDir()
	if _, err := res.Resolve(ctx, "file://"+dir); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected non-regular file error for directory, got: %v", err)
	}
}
