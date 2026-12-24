package secrets

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const (
	// maxSecretFileBytes bounds file:// and JWT reads to prevent accidental large reads.
	maxSecretFileBytes = 64 * 1024
	// maxHTTPResponseBytes caps Vault HTTP responses to 1 MiB.
	maxHTTPResponseBytes = 1 * 1024 * 1024
	// defaultVaultTimeout is the default HTTP timeout for Vault requests.
	defaultVaultTimeout = 15 * time.Second
	// defaultK8sJWTPath is the standard Kubernetes projected service account token path.
	defaultK8sJWTPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	// maxVaultRedirects bounds same-origin and opt-in HA standby redirects.
	maxVaultRedirects = 3
)

// VaultConfig configures in-memory HashiCorp Vault authentication and transport.
type VaultConfig struct {
	Addr                   string        `json:"addr,omitempty" yaml:"addr,omitempty"`
	Auth                   string        `json:"auth,omitempty" yaml:"auth,omitempty"`
	Namespace              string        `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	CABundle               string        `json:"ca_bundle,omitempty" yaml:"ca_bundle,omitempty"`
	InsecureSkipVerify     bool          `json:"insecure_skip_verify,omitempty" yaml:"insecure_skip_verify,omitempty"`
	FollowStandbyRedirects bool          `json:"follow_standby_redirects,omitempty" yaml:"follow_standby_redirects,omitempty"`
	RoleID                 string        `json:"role_id,omitempty" yaml:"role_id,omitempty"`
	SecretID               string        `json:"secret_id,omitempty" yaml:"secret_id,omitempty"`
	AppRoleMount           string        `json:"approle_mount,omitempty" yaml:"approle_mount,omitempty"`
	Token                  string        `json:"token,omitempty" yaml:"token,omitempty"`
	TokenFile              string        `json:"token_file,omitempty" yaml:"token_file,omitempty"`
	K8sRole                string        `json:"k8s_role,omitempty" yaml:"k8s_role,omitempty"`
	K8sMount               string        `json:"k8s_mount,omitempty" yaml:"k8s_mount,omitempty"`
	K8sJWTPath             string        `json:"k8s_jwt_path,omitempty" yaml:"k8s_jwt_path,omitempty"`
	Timeout                time.Duration `json:"-" yaml:"-"`
}

// VaultStatus reports Vault authentication health without exposing any secret material.
type VaultStatus struct {
	Authenticated   bool   `json:"authenticated"`
	Addr            string `json:"addr"`
	AuthMethod      string `json:"auth_method"`
	Namespace       string `json:"namespace,omitempty"`
	TokenTTLSeconds int    `json:"token_ttl_seconds,omitempty"`
}

// Resolver resolves secret references (env://, file://, vault://) strictly in memory.
// It caches Vault authentication tokens in memory with expiry tracking and never writes secrets to disk.
type Resolver struct {
	cfg VaultConfig

	loginMu sync.Mutex

	mu              sync.Mutex
	httpClient      *http.Client
	token           []byte
	tokenExpiry     time.Time
	authMethod      string
	tokenReloadable bool
	tokenGen        uint64
}

// NewResolver creates a thread-safe secret resolver with the given Vault configuration.
// Vault settings are only required when resolving vault:// references or calling TestVault.
func NewResolver(cfg VaultConfig) (*Resolver, error) {
	auth := strings.ToLower(strings.TrimSpace(cfg.Auth))
	switch auth {
	case "", "auto", "approle", "token", "kubernetes":
		cfg.Auth = auth
	default:
		return nil, fmt.Errorf("unsupported vault auth method %q (expected auto, approle, token, or kubernetes)", cfg.Auth)
	}

	if strings.TrimSpace(cfg.AppRoleMount) != "" {
		cleanMount, err := validateVaultMount(cfg.AppRoleMount, "approle_mount")
		if err != nil {
			return nil, err
		}
		cfg.AppRoleMount = cleanMount
	}
	if strings.TrimSpace(cfg.K8sMount) != "" {
		cleanMount, err := validateVaultMount(cfg.K8sMount, "k8s_mount")
		if err != nil {
			return nil, err
		}
		cfg.K8sMount = cleanMount
	}

	r := &Resolver{cfg: cfg}

	// Validate explicit CA bundle early if configured directly.
	if strings.TrimSpace(cfg.CABundle) != "" {
		client, err := buildVaultHTTPClient(cfg.CABundle, cfg.InsecureSkipVerify, cfg.FollowStandbyRedirects, cfg.Timeout)
		if err != nil {
			return nil, err
		}
		r.httpClient = client
	}

	return r, nil
}

// Close zeroes any cached Vault authentication token held in memory and closes idle HTTP connections.
func (r *Resolver) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	ZeroBytes(r.token)
	r.token = nil
	r.tokenExpiry = time.Time{}
	r.authMethod = ""
	r.tokenReloadable = false
	client := r.httpClient
	r.mu.Unlock()
	if client != nil {
		client.CloseIdleConnections()
	}
}

// IsReference reports whether s uses a supported secret reference scheme (env://, file://, or vault://).
func IsReference(s string) bool {
	return strings.HasPrefix(s, "env://") ||
		strings.HasPrefix(s, "file://") ||
		strings.HasPrefix(s, "vault://")
}

// Redact replaces literal secret strings with "[REDACTED]" while preserving
// non-secret scheme references (env://, file://, vault://) and empty strings.
func Redact(s string) string {
	if s == "" {
		return ""
	}
	if IsReference(s) {
		return s
	}
	return "[REDACTED]"
}

// ZeroBytes overwrites every byte of b with zero.
func ZeroBytes(b []byte) {
	clear(b)
}

// Resolve resolves ref (env://, file://, vault://, or plain literal) and returns the value as a string.
func (r *Resolver) Resolve(ctx context.Context, ref string) (string, error) {
	b, err := r.ResolveBytes(ctx, ref)
	if err != nil {
		return "", err
	}
	defer ZeroBytes(b)
	return string(b), nil
}

// ResolveBytes resolves ref and returns a freshly allocated byte slice that the caller can zero via ZeroBytes.
func (r *Resolver) ResolveBytes(ctx context.Context, ref string) ([]byte, error) {
	if ref == "" {
		return nil, nil
	}
	switch {
	case strings.HasPrefix(ref, "env://"):
		return resolveEnvBytes(ref)
	case strings.HasPrefix(ref, "file://"):
		return resolveFileBytes(ref)
	case strings.HasPrefix(ref, "vault://"):
		if r == nil {
			return nil, errors.New("secret resolver is not initialized for vault:// reference")
		}
		return r.resolveVaultBytes(ctx, ref)
	default:
		out := make([]byte, len(ref))
		copy(out, ref)
		return out, nil
	}
}

// TestVault authenticates against HashiCorp Vault and calls /v1/auth/token/lookup-self
// to verify connectivity and token TTL without returning or logging the token.
func (r *Resolver) TestVault(ctx context.Context) (*VaultStatus, error) {
	if r == nil {
		return nil, errors.New("secret resolver is not initialized")
	}
	addr, err := r.vaultAddr()
	if err != nil {
		return nil, err
	}

	token, method, gen, err := r.getToken(ctx, false, 0)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(token)

	body, statusCode, err := r.vaultDo(ctx, http.MethodGet, addr+"/v1/auth/token/lookup-self", nil, token)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(body)

	if statusCode == http.StatusForbidden && r.canRetryOnForbidden(method) {
		ZeroBytes(token)
		token, method, _, err = r.getToken(ctx, true, gen)
		if err != nil {
			return nil, err
		}
		defer ZeroBytes(token)

		ZeroBytes(body)
		body, statusCode, err = r.vaultDo(ctx, http.MethodGet, addr+"/v1/auth/token/lookup-self", nil, token)
		if err != nil {
			return nil, err
		}
		defer ZeroBytes(body)
	}

	if statusCode < 200 || statusCode >= 300 {
		return nil, formatVaultHTTPError("token lookup-self", statusCode, body)
	}

	var resp struct {
		Data struct {
			TTL int `json:"ttl"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("vault token lookup-self: invalid response payload: %w", err)
	}

	return &VaultStatus{
		Authenticated:   true,
		Addr:            addr,
		AuthMethod:      method,
		Namespace:       r.vaultNamespace(),
		TokenTTLSeconds: resp.Data.TTL,
	}, nil
}

func resolveEnvBytes(ref string) ([]byte, error) {
	varName := strings.TrimPrefix(ref, "env://")
	if varName == "" {
		return nil, errors.New("invalid env:// secret reference: variable name is empty")
	}
	val, ok := os.LookupEnv(varName)
	if !ok || val == "" {
		return nil, fmt.Errorf("environment variable %q is not set or empty", varName)
	}
	out := make([]byte, len(val))
	copy(out, val)
	return out, nil
}

func expandHomePath(p string) (string, error) {
	if strings.HasPrefix(p, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(p, `~\`)) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("failed to resolve home directory for path: %w", err)
		}
		return filepath.Join(home, p[2:]), nil
	}
	return p, nil
}

func resolveFileBytes(ref string) ([]byte, error) {
	p := strings.TrimPrefix(ref, "file://")
	if p == "" {
		return nil, errors.New("invalid file:// secret reference: path is empty")
	}
	if runtime.GOOS == "windows" && len(p) >= 3 && p[0] == '/' && p[2] == ':' {
		p = p[1:]
	}
	expanded, err := expandHomePath(p)
	if err != nil {
		return nil, err
	}
	return readBoundedSecretFile(expanded)
}

func readBoundedSecretFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("failed to stat secret file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("secret file %q is not a regular file", path)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open secret file %q: %w", path, err)
	}
	defer f.Close()

	fInfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed to stat open secret file %q: %w", path, err)
	}
	if !fInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("secret file %q is not a regular file", path)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxSecretFileBytes+1))
	if err != nil {
		ZeroBytes(raw)
		return nil, fmt.Errorf("failed to read secret file %q: %w", path, err)
	}
	defer ZeroBytes(raw)

	if len(raw) > maxSecretFileBytes {
		return nil, fmt.Errorf("secret file %q exceeds maximum allowed size of %d bytes", path, maxSecretFileBytes)
	}

	trimmed := bytes.TrimRight(raw, "\r\n")
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	return out, nil
}

// resolveLocalRefBytes resolves env://, file://, or plain literal values for Vault auth inputs.
// It rejects vault:// to avoid recursive authentication loops.
func resolveLocalRefBytes(ref string) ([]byte, error) {
	if ref == "" {
		return nil, nil
	}
	switch {
	case strings.HasPrefix(ref, "env://"):
		return resolveEnvBytes(ref)
	case strings.HasPrefix(ref, "file://"):
		return resolveFileBytes(ref)
	case strings.HasPrefix(ref, "vault://"):
		return nil, errors.New("vault auth credential cannot itself be a vault:// reference")
	default:
		out := make([]byte, len(ref))
		copy(out, ref)
		return out, nil
	}
}

func containsControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateVaultRelativePath(raw, kind string) (string, error) {
	if containsControlChars(raw) {
		return "", fmt.Errorf("invalid vault %s %q: contains control characters", kind, raw)
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("invalid vault %s: must not be empty", kind)
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(trimmed, "..") ||
		strings.Contains(lower, "%2e") ||
		strings.Contains(lower, "%2f") ||
		strings.Contains(lower, "%5c") ||
		strings.Contains(lower, "%00") ||
		strings.Contains(lower, "%23") ||
		strings.Contains(lower, "%3f") ||
		strings.ContainsAny(trimmed, "?#\\") ||
		strings.Contains(trimmed, "//") {
		return "", fmt.Errorf("invalid vault %s %q: contains disallowed path characters", kind, raw)
	}
	if unescaped, err := url.PathUnescape(trimmed); err == nil {
		if containsControlChars(unescaped) ||
			strings.Contains(unescaped, "..") ||
			strings.ContainsAny(unescaped, "?#\\") ||
			strings.Contains(unescaped, "//") {
			return "", fmt.Errorf("invalid vault %s %q: contains disallowed escaped path characters", kind, raw)
		}
	}

	clean := strings.Trim(trimmed, "/")
	if clean == "" {
		return "", fmt.Errorf("invalid vault %s: must not be empty", kind)
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("invalid vault %s %q: contains invalid path segment", kind, raw)
		}
	}
	return clean, nil
}

func validateVaultMount(mount, kind string) (string, error) {
	return validateVaultRelativePath(mount, kind)
}

func validateVaultSecretPath(rawPath string) (string, error) {
	clean, err := validateVaultRelativePath(rawPath, "secret path")
	if err != nil {
		return "", err
	}
	firstSeg := strings.ToLower(strings.SplitN(clean, "/", 2)[0])
	if firstSeg == "auth" || firstSeg == "sys" {
		return "", fmt.Errorf("vault:// path %q cannot access non-secret /v1/%s/ endpoints", clean, firstSeg)
	}
	return clean, nil
}

func (r *Resolver) resolveVaultBytes(ctx context.Context, ref string) ([]byte, error) {
	rest := strings.TrimPrefix(ref, "vault://")
	if containsControlChars(rest) {
		return nil, fmt.Errorf("invalid vault:// reference %q: contains control characters", ref)
	}
	rawPath, field, ok := strings.Cut(rest, "#")
	field = strings.TrimSpace(field)
	if !ok || strings.TrimSpace(rawPath) == "" || field == "" {
		return nil, fmt.Errorf("invalid vault:// reference %q (expected vault://<path>#<field>)", ref)
	}
	if strings.ContainsAny(field, "#?") {
		return nil, fmt.Errorf("invalid vault:// field in reference %q", ref)
	}
	cleanPath, err := validateVaultSecretPath(rawPath)
	if err != nil {
		return nil, err
	}

	addr, err := r.vaultAddr()
	if err != nil {
		return nil, err
	}

	token, method, gen, err := r.getToken(ctx, false, 0)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(token)

	val, statusCode, err := r.fetchVaultField(ctx, addr, cleanPath, field, token)
	if err == nil {
		return val, nil
	}

	// Retry once with a fresh token if a dynamic token or rotated token_file returned HTTP 403.
	if statusCode == http.StatusForbidden && r.canRetryOnForbidden(method) {
		ZeroBytes(token)
		token, _, _, authErr := r.getToken(ctx, true, gen)
		if authErr != nil {
			return nil, authErr
		}
		defer ZeroBytes(token)

		val, _, err = r.fetchVaultField(ctx, addr, cleanPath, field, token)
		if err == nil {
			return val, nil
		}
	}

	return nil, err
}

func (r *Resolver) fetchVaultField(ctx context.Context, addr, secretPath, field string, token []byte) ([]byte, int, error) {
	body, statusCode, err := r.vaultDo(ctx, http.MethodGet, addr+"/v1/"+secretPath, nil, token)
	if err != nil {
		return nil, statusCode, err
	}

	// Handle KV v2 shorthand (e.g. vault://secret/my/key#field -> /v1/secret/data/my/key).
	if statusCode == http.StatusNotFound && !hasKVv2DataSegment(secretPath) {
		if v2Path, ok := insertKVv2DataSegment(secretPath); ok {
			ZeroBytes(body)
			body, statusCode, err = r.vaultDo(ctx, http.MethodGet, addr+"/v1/"+v2Path, nil, token)
			if err != nil {
				return nil, statusCode, err
			}
		}
	}
	defer ZeroBytes(body)

	if statusCode < 200 || statusCode >= 300 {
		return nil, statusCode, formatVaultHTTPError("read "+secretPath, statusCode, body)
	}

	val, err := extractVaultField(body, secretPath, field)
	if err != nil {
		return nil, statusCode, err
	}
	return val, statusCode, nil
}

func hasKVv2DataSegment(p string) bool {
	parts := strings.Split(p, "/")
	for i := 1; i < len(parts); i++ {
		if parts[i] == "data" {
			return true
		}
	}
	return false
}

func insertKVv2DataSegment(p string) (string, bool) {
	mount, subpath, ok := strings.Cut(p, "/")
	if !ok || mount == "" || subpath == "" {
		return "", false
	}
	return mount + "/data/" + subpath, true
}

func extractVaultField(body []byte, secretPath, field string) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()

	var payload map[string]any
	if err := dec.Decode(&payload); err != nil {
		return nil, fmt.Errorf("vault secret %q: failed to decode JSON response", secretPath)
	}

	outer, ok := payload["data"].(map[string]any)
	if !ok || outer == nil {
		return nil, fmt.Errorf("vault secret %q: response contains no data object", secretPath)
	}

	// Detect KV v2 structure: {"data": {"data": {...}, "metadata": {...}}}
	// Require metadata to be a map so KV v1 secrets with a scalar "metadata" key work properly.
	metaMap, hasMetaMap := outer["metadata"].(map[string]any)
	innerData, hasInnerData := outer["data"].(map[string]any)
	_, hasDataKey := outer["data"]

	var fields map[string]any
	if hasMetaMap && metaMap != nil && hasInnerData && innerData != nil {
		fields = innerData
	} else if hasMetaMap && metaMap != nil && hasDataKey && outer["data"] == nil && len(outer) == 2 {
		return nil, fmt.Errorf("vault secret %q: KV v2 secret data is empty or deleted", secretPath)
	} else if _, directOK := outer[field]; directOK {
		fields = outer
	} else if hasInnerData && innerData != nil {
		fields = innerData
	} else {
		fields = outer
	}

	rawVal, exists := fields[field]
	if !exists || rawVal == nil {
		return nil, fmt.Errorf("vault secret %q: field %q not found", secretPath, field)
	}

	var s string
	switch v := rawVal.(type) {
	case string:
		s = v
	case json.Number:
		s = v.String()
	case bool:
		if v {
			s = "true"
		} else {
			s = "false"
		}
	default:
		return nil, fmt.Errorf("vault secret %q: field %q has unsupported non-scalar type", secretPath, field)
	}

	out := make([]byte, len(s))
	copy(out, s)
	return out, nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(strings.Trim(h, "[]"))
	return ip != nil && ip.IsLoopback()
}

func (r *Resolver) vaultAddr() (string, error) {
	addr := strings.TrimSpace(r.cfg.Addr)
	if addr == "" {
		addr = strings.TrimSpace(os.Getenv("VAULT_ADDR"))
	}
	addr = strings.TrimRight(addr, "/")
	if addr == "" {
		return "", errors.New("vault address is not configured (set vault.addr or VAULT_ADDR)")
	}
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("vault address %q is not a valid URL", addr)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return addr, nil
	case "http":
		if r.cfg.InsecureSkipVerify || isLoopbackHost(u.Hostname()) {
			return addr, nil
		}
		return "", fmt.Errorf("vault address %q must use https:// for non-loopback hosts (set insecure_skip_verify: true only for local testing)", addr)
	default:
		return "", fmt.Errorf("vault address %q must include https:// scheme", addr)
	}
}

func (r *Resolver) vaultNamespace() string {
	if ns := strings.TrimSpace(r.cfg.Namespace); ns != "" {
		return ns
	}
	return strings.TrimSpace(os.Getenv("VAULT_NAMESPACE"))
}

func (r *Resolver) getHTTPClient() (*http.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.httpClient != nil {
		return r.httpClient, nil
	}
	caBundle := strings.TrimSpace(r.cfg.CABundle)
	if caBundle == "" {
		caBundle = strings.TrimSpace(os.Getenv("VAULT_CACERT"))
	}
	client, err := buildVaultHTTPClient(caBundle, r.cfg.InsecureSkipVerify, r.cfg.FollowStandbyRedirects, r.cfg.Timeout)
	if err != nil {
		return nil, err
	}
	r.httpClient = client
	return client, nil
}

func canonicalOrigin(u *url.URL) (scheme, host, port string) {
	if u == nil {
		return "", "", ""
	}
	scheme = strings.ToLower(u.Scheme)
	host = strings.ToLower(u.Hostname())
	port = u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return scheme, host, port
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	s1, h1, p1 := canonicalOrigin(a)
	s2, h2, p2 := canonicalOrigin(b)
	return s1 == s2 && h1 == h2 && p1 == p2
}

func buildVaultHTTPClient(caBundle string, insecureSkipVerify, followStandbyRedirects bool, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 {
		timeout = defaultVaultTimeout
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify,
	}
	if strings.TrimSpace(caBundle) != "" {
		pemData, err := os.ReadFile(caBundle)
		if err != nil {
			return nil, fmt.Errorf("failed to read vault CA bundle %q: %w", caBundle, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("vault CA bundle %q contains no valid PEM certificates", caBundle)
		}
		tlsCfg.RootCAs = pool
	}
	transport := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     tlsCfg,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        10,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 0 || len(via) > maxVaultRedirects {
				return http.ErrUseLastResponse
			}
			prev := via[len(via)-1]
			targetScheme := strings.ToLower(req.URL.Scheme)
			if targetScheme != "https" && targetScheme != "http" {
				return http.ErrUseLastResponse
			}
			// Always block https -> http downgrade across every hop.
			for _, prior := range via {
				if strings.EqualFold(prior.URL.Scheme, "https") && targetScheme != "https" {
					return http.ErrUseLastResponse
				}
			}
			if sameOrigin(prev.URL, req.URL) {
				return nil
			}
			// Cross-origin redirect: blocked by default; opt-in allows HTTPS-only 307/308 for Vault HA standby.
			if !followStandbyRedirects {
				return http.ErrUseLastResponse
			}
			status := 0
			if req.Response != nil {
				status = req.Response.StatusCode
			}
			if targetScheme != "https" || (status != http.StatusTemporaryRedirect && status != http.StatusPermanentRedirect) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}, nil
}

func (r *Resolver) canRetryOnForbidden(method string) bool {
	if method == "approle" || method == "kubernetes" {
		return true
	}
	r.mu.Lock()
	reloadable := r.tokenReloadable
	r.mu.Unlock()
	return method == "token" && reloadable
}

func (r *Resolver) getToken(ctx context.Context, forceRefresh bool, failedGen uint64) ([]byte, string, uint64, error) {
	if !forceRefresh {
		r.mu.Lock()
		if len(r.token) > 0 && (r.tokenExpiry.IsZero() || time.Now().Before(r.tokenExpiry)) {
			cp := make([]byte, len(r.token))
			copy(cp, r.token)
			method := r.authMethod
			gen := r.tokenGen
			r.mu.Unlock()
			return cp, method, gen, nil
		}
		r.mu.Unlock()
	}

	r.loginMu.Lock()
	defer r.loginMu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, "", 0, err
	}

	r.mu.Lock()
	if len(r.token) > 0 && (r.tokenExpiry.IsZero() || time.Now().Before(r.tokenExpiry)) {
		if !forceRefresh || (failedGen != 0 && r.tokenGen != failedGen) {
			cp := make([]byte, len(r.token))
			copy(cp, r.token)
			method := r.authMethod
			gen := r.tokenGen
			r.mu.Unlock()
			return cp, method, gen, nil
		}
	}
	if forceRefresh {
		ZeroBytes(r.token)
		r.token = nil
		r.tokenExpiry = time.Time{}
	}
	r.mu.Unlock()

	addr, err := r.vaultAddr()
	if err != nil {
		return nil, "", 0, err
	}

	method, err := r.selectAuthMethod()
	if err != nil {
		return nil, "", 0, err
	}

	var tok []byte
	var lease time.Duration
	var reloadable bool
	switch method {
	case "approle":
		tok, lease, err = r.loginAppRole(ctx, addr)
		reloadable = true
	case "kubernetes":
		tok, lease, err = r.loginKubernetes(ctx, addr)
		reloadable = true
	case "token":
		tok, reloadable, err = r.resolveStaticToken()
	default:
		return nil, "", 0, fmt.Errorf("unsupported vault auth method %q", method)
	}
	if err != nil {
		return nil, "", 0, err
	}

	var expiry time.Time
	if lease > 0 {
		margin := lease / 10
		if margin > 30*time.Second {
			margin = 30 * time.Second
		}
		if margin < time.Second && lease > 2*time.Second {
			margin = time.Second
		}
		expiry = time.Now().Add(lease - margin)
	}

	r.mu.Lock()
	ZeroBytes(r.token)
	r.token = make([]byte, len(tok))
	copy(r.token, tok)
	r.tokenExpiry = expiry
	r.authMethod = method
	r.tokenReloadable = reloadable
	r.tokenGen++
	gen := r.tokenGen
	r.mu.Unlock()

	return tok, method, gen, nil
}

func (r *Resolver) selectAuthMethod() (string, error) {
	auth := strings.ToLower(strings.TrimSpace(r.cfg.Auth))
	if auth != "" && auth != "auto" {
		return auth, nil
	}

	// 1. Explicit config fields take priority.
	if strings.TrimSpace(r.cfg.Token) != "" {
		return "token", nil
	}
	if strings.TrimSpace(r.cfg.RoleID) != "" || strings.TrimSpace(r.cfg.SecretID) != "" {
		return "approle", nil
	}
	if strings.TrimSpace(r.cfg.K8sRole) != "" {
		return "kubernetes", nil
	}
	if strings.TrimSpace(r.cfg.TokenFile) != "" {
		return "token", nil
	}

	// 2. Environment variables.
	if hasEnv("PEEP_VAULT_ROLE_ID", "VAULT_ROLE_ID") && hasEnv("PEEP_VAULT_SECRET_ID", "VAULT_SECRET_ID") {
		return "approle", nil
	}
	if hasEnv("PEEP_VAULT_K8S_ROLE") {
		jwtPath := strings.TrimSpace(r.cfg.K8sJWTPath)
		if jwtPath == "" {
			jwtPath = defaultK8sJWTPath
		}
		if fileExists(jwtPath) {
			return "kubernetes", nil
		}
	}
	if hasEnv("VAULT_TOKEN") {
		return "token", nil
	}

	// 3. Default ~/.vault-token file if present.
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if fileExists(filepath.Join(home, ".vault-token")) {
			return "token", nil
		}
	}

	return "", errors.New("no vault authentication credentials configured (set token, approle role_id/secret_id, or kubernetes role)")
}

func (r *Resolver) resolveStaticToken() ([]byte, bool, error) {
	// 1. Explicit vault.token takes highest priority.
	if ref := strings.TrimSpace(r.cfg.Token); ref != "" {
		tok, err := resolveLocalRefBytes(ref)
		if err != nil {
			return nil, false, fmt.Errorf("vault token resolution failed: %w", err)
		}
		if len(tok) == 0 {
			return nil, false, errors.New("vault token is empty")
		}
		return tok, strings.HasPrefix(ref, "file://"), nil
	}

	// 2. Explicit vault.token_file takes precedence over ambient VAULT_TOKEN.
	if tokenFile := strings.TrimSpace(r.cfg.TokenFile); tokenFile != "" {
		expanded, err := expandHomePath(tokenFile)
		if err != nil {
			return nil, false, fmt.Errorf("vault token_file path expansion failed: %w", err)
		}
		tok, err := readBoundedSecretFile(expanded)
		if err != nil {
			return nil, false, fmt.Errorf("vault token_file read failed: %w", err)
		}
		if len(tok) == 0 {
			return nil, false, fmt.Errorf("vault token_file %q is empty", expanded)
		}
		return tok, true, nil
	}

	// 3. Ambient VAULT_TOKEN environment variable.
	if envTok := strings.TrimSpace(os.Getenv("VAULT_TOKEN")); envTok != "" {
		tok := make([]byte, len(envTok))
		copy(tok, envTok)
		return tok, false, nil
	}

	// 4. Fallback ~/.vault-token file.
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil, false, errors.New("vault token not found in config, token_file, VAULT_TOKEN, or ~/.vault-token")
	}
	defaultFile := filepath.Join(home, ".vault-token")
	tok, err := readBoundedSecretFile(defaultFile)
	if err != nil {
		return nil, false, fmt.Errorf("vault token not found in config or VAULT_TOKEN, and token file read failed: %w", err)
	}
	if len(tok) == 0 {
		return nil, false, fmt.Errorf("vault token file %q is empty", defaultFile)
	}
	return tok, true, nil
}

func (r *Resolver) loginAppRole(ctx context.Context, addr string) ([]byte, time.Duration, error) {
	roleRef := strings.TrimSpace(r.cfg.RoleID)
	if roleRef == "" {
		roleRef = firstEnv("PEEP_VAULT_ROLE_ID", "VAULT_ROLE_ID")
	}
	if roleRef == "" {
		return nil, 0, errors.New("vault approle role_id is required (set vault.role_id, PEEP_VAULT_ROLE_ID, or VAULT_ROLE_ID)")
	}

	secretRef := strings.TrimSpace(r.cfg.SecretID)
	if secretRef == "" {
		secretRef = firstEnv("PEEP_VAULT_SECRET_ID", "VAULT_SECRET_ID")
	}
	if secretRef == "" {
		return nil, 0, errors.New("vault approle secret_id is required (set vault.secret_id, PEEP_VAULT_SECRET_ID, or VAULT_SECRET_ID)")
	}

	roleID, err := resolveLocalRefBytes(roleRef)
	if err != nil {
		return nil, 0, fmt.Errorf("vault approle role_id resolution failed: %w", err)
	}
	defer ZeroBytes(roleID)

	secretID, err := resolveLocalRefBytes(secretRef)
	if err != nil {
		return nil, 0, fmt.Errorf("vault approle secret_id resolution failed: %w", err)
	}
	defer ZeroBytes(secretID)

	if len(roleID) == 0 || len(secretID) == 0 {
		return nil, 0, errors.New("vault approle role_id and secret_id must be non-empty")
	}

	mount := strings.TrimSpace(r.cfg.AppRoleMount)
	if mount == "" {
		mount = "approle"
	} else {
		var mountErr error
		mount, mountErr = validateVaultMount(mount, "approle_mount")
		if mountErr != nil {
			return nil, 0, mountErr
		}
	}

	payload, err := json.Marshal(struct {
		RoleID   string `json:"role_id"`
		SecretID string `json:"secret_id"`
	}{
		RoleID:   string(roleID),
		SecretID: string(secretID),
	})
	if err != nil {
		return nil, 0, errors.New("failed to encode vault approle login request")
	}
	defer ZeroBytes(payload)

	return r.doVaultLogin(ctx, addr+"/v1/auth/"+mount+"/login", payload, "approle")
}

func (r *Resolver) loginKubernetes(ctx context.Context, addr string) ([]byte, time.Duration, error) {
	role := strings.TrimSpace(r.cfg.K8sRole)
	if role == "" {
		role = strings.TrimSpace(os.Getenv("PEEP_VAULT_K8S_ROLE"))
	}
	if role == "" {
		return nil, 0, errors.New("vault kubernetes role is required (set vault.k8s_role or PEEP_VAULT_K8S_ROLE)")
	}

	jwtPath := strings.TrimSpace(r.cfg.K8sJWTPath)
	if jwtPath == "" {
		jwtPath = defaultK8sJWTPath
	}
	jwtBytes, err := readBoundedSecretFile(jwtPath)
	if err != nil {
		return nil, 0, fmt.Errorf("vault kubernetes JWT read failed: %w", err)
	}
	defer ZeroBytes(jwtBytes)
	if len(jwtBytes) == 0 {
		return nil, 0, fmt.Errorf("vault kubernetes JWT file %q is empty", jwtPath)
	}

	mount := strings.TrimSpace(r.cfg.K8sMount)
	if mount == "" {
		mount = "kubernetes"
	} else {
		var mountErr error
		mount, mountErr = validateVaultMount(mount, "k8s_mount")
		if mountErr != nil {
			return nil, 0, mountErr
		}
	}

	payload, err := json.Marshal(struct {
		Role string `json:"role"`
		JWT  string `json:"jwt"`
	}{
		Role: role,
		JWT:  string(jwtBytes),
	})
	if err != nil {
		return nil, 0, errors.New("failed to encode vault kubernetes login request")
	}
	defer ZeroBytes(payload)

	return r.doVaultLogin(ctx, addr+"/v1/auth/"+mount+"/login", payload, "kubernetes")
}

func (r *Resolver) doVaultLogin(ctx context.Context, loginURL string, payload []byte, method string) ([]byte, time.Duration, error) {
	body, statusCode, err := r.vaultDo(ctx, http.MethodPost, loginURL, payload, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("vault %s login failed: %w", method, err)
	}
	defer ZeroBytes(body)

	if statusCode < 200 || statusCode >= 300 {
		return nil, 0, formatVaultHTTPError(method+" login", statusCode, body)
	}

	var resp struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, 0, fmt.Errorf("vault %s login: invalid JSON response", method)
	}
	if resp.Auth.ClientToken == "" {
		return nil, 0, fmt.Errorf("vault %s login: response missing client_token", method)
	}

	tok := make([]byte, len(resp.Auth.ClientToken))
	copy(tok, resp.Auth.ClientToken)
	return tok, time.Duration(resp.Auth.LeaseDuration) * time.Second, nil
}

func (r *Resolver) vaultDo(ctx context.Context, method, targetURL string, reqBody, token []byte) ([]byte, int, error) {
	client, err := r.getHTTPClient()
	if err != nil {
		return nil, 0, err
	}

	var bodyReader io.Reader
	if len(reqBody) > 0 {
		bodyReader = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return nil, 0, fmt.Errorf("vault request build failed: %w", err)
	}
	if len(reqBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if len(token) > 0 {
		req.Header.Set("X-Vault-Token", string(token))
	}
	if ns := r.vaultNamespace(); ns != "" {
		req.Header.Set("X-Vault-Namespace", ns)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("vault HTTP request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, resp.StatusCode, r.formatVaultRedirectError(resp.Request.URL, resp.Header.Get("Location"), resp.StatusCode)
	}

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	if err != nil {
		ZeroBytes(respBody)
		return nil, resp.StatusCode, fmt.Errorf("vault response read failed: %w", err)
	}
	if len(respBody) > maxHTTPResponseBytes {
		ZeroBytes(respBody)
		return nil, resp.StatusCode, fmt.Errorf("vault response exceeded maximum allowed size of %d bytes", maxHTTPResponseBytes)
	}
	return respBody, resp.StatusCode, nil
}

func (r *Resolver) formatVaultRedirectError(reqURL *url.URL, location string, statusCode int) error {
	loc := strings.TrimSpace(location)
	if loc == "" {
		return fmt.Errorf("vault redirect blocked (HTTP %d): missing Location header", statusCode)
	}
	var locURL *url.URL
	var parseErr error
	if reqURL != nil {
		locURL, parseErr = reqURL.Parse(loc)
	} else {
		locURL, parseErr = url.Parse(loc)
	}
	if parseErr != nil || locURL == nil {
		return fmt.Errorf("vault redirect blocked (HTTP %d): invalid Location header", statusCode)
	}

	targetScheme := strings.ToLower(locURL.Scheme)
	if reqURL != nil && strings.EqualFold(reqURL.Scheme, "https") && targetScheme != "https" {
		return fmt.Errorf("vault blocked redirect downgrade from https to %s (HTTP %d)", targetScheme, statusCode)
	}
	if targetScheme != "https" && targetScheme != "http" {
		return fmt.Errorf("vault blocked redirect to unsupported scheme %q (HTTP %d)", targetScheme, statusCode)
	}
	if reqURL != nil && !sameOrigin(reqURL, locURL) {
		if !r.cfg.FollowStandbyRedirects {
			return fmt.Errorf("vault blocked cross-origin redirect (HTTP %d to %s://%s): cross-origin redirects are disabled by default; for Vault HA standby nodes, set follow_standby_redirects: true",
				statusCode, targetScheme, locURL.Host)
		}
		if targetScheme != "https" {
			return fmt.Errorf("vault blocked non-HTTPS standby redirect (HTTP %d to %s://%s): Vault HA standby redirects require https://",
				statusCode, targetScheme, locURL.Host)
		}
		if statusCode != http.StatusTemporaryRedirect && statusCode != http.StatusPermanentRedirect {
			return fmt.Errorf("vault blocked standby redirect (HTTP %d): only HTTP 307/308 redirects are permitted when follow_standby_redirects is true", statusCode)
		}
		return fmt.Errorf("vault redirect exceeded maximum limit of %d hops (HTTP %d)", maxVaultRedirects, statusCode)
	}
	return fmt.Errorf("vault redirect exceeded maximum limit of %d hops (HTTP %d)", maxVaultRedirects, statusCode)
}

func formatVaultHTTPError(action string, statusCode int, body []byte) error {
	var errResp struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &errResp) == nil && len(errResp.Errors) > 0 {
		msg := strings.Join(errResp.Errors, "; ")
		if len(msg) > 256 {
			msg = msg[:256]
		}
		return fmt.Errorf("vault %s failed (HTTP %d): %s", action, statusCode, msg)
	}
	return fmt.Errorf("vault %s failed (HTTP %d)", action, statusCode)
}

func hasEnv(names ...string) bool {
	for _, n := range names {
		if strings.TrimSpace(os.Getenv(n)) != "" {
			return true
		}
	}
	return false
}

func firstEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
