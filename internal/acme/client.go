package acme

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	xacme "golang.org/x/crypto/acme"
)

const (
	defaultUserAgent      = "peep-acme/1.0"
	maxDirectoryRespBytes = 256 * 1024
)

// CAPresets maps well-known ACME CA preset names to their RFC 8555 directory URLs.
var CAPresets = map[string]string{
	"letsencrypt":         "https://acme-v02.api.letsencrypt.org/directory",
	"letsencrypt-staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
	"staging":             "https://acme-staging-v02.api.letsencrypt.org/directory",
	"zerossl":             "https://acme.zerossl.com/v2/DV90",
	"google":              "https://dv.acme-v02.api.pki.goog/directory",
	"google-staging":      "https://dv.acme-v02.test-api.pki.goog/directory",
	"buypass":             "https://api.buypass.com/acme/directory",
}

// ResolveDirectoryURL returns the ACME directory URL from customDir (taking precedence)
// or preset name.
func ResolveDirectoryURL(preset, customDir string) (string, error) {
	if d := strings.TrimSpace(customDir); d != "" {
		return d, nil
	}
	p := strings.ToLower(strings.TrimSpace(preset))
	if p == "" {
		return "", fmt.Errorf("either ca.preset or ca.directory must be configured")
	}
	dir, ok := CAPresets[p]
	if !ok {
		return "", fmt.Errorf("unknown CA preset %q (valid: letsencrypt, letsencrypt-staging, staging, zerossl, google, google-staging, buypass)", preset)
	}
	return dir, nil
}

// ValidateDirectoryURL validates that an ACME directory URL is well-formed and uses HTTPS
// unless allowInsecure is explicitly enabled for local development/testing.
func ValidateDirectoryURL(rawURL string, allowInsecure bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid directory URL %q: %w", rawURL, err)
	}
	if u.Host == "" {
		return fmt.Errorf("directory URL %q is missing a host", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return nil
	case "http":
		if !allowInsecure {
			return fmt.Errorf("directory URL %q uses insecure http:// scheme (set allow_insecure_acme: true only for local testing)", rawURL)
		}
		return nil
	default:
		return fmt.Errorf("directory URL %q has unsupported scheme %q (expected https)", rawURL, u.Scheme)
	}
}

func isStagingPreset(preset string) bool {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "staging", "letsencrypt-staging", "google-staging":
		return true
	default:
		return false
	}
}

// BuildHTTPClient creates an *http.Client with sensible timeouts and an optional custom CA
// trust bundle appended to the system root pool (for Vault PKI ACME, Step-CA, Pebble, etc.).
func BuildHTTPClient(caBundlePath string, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if bundle := strings.TrimSpace(caBundlePath); bundle != "" {
		pool, err := loadCustomCAPool(bundle)
		if err != nil {
			return nil, fmt.Errorf("load CA bundle %q: %w", bundle, err)
		}
		tlsCfg.RootCAs = pool
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		TLSClientConfig:       tlsCfg,
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: secureCheckRedirect,
	}, nil
}

const maxHTTPRedirects = 5

func secureCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxHTTPRedirects {
		return fmt.Errorf("stopped after %d redirects", maxHTTPRedirects)
	}
	if len(via) == 0 {
		return nil
	}
	prev := via[len(via)-1]
	targetScheme := strings.ToLower(req.URL.Scheme)
	if targetScheme != "https" && targetScheme != "http" {
		return fmt.Errorf("blocked redirect to unsupported scheme %q", req.URL.Scheme)
	}
	if strings.EqualFold(prev.URL.Scheme, "https") && targetScheme != "https" {
		return fmt.Errorf("blocked insecure redirect downgrade from https to %s", req.URL.Scheme)
	}
	if !sameOrigin(prev.URL, req.URL) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			return fmt.Errorf("blocked cross-origin %s redirect from %s to %s", req.Method, prev.URL.Host, req.URL.Host)
		}
		stripCredentialHeaders(req.Header)
	}
	return nil
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	return strings.EqualFold(canonicalHostPort(a), canonicalHostPort(b))
}

func canonicalHostPort(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func stripCredentialHeaders(h http.Header) {
	for k := range h {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "proxy-authorization" || lk == "cookie" ||
			strings.Contains(lk, "token") || strings.Contains(lk, "auth") ||
			strings.Contains(lk, "secret") || strings.Contains(lk, "key") ||
			strings.Contains(lk, "pass") || strings.Contains(lk, "cred") ||
			strings.Contains(lk, "cookie") {
			h.Del(k)
		}
	}
}

func loadCustomCAPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}

	added := 0
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			return nil, fmt.Errorf("parse certificate in %q: %w", path, parseErr)
		}
		pool.AddCert(cert)
		added++
	}
	if added == 0 {
		// Fallback to single DER cert
		if cert, derErr := x509.ParseCertificate(data); derErr == nil {
			pool.AddCert(cert)
			added++
		}
	}
	if added == 0 {
		return nil, fmt.Errorf("no valid X.509 certificates found in %q", path)
	}
	return pool, nil
}

// Client wraps golang.org/x/crypto/acme.Client with CA presets, private CA trust bundles,
// EAB secret resolution, preferred chain selection, and directory diagnostics.
type Client struct {
	raw           *xacme.Client
	httpClient    *http.Client
	directoryURL  string
	caBundle      string
	allowInsecure bool
}

// NewClient constructs a configured ACME v2 client for cfg and accountKey.
func NewClient(cfg CAConfig, accountKey crypto.Signer) (*Client, error) {
	if accountKey == nil {
		return nil, fmt.Errorf("ACME account key must not be nil")
	}
	dirURL, err := ResolveDirectoryURL(cfg.Preset, cfg.Directory)
	if err != nil {
		return nil, err
	}
	if err := ValidateDirectoryURL(dirURL, cfg.AllowInsecureACME); err != nil {
		return nil, err
	}

	httpClient, err := BuildHTTPClient(cfg.CABundle, 45*time.Second)
	if err != nil {
		return nil, err
	}

	raw := &xacme.Client{
		Key:          accountKey,
		HTTPClient:   httpClient,
		DirectoryURL: dirURL,
		UserAgent:    defaultUserAgent,
	}

	return &Client{
		raw:           raw,
		httpClient:    httpClient,
		directoryURL:  dirURL,
		caBundle:      strings.TrimSpace(cfg.CABundle),
		allowInsecure: cfg.AllowInsecureACME,
	}, nil
}

// DirectoryURL returns the resolved ACME directory URL.
func (c *Client) DirectoryURL() string { return c.directoryURL }

// HTTPClient returns the underlying HTTP client configured with any custom CA bundle.
func (c *Client) HTTPClient() *http.Client { return c.httpClient }

// RawClient returns the underlying golang.org/x/crypto/acme.Client.
func (c *Client) RawClient() *xacme.Client { return c.raw }

// SetAccountKID sets the persisted ACME account URI (KID) on the underlying client.
func (c *Client) SetAccountKID(uri string) {
	if strings.TrimSpace(uri) != "" {
		c.raw.KID = xacme.KeyID(strings.TrimSpace(uri))
	}
}

// DirectoryInfo captures ACME directory discovery metadata for `peep acme test`.
type DirectoryInfo struct {
	DirectoryURL            string   `json:"directory_url"`
	NonceURL                string   `json:"nonce_url,omitempty"`
	AccountURL              string   `json:"account_url,omitempty"`
	OrderURL                string   `json:"order_url,omitempty"`
	RevokeURL               string   `json:"revoke_url,omitempty"`
	RenewalInfoURL          string   `json:"renewal_info_url,omitempty"`
	ARISupported            bool     `json:"ari_supported"`
	TermsOfService          string   `json:"terms_of_service,omitempty"`
	Website                 string   `json:"website,omitempty"`
	ExternalAccountRequired bool     `json:"external_account_required"`
	CAAIdentities           []string `json:"caa_identities,omitempty"`
	LatencyMs               int64    `json:"latency_ms"`
}

// CheckDirectory queries the ACME directory endpoint and returns capabilities including ARI support.
func (c *Client) CheckDirectory(ctx context.Context) (*DirectoryInfo, error) {
	start := time.Now()
	dir, err := c.raw.Discover(ctx)
	if err != nil {
		return nil, fmt.Errorf("ACME directory discovery failed for %s: %w", c.directoryURL, err)
	}
	ariURL, _ := fetchRenewalInfoURL(ctx, c.httpClient, c.directoryURL)
	if ariURL != "" && ValidateDirectoryURL(ariURL, c.allowInsecure) != nil {
		ariURL = ""
	}

	return &DirectoryInfo{
		DirectoryURL:            c.directoryURL,
		NonceURL:                dir.NonceURL,
		AccountURL:              dir.RegURL,
		OrderURL:                dir.OrderURL,
		RevokeURL:               dir.RevokeURL,
		RenewalInfoURL:          ariURL,
		ARISupported:            ariURL != "",
		TermsOfService:          dir.Terms,
		Website:                 dir.Website,
		ExternalAccountRequired: dir.ExternalAccountRequired,
		CAAIdentities:           dir.CAA,
		LatencyMs:               time.Since(start).Milliseconds(),
	}, nil
}

// AccountRecord stores non-secret ACME account metadata on disk (never EAB HMAC or private keys).
type AccountRecord struct {
	URI          string    `json:"uri"`
	Email        string    `json:"email,omitempty"`
	DirectoryURL string    `json:"directory_url"`
	Status       string    `json:"status,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

// Register ensures the client's account key is registered with the ACME CA, handling
// existing accounts cleanly and resolving External Account Binding (EAB) credentials if configured.
func (c *Client) Register(ctx context.Context, cfg CAConfig, resolver SecretResolver, existingURI string) (*AccountRecord, error) {
	if existingURI != "" {
		c.raw.KID = xacme.KeyID(existingURI)
		acct, err := c.raw.GetReg(ctx, existingURI)
		if err == nil && acct != nil && acct.URI != "" {
			c.raw.KID = xacme.KeyID(acct.URI)
			return &AccountRecord{
				URI:          acct.URI,
				Email:        cfg.Email,
				DirectoryURL: c.directoryURL,
				Status:       acct.Status,
				CreatedAt:    time.Now().UTC(),
			}, nil
		}
		if !errors.Is(err, xacme.ErrNoAccount) && err != nil {
			// Fall through to Register attempt if lookup failed due to stale KID
			c.raw.KID = ""
		}
	}

	acctReq := &xacme.Account{}
	if email := strings.TrimSpace(cfg.Email); email != "" {
		if !strings.HasPrefix(strings.ToLower(email), "mailto:") {
			email = "mailto:" + email
		}
		acctReq.Contact = []string{email}
	}

	var eabKeyBytes []byte
	defer func() {
		zeroSecretBytes(eabKeyBytes)
	}()

	if cfg.EABKID != "" || cfg.EABHMAC != "" {
		if cfg.EABKID == "" || cfg.EABHMAC == "" {
			return nil, fmt.Errorf("both eab_kid and eab_hmac are required for External Account Binding")
		}
		res := EnsureResolver(resolver)
		kid, err := res.Resolve(ctx, cfg.EABKID)
		if err != nil {
			return nil, fmt.Errorf("resolve eab_kid: %w", err)
		}
		hmacRaw, err := res.Resolve(ctx, cfg.EABHMAC)
		if err != nil {
			return nil, fmt.Errorf("resolve eab_hmac: %w", err)
		}
		decoded, err := decodeBase64Flexible(hmacRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid eab_hmac encoding (expected base64url or base64)")
		}
		eabKeyBytes = decoded
		acctReq.ExternalAccountBinding = &xacme.ExternalAccountBinding{
			KID: strings.TrimSpace(kid),
			Key: eabKeyBytes,
		}
	}

	acct, err := c.raw.Register(ctx, acctReq, xacme.AcceptTOS)
	if errors.Is(err, xacme.ErrAccountAlreadyExists) {
		acct, err = c.raw.GetReg(ctx, "")
		if err != nil {
			return nil, fmt.Errorf("retrieve existing ACME account: %w", err)
		}
	} else if err != nil {
		return nil, fmt.Errorf("ACME account registration failed: %w", err)
	}

	if acct.URI != "" {
		c.raw.KID = xacme.KeyID(acct.URI)
	}
	return &AccountRecord{
		URI:          acct.URI,
		Email:        cfg.Email,
		DirectoryURL: c.directoryURL,
		Status:       acct.Status,
		CreatedAt:    time.Now().UTC(),
	}, nil
}

// ChallengeSolver fulfills a single ACME authorization challenge and returns a cleanup callback.
type ChallengeSolver interface {
	ChallengeType() string
	Solve(ctx context.Context, client *xacme.Client, authz *xacme.Authorization, chal *xacme.Challenge) (cleanup func(), err error)
}

// IssueRequest holds the inputs to OrderAndIssue.
type IssueRequest struct {
	Domains        []string
	CSR            []byte
	Solver         ChallengeSolver
	PreferredChain string
}

// IssuedBundle contains the parsed certificates and raw DER blocks issued by the ACME CA.
type IssuedBundle struct {
	Certs    []*x509.Certificate
	DER      [][]byte
	CertURL  string
	OrderURI string
}

// OrderAndIssue executes the RFC 8555 order lifecycle: create order, solve pending
// authorizations, finalize CSR, download certificate chain, and optionally select an
// alternate preferred issuer chain.
func (c *Client) OrderAndIssue(ctx context.Context, req IssueRequest) (*IssuedBundle, error) {
	if len(req.Domains) == 0 {
		return nil, fmt.Errorf("cannot create ACME order without domains")
	}
	if len(req.CSR) == 0 {
		return nil, fmt.Errorf("cannot finalize ACME order without CSR")
	}
	if req.Solver == nil {
		return nil, fmt.Errorf("cannot fulfill ACME order without challenge solver")
	}

	ids := make([]xacme.AuthzID, 0, len(req.Domains))
	for _, d := range req.Domains {
		clean := strings.TrimSpace(d)
		if net.ParseIP(clean) != nil {
			ids = append(ids, xacme.AuthzID{Type: "ip", Value: clean})
		} else {
			ids = append(ids, xacme.AuthzID{Type: "dns", Value: strings.TrimSuffix(clean, ".")})
		}
	}

	order, err := c.raw.AuthorizeOrder(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("create ACME order: %w", err)
	}

	for _, authzURL := range order.AuthzURLs {
		if err := c.fulfillAuthorization(ctx, authzURL, req.Solver); err != nil {
			return nil, err
		}
	}

	order, err = c.raw.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, fmt.Errorf("wait for ACME order readiness: %w", err)
	}

	derChain, certURL, err := c.raw.CreateOrderCert(ctx, order.FinalizeURL, req.CSR, true)
	if err != nil {
		return nil, fmt.Errorf("finalize ACME order and download certificate: %w", err)
	}

	if pref := strings.TrimSpace(req.PreferredChain); pref != "" && certURL != "" {
		selected, selErr := c.SelectPreferredChain(ctx, certURL, derChain, pref)
		if selErr == nil && len(selected) > 0 {
			derChain = selected
		}
	}

	certs, err := parseDERChain(derChain)
	if err != nil {
		return nil, fmt.Errorf("parse issued ACME certificate chain: %w", err)
	}

	return &IssuedBundle{
		Certs:    certs,
		DER:      derChain,
		CertURL:  certURL,
		OrderURI: order.URI,
	}, nil
}

func (c *Client) fulfillAuthorization(ctx context.Context, authzURL string, solver ChallengeSolver) error {
	authz, err := c.raw.GetAuthorization(ctx, authzURL)
	if err != nil {
		return fmt.Errorf("fetch ACME authorization %s: %w", authzURL, err)
	}
	if authz.Status == xacme.StatusValid {
		return nil
	}
	if authz.Status != xacme.StatusPending {
		return fmt.Errorf("ACME authorization for %s is in unexpected status %q", authz.Identifier.Value, authz.Status)
	}

	wantType := solver.ChallengeType()
	var selected *xacme.Challenge
	for _, ch := range authz.Challenges {
		if ch != nil && ch.Type == wantType {
			selected = ch
			break
		}
	}
	if selected == nil {
		avail := make([]string, 0, len(authz.Challenges))
		for _, ch := range authz.Challenges {
			if ch != nil {
				avail = append(avail, ch.Type)
			}
		}
		return fmt.Errorf("CA did not offer %q challenge for %s (offered: %s)", wantType, authz.Identifier.Value, strings.Join(avail, ", "))
	}

	if err := ValidateChallengeToken(selected.Token); err != nil {
		return fmt.Errorf("rejected invalid ACME challenge token for %s: %w", authz.Identifier.Value, err)
	}

	cleanup, err := solver.Solve(ctx, c.raw, authz, selected)
	if err != nil {
		return fmt.Errorf("prepare %s challenge for %s: %w", wantType, authz.Identifier.Value, err)
	}
	var once sync.Once
	runCleanup := func() {
		if cleanup != nil {
			once.Do(cleanup)
		}
	}
	defer runCleanup()

	if _, err := c.raw.Accept(ctx, selected); err != nil {
		return fmt.Errorf("accept %s challenge for %s: %w", wantType, authz.Identifier.Value, err)
	}
	if _, err := c.raw.WaitAuthorization(ctx, authzURL); err != nil {
		return fmt.Errorf("ACME %s validation failed for %s: %w", wantType, authz.Identifier.Value, err)
	}

	runCleanup()
	return nil
}

// SelectPreferredChain inspects defaultDER and any RFC 8555 alternate certificate chains
// advertised via Link: rel="alternate" headers, returning the chain whose top issuer or
// intermediate CN matches preferredIssuerCN. Falls back to defaultDER if no alternate matches.
func (c *Client) SelectPreferredChain(ctx context.Context, certURL string, defaultDER [][]byte, preferredIssuerCN string) ([][]byte, error) {
	want := strings.TrimSpace(preferredIssuerCN)
	if want == "" {
		return defaultDER, nil
	}
	if chainMatchesPreferredIssuer(defaultDER, want) {
		return defaultDER, nil
	}

	alts, err := c.raw.ListCertAlternates(ctx, certURL)
	if err != nil {
		return defaultDER, fmt.Errorf("list alternate chains: %w", err)
	}
	for _, altURL := range alts {
		altDER, fetchErr := c.raw.FetchCert(ctx, altURL, true)
		if fetchErr != nil {
			continue
		}
		if chainMatchesPreferredIssuer(altDER, want) {
			return altDER, nil
		}
	}
	return defaultDER, nil
}

func chainMatchesPreferredIssuer(derChain [][]byte, want string) bool {
	certs, err := parseDERChain(derChain)
	if err != nil || len(certs) == 0 {
		return false
	}
	top := certs[len(certs)-1]
	if strings.EqualFold(strings.TrimSpace(top.Issuer.CommonName), want) ||
		strings.EqualFold(strings.TrimSpace(top.Subject.CommonName), want) {
		return true
	}
	for _, cert := range certs[1:] {
		if strings.EqualFold(strings.TrimSpace(cert.Subject.CommonName), want) ||
			strings.EqualFold(strings.TrimSpace(cert.Issuer.CommonName), want) {
			return true
		}
	}
	return false
}

// Revoke revokes the certificate (DER bytes) at the ACME CA. If certKey is nil, the client's
// ACME account key signs the revocation request.
func (c *Client) Revoke(ctx context.Context, certDER []byte, certKey crypto.Signer, reason xacme.CRLReasonCode) error {
	if len(certDER) == 0 {
		return fmt.Errorf("cannot revoke empty certificate")
	}
	if err := c.raw.RevokeCert(ctx, certKey, certDER, reason); err != nil {
		return fmt.Errorf("ACME certificate revocation failed: %w", err)
	}
	return nil
}

func parseDERChain(derChain [][]byte) ([]*x509.Certificate, error) {
	if len(derChain) == 0 {
		return nil, fmt.Errorf("empty certificate chain")
	}
	certs := make([]*x509.Certificate, 0, len(derChain))
	for i, der := range derChain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("certificate #%d: %w", i, err)
		}
		certs = append(certs, c)
	}
	return certs, nil
}

func decodeBase64Flexible(s string) ([]byte, error) {
	clean := strings.TrimSpace(s)
	if clean == "" {
		return nil, fmt.Errorf("empty value")
	}
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	for _, enc := range encodings {
		if b, err := enc.DecodeString(clean); err == nil && len(b) > 0 {
			return b, nil
		}
	}
	return nil, fmt.Errorf("unable to decode base64/base64url value")
}

func zeroSecretBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

func fetchRenewalInfoURL(ctx context.Context, httpClient *http.Client, directoryURL string) (string, error) {
	if httpClient == nil {
		var err error
		httpClient, err = BuildHTTPClient("", 15*time.Second)
		if err != nil {
			return "", err
		}
		defer httpClient.CloseIdleConnections()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, directoryURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", defaultUserAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("directory HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDirectoryRespBytes))
	if err != nil {
		return "", err
	}
	var payload struct {
		RenewalInfo string `json:"renewalInfo"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &payload); err != nil {
		return "", err
	}
	return strings.TrimSpace(payload.RenewalInfo), nil
}
