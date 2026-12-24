package dns

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/thexsa/peep/internal/acme/secrets"
)

const (
	defaultGCloudDNSBaseURL  = "https://dns.googleapis.com/dns/v1"
	defaultGCloudTokenURL    = "https://oauth2.googleapis.com/token"
	gcloudDNSScope           = "https://www.googleapis.com/auth/ndev.clouddns.readwrite"
	maxServiceAccountBytes   = 64 * 1024
	maxGCloudPages           = 50
	maxGCloudConflictRetries = 4
)

// GCloudProvider manages DNS-01 TXT records via the Google Cloud DNS REST API
// using pure-Go RS256 Service Account JWT -> OAuth2 bearer token exchange.
type GCloudProvider struct {
	cfg        ProviderConfig
	resolver   *secrets.Resolver
	httpClient *http.Client
	baseURL    string
	ttl        int

	tokenMu sync.Mutex
	rmwMu   sync.Mutex

	mu          sync.Mutex
	accessToken []byte
	tokenExpiry time.Time
	tokenGen    uint64
	projectID   string
}

func newGCloudProvider(cfg ProviderConfig, resolver *secrets.Resolver) (*GCloudProvider, error) {
	client, err := newHTTPClient(cfg.CABundle, cfg.InsecureSkipVerify, defaultHTTPTimeout)
	if err != nil {
		return nil, err
	}
	return &GCloudProvider{
		cfg:        cfg,
		resolver:   resolver,
		httpClient: client,
		baseURL:    defaultGCloudDNSBaseURL,
		ttl:        effectiveTTL(cfg.TTL),
	}, nil
}

func (p *GCloudProvider) Name() string { return "gcloud" }

// Close zeroes any cached OAuth2 access token and closes idle HTTP connections.
func (p *GCloudProvider) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	secrets.ZeroBytes(p.accessToken)
	p.accessToken = nil
	p.tokenExpiry = time.Time{}
	client := p.httpClient
	p.mu.Unlock()
	if client != nil {
		client.CloseIdleConnections()
	}
}

type gcpServiceAccount struct {
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	ProjectID   string `json:"project_id"`
	TokenURI    string `json:"token_uri"`
}

func validateGCloudTokenURI(rawURI string) error {
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return errors.New("gcloud service account token_uri is invalid")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackHostname(u.Hostname()) {
			return nil
		}
		return errors.New("gcloud service account token_uri must use https:// for non-loopback hosts")
	default:
		return errors.New("gcloud service account token_uri must use https://")
	}
}

func readServiceAccountFile(path string) ([]byte, error) {
	p := strings.TrimSpace(path)
	if strings.HasPrefix(p, "~/") || (runtime.GOOS == "windows" && strings.HasPrefix(p, `~\`)) {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, errors.New("failed to resolve home directory")
		}
		p = filepath.Join(home, p[2:])
	}

	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("path is not a regular file")
	}

	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fInfo.Mode().IsRegular() {
		return nil, errors.New("path is not a regular file")
	}

	fileBytes, err := io.ReadAll(io.LimitReader(f, maxServiceAccountBytes+1))
	if err != nil {
		secrets.ZeroBytes(fileBytes)
		return nil, err
	}
	if len(fileBytes) > maxServiceAccountBytes {
		secrets.ZeroBytes(fileBytes)
		return nil, fmt.Errorf("file exceeds %d bytes", maxServiceAccountBytes)
	}
	return fileBytes, nil
}

func looksLikeExplicitFilePath(s string) bool {
	if len(s) == 0 || len(s) > 4096 || strings.ContainsAny(s, "\r\n\x00") || strings.Contains(s, "-----BEGIN") {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "~/") {
		return true
	}
	if len(s) >= 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' && (s[2] == '\\' || s[2] == '/') {
		return true
	}
	return strings.HasSuffix(strings.ToLower(s), ".json")
}

func sanitizeFileError(err error) string {
	if err == nil {
		return ""
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Err != nil {
		return pathErr.Err.Error()
	}
	return err.Error()
}

func (p *GCloudProvider) loadServiceAccount(ctx context.Context) (*gcpServiceAccount, error) {
	var jsonBytes []byte
	cfgVal := strings.TrimSpace(p.cfg.GCPServiceAccountJSON)

	switch {
	case cfgVal != "":
		if secrets.IsReference(cfgVal) {
			// Resolved secret bytes from vault://, env://, or file:// are strictly JSON, never re-opened as a path.
			raw, err := p.resolver.ResolveBytes(ctx, cfgVal)
			if err != nil {
				return nil, fmt.Errorf("gcloud service account resolution failed: %w", err)
			}
			defer secrets.ZeroBytes(raw)
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) == 0 || trimmed[0] != '{' {
				return nil, errors.New("gcloud service account secret is not valid JSON (use file:// or GOOGLE_APPLICATION_CREDENTIALS for file paths)")
			}
			jsonBytes = trimmed
		} else if cfgVal[0] == '{' {
			raw := []byte(cfgVal)
			defer secrets.ZeroBytes(raw)
			jsonBytes = raw
		} else if looksLikeExplicitFilePath(cfgVal) {
			fileBytes, err := readServiceAccountFile(cfgVal)
			if err != nil {
				// Never interpolate cfgVal or os.PathError.Path in case a secret resembled a path.
				return nil, fmt.Errorf("gcloud failed to read configured service account file: %s", sanitizeFileError(err))
			}
			defer secrets.ZeroBytes(fileBytes)
			jsonBytes = bytes.TrimSpace(fileBytes)
		} else {
			return nil, errors.New("gcloud service account config is neither valid JSON nor an explicit service account file path")
		}

	case strings.TrimSpace(os.Getenv("PEEP_DNS_GCP_SA_JSON")) != "":
		raw := []byte(strings.TrimSpace(os.Getenv("PEEP_DNS_GCP_SA_JSON")))
		defer secrets.ZeroBytes(raw)
		if len(raw) == 0 || raw[0] != '{' {
			return nil, errors.New("gcloud PEEP_DNS_GCP_SA_JSON must contain a valid JSON object")
		}
		jsonBytes = raw

	case strings.TrimSpace(os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")) != "":
		credPath := strings.TrimSpace(os.Getenv("GOOGLE_APPLICATION_CREDENTIALS"))
		fileBytes, err := readServiceAccountFile(credPath)
		if err != nil {
			return nil, fmt.Errorf("gcloud failed to read GOOGLE_APPLICATION_CREDENTIALS file: %s", sanitizeFileError(err))
		}
		defer secrets.ZeroBytes(fileBytes)
		jsonBytes = bytes.TrimSpace(fileBytes)

	default:
		return nil, errors.New("gcloud provider requires gcp_service_account_json (or PEEP_DNS_GCP_SA_JSON / GOOGLE_APPLICATION_CREDENTIALS)")
	}

	if len(jsonBytes) == 0 || jsonBytes[0] != '{' {
		return nil, errors.New("gcloud service account JSON is invalid")
	}

	var sa gcpServiceAccount
	if err := json.Unmarshal(jsonBytes, &sa); err != nil {
		return nil, errors.New("gcloud service account JSON is invalid")
	}
	if strings.TrimSpace(sa.ClientEmail) == "" || strings.TrimSpace(sa.PrivateKey) == "" {
		return nil, errors.New("gcloud service account JSON missing client_email or private_key")
	}
	if strings.TrimSpace(sa.TokenURI) == "" {
		sa.TokenURI = defaultGCloudTokenURL
	}
	if err := validateGCloudTokenURI(sa.TokenURI); err != nil {
		return nil, err
	}
	return &sa, nil
}

func parseRSAPrivateKeyPEM(pemStr string) (*rsa.PrivateKey, error) {
	pemBytes := []byte(pemStr)
	defer secrets.ZeroBytes(pemBytes)

	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("gcloud service account private_key is not valid PEM")
	}
	defer secrets.ZeroBytes(block.Bytes)

	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("gcloud service account private_key is not an RSA key")
		}
		return rsaKey, nil
	}
	if rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return rsaKey, nil
	}
	return nil, errors.New("gcloud failed to parse service account RSA private key")
}

func signGCPServiceAccountJWT(sa *gcpServiceAccount, now time.Time) (string, error) {
	rsaKey, err := parseRSAPrivateKeyPEM(sa.PrivateKey)
	if err != nil {
		return "", err
	}

	headerJSON, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}{Alg: "RS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}

	iat := now.UTC().Unix()
	claimsJSON, err := json.Marshal(struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
		Iat   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
	}{
		Iss:   sa.ClientEmail,
		Scope: gcloudDNSScope,
		Aud:   sa.TokenURI,
		Iat:   iat,
		Exp:   iat + 3600,
	})
	if err != nil {
		return "", err
	}

	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(headerJSON) + "." + enc.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))

	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("gcloud JWT RS256 signing failed: %w", err)
	}
	return signingInput + "." + enc.EncodeToString(sig), nil
}

func (p *GCloudProvider) getAccessTokenAndProject(ctx context.Context, forceRefresh bool, failedGen uint64) ([]byte, string, uint64, error) {
	if !forceRefresh {
		p.mu.Lock()
		if len(p.accessToken) > 0 && time.Now().Before(p.tokenExpiry) && p.projectID != "" {
			tok := make([]byte, len(p.accessToken))
			copy(tok, p.accessToken)
			proj := p.projectID
			gen := p.tokenGen
			p.mu.Unlock()
			return tok, proj, gen, nil
		}
		p.mu.Unlock()
	}

	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()

	if err := ctx.Err(); err != nil {
		return nil, "", 0, err
	}

	p.mu.Lock()
	if len(p.accessToken) > 0 && time.Now().Before(p.tokenExpiry) && p.projectID != "" {
		if !forceRefresh || (failedGen != 0 && p.tokenGen != failedGen) {
			tok := make([]byte, len(p.accessToken))
			copy(tok, p.accessToken)
			proj := p.projectID
			gen := p.tokenGen
			p.mu.Unlock()
			return tok, proj, gen, nil
		}
	}
	if forceRefresh {
		secrets.ZeroBytes(p.accessToken)
		p.accessToken = nil
		p.tokenExpiry = time.Time{}
	}
	p.mu.Unlock()

	sa, err := p.loadServiceAccount(ctx)
	if err != nil {
		return nil, "", 0, err
	}

	project := strings.TrimSpace(p.cfg.GCPProject)
	if project == "" {
		project = strings.TrimSpace(sa.ProjectID)
	}
	if project == "" {
		project = strings.TrimSpace(os.Getenv("PEEP_DNS_GCP_PROJECT"))
	}
	if project == "" {
		project = strings.TrimSpace(os.Getenv("GCP_PROJECT"))
	}
	if project == "" {
		return nil, "", 0, errors.New("gcloud provider requires gcp_project (or project_id in service account JSON)")
	}

	assertion, err := signGCPServiceAccountJWT(sa, time.Now().UTC())
	if err != nil {
		return nil, "", 0, err
	}

	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", assertion)
	formBody := []byte(form.Encode())
	defer secrets.ZeroBytes(formBody)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sa.TokenURI, bytes.NewReader(formBody))
	if err != nil {
		return nil, "", 0, fmt.Errorf("gcloud OAuth2 token request creation failed: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, "", 0, fmt.Errorf("gcloud OAuth2 token exchange failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := readCappedResponse(resp.Body)
	if err != nil {
		return nil, "", 0, fmt.Errorf("gcloud OAuth2 token response read failed: %w", err)
	}
	defer secrets.ZeroBytes(body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", 0, fmt.Errorf("gcloud OAuth2 token exchange failed (HTTP %d)", resp.StatusCode)
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil || tokenResp.AccessToken == "" {
		return nil, "", 0, errors.New("gcloud OAuth2 token response missing access_token")
	}

	expiresIn := tokenResp.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	margin := 60
	if expiresIn <= 120 {
		margin = expiresIn / 5
	}
	expiry := time.Now().Add(time.Duration(expiresIn-margin) * time.Second)

	tok := []byte(tokenResp.AccessToken)

	p.mu.Lock()
	secrets.ZeroBytes(p.accessToken)
	p.accessToken = make([]byte, len(tok))
	copy(p.accessToken, tok)
	p.tokenExpiry = expiry
	p.projectID = project
	p.tokenGen++
	gen := p.tokenGen
	p.mu.Unlock()

	return tok, project, gen, nil
}

func (p *GCloudProvider) doGCPWithToken(ctx context.Context, method, path, project string, reqBody, tok []byte) ([]byte, int, error) {
	fullPath := strings.ReplaceAll(path, "{project}", url.PathEscape(project))
	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+fullPath, bytes.NewReader(reqBody))
	if err != nil {
		return nil, 0, fmt.Errorf("gcloud request creation failed: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+string(tok))
	req.Header.Set("Accept", "application/json")
	if len(reqBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("gcloud DNS API %s request failed: %w", method, err)
	}
	defer resp.Body.Close()

	body, err := readCappedResponse(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("gcloud response read failed: %w", err)
	}
	return body, resp.StatusCode, nil
}

func (p *GCloudProvider) doGCP(ctx context.Context, method, path string, payload any) ([]byte, int, string, error) {
	tok, project, gen, err := p.getAccessTokenAndProject(ctx, false, 0)
	if err != nil {
		return nil, 0, "", err
	}

	var reqBody []byte
	if payload != nil {
		reqBody, err = json.Marshal(payload)
		if err != nil {
			secrets.ZeroBytes(tok)
			return nil, 0, project, fmt.Errorf("gcloud request marshal failed: %w", err)
		}
	}

	body, status, err := p.doGCPWithToken(ctx, method, path, project, reqBody, tok)
	secrets.ZeroBytes(tok)
	if err == nil && status == http.StatusUnauthorized {
		tok2, project2, _, refreshErr := p.getAccessTokenAndProject(ctx, true, gen)
		if refreshErr != nil {
			return nil, status, project, refreshErr
		}
		defer secrets.ZeroBytes(tok2)
		body, status, err = p.doGCPWithToken(ctx, method, path, project2, reqBody, tok2)
		project = project2
	}
	return body, status, project, err
}

func formatGCloudError(action string, statusCode int, body []byte) error {
	var errResp struct {
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &errResp) == nil && errResp.Error.Message != "" {
		msg := errResp.Error.Message
		if len(msg) > 256 {
			msg = msg[:256]
		}
		return fmt.Errorf("gcloud %s failed (HTTP %d): %s", action, statusCode, msg)
	}
	return fmt.Errorf("gcloud %s failed (HTTP %d)", action, statusCode)
}

type gcloudManagedZone struct {
	Name    string `json:"name"`
	DNSName string `json:"dnsName"`
}

func (p *GCloudProvider) listManagedZones(ctx context.Context, dnsNameFilter string) ([]gcloudManagedZone, error) {
	var all []gcloudManagedZone
	pageToken := ""

	for page := 0; page < maxGCloudPages; page++ {
		q := url.Values{}
		if dnsNameFilter != "" {
			q.Set("dnsName", dnsNameFilter)
		}
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		path := "/projects/{project}/managedZones"
		if encoded := q.Encode(); encoded != "" {
			path += "?" + encoded
		}

		body, status, _, err := p.doGCP(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		if status < 200 || status >= 300 {
			return nil, formatGCloudError("list managed zones", status, body)
		}

		var resp struct {
			ManagedZones  []gcloudManagedZone `json:"managedZones"`
			NextPageToken string              `json:"nextPageToken"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, fmt.Errorf("gcloud list managed zones: invalid JSON response: %w", err)
		}
		all = append(all, resp.ManagedZones...)
		if resp.NextPageToken == "" || resp.NextPageToken == pageToken {
			break
		}
		pageToken = resp.NextPageToken
	}

	return all, nil
}

func (p *GCloudProvider) findManagedZone(ctx context.Context, fqdn string) (string, error) {
	if cfgZone := strings.TrimSpace(p.cfg.Zone); cfgZone != "" {
		cfgFQDN := CanonicalFQDN(cfgZone)
		if strings.Contains(cfgZone, ".") {
			zones, err := p.listManagedZones(ctx, cfgFQDN)
			if err != nil {
				return "", err
			}
			for _, z := range zones {
				if z.Name == cfgZone || CanonicalFQDN(z.DNSName) == cfgFQDN {
					return z.Name, nil
				}
			}
		}
		zones, err := p.listManagedZones(ctx, "")
		if err != nil {
			return "", err
		}
		for _, z := range zones {
			if z.Name == cfgZone || CanonicalFQDN(z.DNSName) == cfgFQDN {
				return z.Name, nil
			}
		}
		return "", fmt.Errorf("gcloud: managed zone %q not found", cfgZone)
	}

	canonFQDN := CanonicalFQDN(fqdn)
	bestName := ""
	bestLen := -1
	for _, candidate := range zoneCandidates("", fqdn) {
		candFQDN := CanonicalFQDN(candidate)
		zones, err := p.listManagedZones(ctx, candFQDN)
		if err != nil {
			return "", err
		}
		for _, z := range zones {
			zDNS := CanonicalFQDN(z.DNSName)
			if zDNS == candFQDN && z.Name != "" {
				return z.Name, nil
			}
			if isAncestorOrEqual(zDNS, canonFQDN) && len(zDNS) > bestLen {
				bestLen = len(zDNS)
				bestName = z.Name
			}
		}
	}
	if bestName == "" {
		return "", fmt.Errorf("gcloud: no managed zone found matching %s", fqdn)
	}
	return bestName, nil
}

type gcloudRRSet struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	RRDatas []string `json:"rrdatas"`
}

type gcloudChange struct {
	Additions []gcloudRRSet `json:"additions,omitempty"`
	Deletions []gcloudRRSet `json:"deletions,omitempty"`
}

func (p *GCloudProvider) getExistingTXT(ctx context.Context, zoneName, canonFQDN string) (*gcloudRRSet, error) {
	path := fmt.Sprintf("/projects/{project}/managedZones/%s/rrsets/%s/TXT",
		url.PathEscape(zoneName), url.PathEscape(canonFQDN))
	body, status, _, err := p.doGCP(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		return nil, nil
	}
	if status < 200 || status >= 300 {
		return nil, formatGCloudError("get TXT rrset", status, body)
	}
	var rr gcloudRRSet
	if err := json.Unmarshal(body, &rr); err != nil {
		return nil, fmt.Errorf("gcloud get TXT rrset: invalid JSON response: %w", err)
	}
	return &rr, nil
}

func (p *GCloudProvider) CheckConfig(ctx context.Context) error {
	body, status, _, err := p.doGCP(ctx, http.MethodGet, "/projects/{project}/managedZones?maxResults=1", nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatGCloudError("connectivity check", status, body)
	}
	return nil
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (p *GCloudProvider) Present(ctx context.Context, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}
	zoneName, err := p.findManagedZone(ctx, fqdn)
	if err != nil {
		return err
	}

	p.rmwMu.Lock()
	defer p.rmwMu.Unlock()

	canonFQDN := CanonicalFQDN(fqdn)
	quoted := `"` + value + `"`
	path := fmt.Sprintf("/projects/{project}/managedZones/%s/changes", url.PathEscape(zoneName))

	for attempt := 0; attempt < maxGCloudConflictRetries; attempt++ {
		existing, err := p.getExistingTXT(ctx, zoneName, canonFQDN)
		if err != nil {
			return err
		}

		var change gcloudChange
		if existing != nil {
			for _, item := range existing.RRDatas {
				if item == quoted || strings.Trim(item, `"`) == value {
					return nil
				}
			}
			updated := *existing
			updated.RRDatas = append(append([]string(nil), existing.RRDatas...), quoted)
			if updated.TTL <= 0 {
				updated.TTL = p.ttl
			}
			change.Deletions = []gcloudRRSet{*existing}
			change.Additions = []gcloudRRSet{updated}
		} else {
			change.Additions = []gcloudRRSet{
				{
					Name:    canonFQDN,
					Type:    "TXT",
					TTL:     p.ttl,
					RRDatas: []string{quoted},
				},
			}
		}

		body, status, _, err := p.doGCP(ctx, http.MethodPost, path, change)
		if err != nil {
			return err
		}
		if status >= 200 && status < 300 {
			return nil
		}
		if (status == http.StatusConflict || status == http.StatusPreconditionFailed) && attempt < maxGCloudConflictRetries-1 {
			if err := sleepWithContext(ctx, time.Duration(attempt+1)*50*time.Millisecond); err != nil {
				return err
			}
			continue
		}
		return formatGCloudError("create TXT record", status, body)
	}
	return errors.New("gcloud create TXT record failed after conflict retries")
}

func (p *GCloudProvider) CleanUp(ctx context.Context, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}
	zoneName, err := p.findManagedZone(ctx, fqdn)
	if err != nil {
		return err
	}

	p.rmwMu.Lock()
	defer p.rmwMu.Unlock()

	canonFQDN := CanonicalFQDN(fqdn)
	quoted := `"` + value + `"`
	path := fmt.Sprintf("/projects/{project}/managedZones/%s/changes", url.PathEscape(zoneName))

	for attempt := 0; attempt < maxGCloudConflictRetries; attempt++ {
		existing, err := p.getExistingTXT(ctx, zoneName, canonFQDN)
		if err != nil {
			return err
		}
		if existing == nil {
			return nil
		}

		remaining := make([]string, 0, len(existing.RRDatas))
		found := false
		for _, item := range existing.RRDatas {
			if item == quoted || strings.Trim(item, "\"") == value {
				found = true
				continue
			}
			remaining = append(remaining, item)
		}
		if !found {
			return nil
		}

		change := gcloudChange{
			Deletions: []gcloudRRSet{*existing},
		}
		if len(remaining) > 0 {
			updated := *existing
			updated.RRDatas = remaining
			change.Additions = []gcloudRRSet{updated}
		}

		body, status, _, err := p.doGCP(ctx, http.MethodPost, path, change)
		if err != nil {
			return err
		}
		if status >= 200 && status < 300 {
			return nil
		}
		if (status == http.StatusConflict || status == http.StatusPreconditionFailed) && attempt < maxGCloudConflictRetries-1 {
			if err := sleepWithContext(ctx, time.Duration(attempt+1)*50*time.Millisecond); err != nil {
				return err
			}
			continue
		}
		return formatGCloudError("delete TXT record", status, body)
	}
	return errors.New("gcloud delete TXT record failed after conflict retries")
}
