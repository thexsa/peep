package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/thexsa/peep/internal/acme/secrets"
)

const defaultCloudflareBaseURL = "https://api.cloudflare.com/client/v4"

// CloudflareProvider manages DNS-01 TXT records via the Cloudflare API v4.
type CloudflareProvider struct {
	cfg        ProviderConfig
	resolver   *secrets.Resolver
	httpClient *http.Client
	baseURL    string
	ttl        int
}

func newCloudflareProvider(cfg ProviderConfig, resolver *secrets.Resolver) (*CloudflareProvider, error) {
	client, err := newHTTPClient(cfg.CABundle, cfg.InsecureSkipVerify, defaultHTTPTimeout)
	if err != nil {
		return nil, err
	}
	ttl := effectiveTTL(cfg.TTL)
	if ttl < 60 && ttl != 1 {
		ttl = 60
	}
	return &CloudflareProvider{
		cfg:        cfg,
		resolver:   resolver,
		httpClient: client,
		baseURL:    defaultCloudflareBaseURL,
		ttl:        ttl,
	}, nil
}

func (p *CloudflareProvider) Name() string { return "cloudflare" }

// Close closes any idle HTTP connections held by the provider.
func (p *CloudflareProvider) Close() {
	if p != nil && p.httpClient != nil {
		p.httpClient.CloseIdleConnections()
	}
}

func (p *CloudflareProvider) resolveToken(ctx context.Context) ([]byte, error) {
	tok, err := resolveSecretOrEnvBytes(ctx, p.resolver, p.cfg.APIToken, "PEEP_DNS_CF_TOKEN", "CF_DNS_API_TOKEN")
	if err != nil {
		return nil, fmt.Errorf("cloudflare API token resolution failed: %w", err)
	}
	if len(tok) == 0 {
		return nil, errors.New("cloudflare provider requires api_token (or PEEP_DNS_CF_TOKEN / CF_DNS_API_TOKEN)")
	}
	return tok, nil
}

func (p *CloudflareProvider) doCF(ctx context.Context, method, path string, payload any) ([]byte, int, error) {
	tok, err := p.resolveToken(ctx)
	if err != nil {
		return nil, 0, err
	}
	authHeader := "Bearer " + string(tok)
	secrets.ZeroBytes(tok)

	var reqBody []byte
	if payload != nil {
		reqBody, err = json.Marshal(payload)
		if err != nil {
			return nil, 0, fmt.Errorf("cloudflare request marshal failed: %w", err)
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+path, bytes.NewReader(reqBody))
	if err != nil {
		return nil, 0, fmt.Errorf("cloudflare request creation failed: %w", err)
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Accept", "application/json")
	if len(reqBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("cloudflare API %s request failed: %w", method, err)
	}
	defer resp.Body.Close()

	body, err := readCappedResponse(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("cloudflare response read failed: %w", err)
	}
	return body, resp.StatusCode, nil
}

type cfAPIError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func formatCloudflareError(action string, statusCode int, body []byte) error {
	var resp struct {
		Success bool         `json:"success"`
		Errors  []cfAPIError `json:"errors"`
	}
	if json.Unmarshal(body, &resp) == nil && len(resp.Errors) > 0 {
		msgs := make([]string, 0, len(resp.Errors))
		for _, e := range resp.Errors {
			msgs = append(msgs, fmt.Sprintf("%d: %s", e.Code, e.Message))
		}
		joined := strings.Join(msgs, "; ")
		if len(joined) > 256 {
			joined = joined[:256]
		}
		return fmt.Errorf("cloudflare %s failed (HTTP %d): %s", action, statusCode, joined)
	}
	return fmt.Errorf("cloudflare %s failed (HTTP %d)", action, statusCode)
}

func (p *CloudflareProvider) findZoneID(ctx context.Context, fqdn string) (string, error) {
	candidates := zoneCandidates(p.cfg.Zone, fqdn)
	for _, candidate := range candidates {
		path := "/zones?name=" + url.QueryEscape(candidate)
		body, status, err := p.doCF(ctx, http.MethodGet, path, nil)
		if err != nil {
			return "", err
		}
		if status < 200 || status >= 300 {
			return "", formatCloudflareError("zone lookup", status, body)
		}
		var resp struct {
			Success bool `json:"success"`
			Result  []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"result"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return "", fmt.Errorf("cloudflare zone lookup: invalid JSON response: %w", err)
		}
		if !resp.Success {
			return "", formatCloudflareError("zone lookup", status, body)
		}
		for _, z := range resp.Result {
			if strings.EqualFold(UnFQDN(z.Name), candidate) && z.ID != "" {
				return z.ID, nil
			}
		}
	}
	return "", fmt.Errorf("cloudflare: no active zone found matching %s", fqdn)
}

func zoneCandidates(configuredZone, fqdn string) []string {
	if z := strings.ToLower(UnFQDN(configuredZone)); z != "" {
		return []string{z}
	}
	clean := strings.ToLower(UnFQDN(fqdn))
	labels := strings.Split(clean, ".")
	if len(labels) <= 1 {
		return []string{clean}
	}
	out := make([]string, 0, len(labels)-1)
	for i := 0; i < len(labels)-1; i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

func (p *CloudflareProvider) CheckConfig(ctx context.Context) error {
	body, status, err := p.doCF(ctx, http.MethodGet, "/user/tokens/verify", nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatCloudflareError("token verification", status, body)
	}
	var resp struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || !resp.Success {
		return formatCloudflareError("token verification", status, body)
	}
	return nil
}

func (p *CloudflareProvider) Present(ctx context.Context, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}
	zoneID, err := p.findZoneID(ctx, fqdn)
	if err != nil {
		return err
	}

	payload := struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Content string `json:"content"`
		TTL     int    `json:"ttl"`
	}{
		Type:    "TXT",
		Name:    UnFQDN(fqdn),
		Content: value,
		TTL:     p.ttl,
	}

	body, status, err := p.doCF(ctx, http.MethodPost, "/zones/"+url.PathEscape(zoneID)+"/dns_records", payload)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatCloudflareError("create TXT record", status, body)
	}
	var resp struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || !resp.Success {
		return formatCloudflareError("create TXT record", status, body)
	}
	return nil
}

func (p *CloudflareProvider) CleanUp(ctx context.Context, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}
	zoneID, err := p.findZoneID(ctx, fqdn)
	if err != nil {
		return err
	}

	q := url.Values{}
	q.Set("type", "TXT")
	q.Set("name", UnFQDN(fqdn))

	listPath := "/zones/" + url.PathEscape(zoneID) + "/dns_records?" + q.Encode()
	body, status, err := p.doCF(ctx, http.MethodGet, listPath, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatCloudflareError("list TXT records", status, body)
	}

	var listResp struct {
		Success bool `json:"success"`
		Result  []struct {
			ID      string `json:"id"`
			Content string `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil || !listResp.Success {
		return formatCloudflareError("list TXT records", status, body)
	}

	for _, rec := range listResp.Result {
		if rec.ID == "" {
			continue
		}
		if strings.Trim(rec.Content, "\"") != value && rec.Content != value {
			continue
		}
		delPath := "/zones/" + url.PathEscape(zoneID) + "/dns_records/" + url.PathEscape(rec.ID)
		delBody, delStatus, err := p.doCF(ctx, http.MethodDelete, delPath, nil)
		if err != nil {
			return err
		}
		if delStatus != http.StatusNotFound && (delStatus < 200 || delStatus >= 300) {
			return formatCloudflareError("delete TXT record", delStatus, delBody)
		}
	}
	return nil
}
