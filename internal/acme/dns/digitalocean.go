package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/thexsa/peep/internal/acme/secrets"
)

const defaultDigitalOceanBaseURL = "https://api.digitalocean.com/v2"

// DigitalOceanProvider manages DNS-01 TXT records via the DigitalOcean v2 DNS API.
type DigitalOceanProvider struct {
	cfg        ProviderConfig
	resolver   *secrets.Resolver
	httpClient *http.Client
	baseURL    string
	ttl        int
}

func newDigitalOceanProvider(cfg ProviderConfig, resolver *secrets.Resolver) (*DigitalOceanProvider, error) {
	client, err := newHTTPClient(cfg.CABundle, cfg.InsecureSkipVerify, defaultHTTPTimeout)
	if err != nil {
		return nil, err
	}
	ttl := effectiveTTL(cfg.TTL)
	if ttl < 30 {
		ttl = 30
	}
	return &DigitalOceanProvider{
		cfg:        cfg,
		resolver:   resolver,
		httpClient: client,
		baseURL:    defaultDigitalOceanBaseURL,
		ttl:        ttl,
	}, nil
}

func (p *DigitalOceanProvider) Name() string { return "digitalocean" }

// Close closes any idle HTTP connections held by the provider.
func (p *DigitalOceanProvider) Close() {
	if p != nil && p.httpClient != nil {
		p.httpClient.CloseIdleConnections()
	}
}

func (p *DigitalOceanProvider) resolveToken(ctx context.Context) ([]byte, error) {
	tok, err := resolveSecretOrEnvBytes(ctx, p.resolver, p.cfg.APIToken, "PEEP_DNS_DO_TOKEN", "DO_AUTH_TOKEN")
	if err != nil {
		return nil, fmt.Errorf("digitalocean API token resolution failed: %w", err)
	}
	if len(tok) == 0 {
		return nil, errors.New("digitalocean provider requires api_token (or PEEP_DNS_DO_TOKEN / DO_AUTH_TOKEN)")
	}
	return tok, nil
}

func (p *DigitalOceanProvider) doDO(ctx context.Context, method, path string, payload any) ([]byte, int, error) {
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
			return nil, 0, fmt.Errorf("digitalocean request marshal failed: %w", err)
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+path, bytes.NewReader(reqBody))
	if err != nil {
		return nil, 0, fmt.Errorf("digitalocean request creation failed: %w", err)
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Accept", "application/json")
	if len(reqBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("digitalocean API %s request failed: %w", method, err)
	}
	defer resp.Body.Close()

	body, err := readCappedResponse(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("digitalocean response read failed: %w", err)
	}
	return body, resp.StatusCode, nil
}

func formatDigitalOceanError(action string, statusCode int, body []byte) error {
	var errResp struct {
		ID      string `json:"id"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &errResp) == nil && errResp.Message != "" {
		msg := errResp.Message
		if len(msg) > 256 {
			msg = msg[:256]
		}
		return fmt.Errorf("digitalocean %s failed (HTTP %d): %s", action, statusCode, msg)
	}
	return fmt.Errorf("digitalocean %s failed (HTTP %d)", action, statusCode)
}

func (p *DigitalOceanProvider) findDomain(ctx context.Context, fqdn string) (string, error) {
	if z := strings.ToLower(UnFQDN(p.cfg.Zone)); z != "" {
		return z, nil
	}
	for _, candidate := range zoneCandidates("", fqdn) {
		body, status, err := p.doDO(ctx, http.MethodGet, "/domains/"+url.PathEscape(candidate), nil)
		if err != nil {
			return "", err
		}
		if status >= 200 && status < 300 {
			return candidate, nil
		}
		if status != http.StatusNotFound {
			return "", formatDigitalOceanError("domain lookup", status, body)
		}
	}
	return "", fmt.Errorf("digitalocean: no managed domain found matching %s", fqdn)
}

func (p *DigitalOceanProvider) CheckConfig(ctx context.Context) error {
	path := "/domains?per_page=1"
	if z := strings.ToLower(UnFQDN(p.cfg.Zone)); z != "" {
		path = "/domains/" + url.PathEscape(z)
	}
	body, status, err := p.doDO(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatDigitalOceanError("connectivity check", status, body)
	}
	return nil
}

func (p *DigitalOceanProvider) Present(ctx context.Context, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}
	domain, err := p.findDomain(ctx, fqdn)
	if err != nil {
		return err
	}
	relName, err := relativeRecordName(fqdn, domain)
	if err != nil {
		return err
	}

	payload := struct {
		Type string `json:"type"`
		Name string `json:"name"`
		Data string `json:"data"`
		TTL  int    `json:"ttl"`
	}{
		Type: "TXT",
		Name: relName,
		Data: value,
		TTL:  p.ttl,
	}

	body, status, err := p.doDO(ctx, http.MethodPost, "/domains/"+url.PathEscape(domain)+"/records", payload)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatDigitalOceanError("create TXT record", status, body)
	}
	return nil
}

func (p *DigitalOceanProvider) CleanUp(ctx context.Context, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}
	domain, err := p.findDomain(ctx, fqdn)
	if err != nil {
		return err
	}

	q := url.Values{}
	q.Set("type", "TXT")
	q.Set("name", UnFQDN(fqdn))
	listPath := "/domains/" + url.PathEscape(domain) + "/records?" + q.Encode()

	body, status, err := p.doDO(ctx, http.MethodGet, listPath, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatDigitalOceanError("list TXT records", status, body)
	}

	var listResp struct {
		DomainRecords []struct {
			ID   int64  `json:"id"`
			Data string `json:"data"`
		} `json:"domain_records"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		return fmt.Errorf("digitalocean list TXT records: invalid JSON response: %w", err)
	}

	for _, rec := range listResp.DomainRecords {
		if rec.ID == 0 {
			continue
		}
		if rec.Data != value && strings.Trim(rec.Data, "\"") != value {
			continue
		}
		delPath := "/domains/" + url.PathEscape(domain) + "/records/" + strconv.FormatInt(rec.ID, 10)
		delBody, delStatus, err := p.doDO(ctx, http.MethodDelete, delPath, nil)
		if err != nil {
			return err
		}
		if delStatus != http.StatusNotFound && (delStatus < 200 || delStatus >= 300) {
			return formatDigitalOceanError("delete TXT record", delStatus, delBody)
		}
	}
	return nil
}
