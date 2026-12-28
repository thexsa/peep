package dns

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/thexsa/peep/internal/acme/secrets"
)

const (
	defaultInfobloxAPIVersion = "v2.12"
	defaultInfobloxView       = "default"
)

// InfobloxProvider manages DNS-01 TXT records via the Infoblox WAPI REST API.
type InfobloxProvider struct {
	cfg        ProviderConfig
	resolver   *secrets.Resolver
	httpClient *http.Client
	baseURL    string
	apiVersion string
	view       string
	ttl        int
}

func newInfobloxProvider(cfg ProviderConfig, resolver *secrets.Resolver) (*InfobloxProvider, error) {
	allowInsecureHTTP := cfg.AllowInsecureHTTP || cfg.InsecureSkipVerify
	baseURL, err := buildInfobloxBaseURL(cfg.Host, cfg.Port, allowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	client, err := newHTTPClient(cfg.CABundle, cfg.InsecureSkipVerify, defaultHTTPTimeout)
	if err != nil {
		return nil, err
	}

	ver := strings.TrimSpace(cfg.APIVersion)
	if ver == "" {
		ver = defaultInfobloxAPIVersion
	}
	if !strings.HasPrefix(ver, "v") {
		ver = "v" + ver
	}
	view := strings.TrimSpace(cfg.View)
	if view == "" {
		view = defaultInfobloxView
	}

	return &InfobloxProvider{
		cfg:        cfg,
		resolver:   resolver,
		httpClient: client,
		baseURL:    baseURL,
		apiVersion: ver,
		view:       view,
		ttl:        effectiveTTL(cfg.TTL),
	}, nil
}

func buildInfobloxBaseURL(host string, port int, allowInsecureHTTP bool) (string, error) {
	h := strings.TrimSpace(host)
	if h == "" {
		return "", errors.New("infoblox provider requires host (Grid Master hostname or URL)")
	}
	lower := strings.ToLower(h)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(h)
		if err != nil || u.Host == "" || u.Hostname() == "" {
			return "", fmt.Errorf("invalid infoblox host URL %q", host)
		}
		u.Scheme = strings.ToLower(u.Scheme)
		if u.Scheme == "http" && !allowInsecureHTTP {
			return "", errors.New("infoblox WAPI Basic Auth requires https:// (set insecure_skip_verify: true or allow_insecure_http: true only for insecure testing)")
		}
		if port > 0 && u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(port))
		}
		return strings.TrimRight(u.String(), "/"), nil
	}
	h = strings.TrimRight(h, "/")
	if port > 0 {
		if _, _, err := net.SplitHostPort(h); err != nil {
			h = net.JoinHostPort(strings.Trim(h, "[]"), strconv.Itoa(port))
		}
	} else if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil && ip.To4() == nil {
		h = "[" + ip.String() + "]"
	}
	return "https://" + h, nil
}

func (p *InfobloxProvider) Name() string { return "infoblox" }

// Close closes any idle HTTP connections held by the provider.
func (p *InfobloxProvider) Close() {
	if p != nil && p.httpClient != nil {
		p.httpClient.CloseIdleConnections()
	}
}

func (p *InfobloxProvider) wapiURL(path string) string {
	trimmed := strings.TrimLeft(path, "/")
	parts := strings.Split(trimmed, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return p.baseURL + "/wapi/" + url.PathEscape(p.apiVersion) + "/" + strings.Join(parts, "/")
}

func (p *InfobloxProvider) resolveAuthHeader(ctx context.Context) (string, error) {
	user, err := resolveSecretOrEnvBytes(ctx, p.resolver, p.cfg.Username, "PEEP_DNS_INFOBLOX_USERNAME", "INFOBLOX_USERNAME")
	if err != nil {
		return "", fmt.Errorf("infoblox username resolution failed: %w", err)
	}
	defer secrets.ZeroBytes(user)

	pass, err := resolveSecretOrEnvBytes(ctx, p.resolver, p.cfg.Password, "PEEP_DNS_INFOBLOX_PASSWORD", "INFOBLOX_PASSWORD")
	if err != nil {
		return "", fmt.Errorf("infoblox password resolution failed: %w", err)
	}
	defer secrets.ZeroBytes(pass)

	if len(user) == 0 || len(pass) == 0 {
		return "", errors.New("infoblox provider requires username and password")
	}

	raw := make([]byte, 0, len(user)+1+len(pass))
	raw = append(raw, user...)
	raw = append(raw, ':')
	raw = append(raw, pass...)
	defer secrets.ZeroBytes(raw)

	return "Basic " + base64.StdEncoding.EncodeToString(raw), nil
}

func (p *InfobloxProvider) doWAPI(ctx context.Context, method, targetURL string, payload any) ([]byte, int, error) {
	authHeader, err := p.resolveAuthHeader(ctx)
	if err != nil {
		return nil, 0, err
	}

	var bodyReader *bytes.Reader
	var reqBody []byte
	if payload != nil {
		reqBody, err = json.Marshal(payload)
		if err != nil {
			return nil, 0, fmt.Errorf("infoblox request marshal failed: %w", err)
		}
		bodyReader = bytes.NewReader(reqBody)
	} else {
		bodyReader = bytes.NewReader(nil)
	}

	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return nil, 0, fmt.Errorf("infoblox request creation failed: %w", err)
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Accept", "application/json")
	if len(reqBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("infoblox WAPI %s request failed: %w", method, err)
	}
	defer resp.Body.Close()

	body, err := readCappedResponse(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("infoblox WAPI response read failed: %w", err)
	}
	return body, resp.StatusCode, nil
}

func formatInfobloxError(action string, statusCode int, body []byte) error {
	var apiErr struct {
		Error string `json:"Error"`
		Code  string `json:"code"`
		Text  string `json:"text"`
	}
	if json.Unmarshal(body, &apiErr) == nil {
		msg := strings.TrimSpace(apiErr.Text)
		if msg == "" {
			msg = strings.TrimSpace(apiErr.Error)
		}
		if msg != "" {
			if len(msg) > 256 {
				msg = msg[:256]
			}
			return fmt.Errorf("infoblox %s failed (HTTP %d): %s", action, statusCode, msg)
		}
	}
	return fmt.Errorf("infoblox %s failed (HTTP %d)", action, statusCode)
}

func (p *InfobloxProvider) CheckConfig(ctx context.Context) error {
	target := p.wapiURL("record:txt") + "?_max_results=1&view=" + url.QueryEscape(p.view)
	body, status, err := p.doWAPI(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatInfobloxError("connectivity check", status, body)
	}
	return nil
}

func (p *InfobloxProvider) Present(ctx context.Context, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}

	rec := struct {
		Name   string `json:"name"`
		Text   string `json:"text"`
		View   string `json:"view"`
		TTL    int    `json:"ttl"`
		UseTTL bool   `json:"use_ttl"`
	}{
		Name:   UnFQDN(fqdn),
		Text:   value,
		View:   p.view,
		TTL:    p.ttl,
		UseTTL: true,
	}

	body, status, err := p.doWAPI(ctx, http.MethodPost, p.wapiURL("record:txt"), rec)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatInfobloxError("create TXT record", status, body)
	}
	return nil
}

func (p *InfobloxProvider) CleanUp(ctx context.Context, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}

	q := url.Values{}
	q.Set("name", UnFQDN(fqdn))
	q.Set("text", value)
	q.Set("view", p.view)

	body, status, err := p.doWAPI(ctx, http.MethodGet, p.wapiURL("record:txt")+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatInfobloxError("lookup TXT record", status, body)
	}

	var records []struct {
		Ref string `json:"_ref"`
	}
	if err := json.Unmarshal(body, &records); err != nil {
		return fmt.Errorf("infoblox lookup TXT record: invalid JSON response: %w", err)
	}

	for _, rec := range records {
		ref := strings.TrimSpace(rec.Ref)
		if ref == "" {
			continue
		}
		if !strings.HasPrefix(ref, "record:txt/") ||
			strings.Contains(ref, "..") ||
			strings.Contains(ref, "://") ||
			strings.ContainsAny(ref, "\r\n\x00\\") {
			return fmt.Errorf("infoblox returned unexpected record reference %q", ref)
		}
		delBody, delStatus, err := p.doWAPI(ctx, http.MethodDelete, p.wapiURL(ref), nil)
		if err != nil {
			return err
		}
		if delStatus != http.StatusNotFound && (delStatus < 200 || delStatus >= 300) {
			return formatInfobloxError("delete TXT record", delStatus, delBody)
		}
	}
	return nil
}
