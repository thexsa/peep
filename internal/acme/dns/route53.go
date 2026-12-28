package dns

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thexsa/peep/internal/acme/secrets"
)

const (
	defaultRoute53BaseURL = "https://route53.amazonaws.com"
	route53APIVersion     = "2013-04-01"
	route53Service        = "route53"
	defaultRoute53Region  = "us-east-1"
)

// Route53Provider manages DNS-01 TXT records via the AWS Route 53 REST XML API
// with a built-in pure-Go AWS Signature Version 4 (SigV4) signer.
type Route53Provider struct {
	cfg        ProviderConfig
	resolver   *secrets.Resolver
	httpClient *http.Client
	baseURL    string
	region     string
	ttl        int
	nowFn      func() time.Time
	mu         sync.Mutex
}

func newRoute53Provider(cfg ProviderConfig, resolver *secrets.Resolver) (*Route53Provider, error) {
	client, err := newHTTPClient(cfg.CABundle, cfg.InsecureSkipVerify, defaultHTTPTimeout)
	if err != nil {
		return nil, err
	}
	region := strings.TrimSpace(cfg.AWSRegion)
	if region == "" {
		region = defaultRoute53Region
	}
	return &Route53Provider{
		cfg:        cfg,
		resolver:   resolver,
		httpClient: client,
		baseURL:    defaultRoute53BaseURL,
		region:     region,
		ttl:        effectiveTTL(cfg.TTL),
		nowFn:      time.Now,
	}, nil
}

func (p *Route53Provider) Name() string { return "route53" }

// Close closes any idle HTTP connections held by the provider.
func (p *Route53Provider) Close() {
	if p != nil && p.httpClient != nil {
		p.httpClient.CloseIdleConnections()
	}
}

func (p *Route53Provider) resolveAWSCreds(ctx context.Context) (accessKey string, secretKey, sessionToken []byte, err error) {
	accessKey, err = resolveSecretOrEnvString(ctx, p.resolver, p.cfg.AWSAccessKeyID, "AWS_ACCESS_KEY_ID")
	if err != nil {
		return "", nil, nil, fmt.Errorf("route53 AWS access key ID resolution failed: %w", err)
	}
	secretKey, err = resolveSecretOrEnvBytes(ctx, p.resolver, p.cfg.AWSSecretAccessKey, "AWS_SECRET_ACCESS_KEY")
	if err != nil {
		return "", nil, nil, fmt.Errorf("route53 AWS secret access key resolution failed: %w", err)
	}
	sessionToken, err = resolveSecretOrEnvBytes(ctx, p.resolver, p.cfg.AWSSessionToken, "AWS_SESSION_TOKEN")
	if err != nil {
		secrets.ZeroBytes(secretKey)
		return "", nil, nil, fmt.Errorf("route53 AWS session token resolution failed: %w", err)
	}
	if strings.TrimSpace(accessKey) == "" || len(secretKey) == 0 {
		secrets.ZeroBytes(secretKey)
		secrets.ZeroBytes(sessionToken)
		return "", nil, nil, errors.New("route53 provider requires aws_access_key_id and aws_secret_access_key (or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY)")
	}
	return strings.TrimSpace(accessKey), secretKey, sessionToken, nil
}

func (p *Route53Provider) doR53(ctx context.Context, method, path string, reqBody []byte) ([]byte, int, error) {
	accessKey, secretKey, sessionToken, err := p.resolveAWSCreds(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer secrets.ZeroBytes(secretKey)
	defer secrets.ZeroBytes(sessionToken)

	req, err := http.NewRequestWithContext(ctx, method, p.baseURL+path, bytes.NewReader(reqBody))
	if err != nil {
		return nil, 0, fmt.Errorf("route53 request creation failed: %w", err)
	}
	if len(reqBody) > 0 {
		req.Header.Set("Content-Type", "application/xml")
	}

	signingRegion := p.region
	if p.baseURL == defaultRoute53BaseURL {
		signingRegion = defaultRoute53Region
	}
	signAWSv4(req, reqBody, accessKey, secretKey, sessionToken, signingRegion, route53Service, p.nowFn().UTC())

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("route53 API %s request failed: %w", method, err)
	}
	defer resp.Body.Close()

	body, err := readCappedResponse(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, fmt.Errorf("route53 response read failed: %w", err)
	}
	return body, resp.StatusCode, nil
}

// signAWSv4 signs an HTTP request with AWS Signature Version 4 (HMAC-SHA256).
func signAWSv4(req *http.Request, payload []byte, accessKey string, secretKey, sessionToken []byte, region, service string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")

	payloadHashBytes := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadHashBytes[:])

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	req.Header.Set("Host", host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	headers := map[string]string{
		"host":                 strings.TrimSpace(host),
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if len(sessionToken) > 0 {
		tokStr := string(sessionToken)
		req.Header.Set("X-Amz-Security-Token", tokStr)
		headers["x-amz-security-token"] = strings.TrimSpace(tokStr)
	}

	headerKeys := make([]string, 0, len(headers))
	for k := range headers {
		headerKeys = append(headerKeys, k)
	}
	sort.Strings(headerKeys)

	var canonHeaders strings.Builder
	for _, k := range headerKeys {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(headers[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerKeys, ";")

	canonURI := awsCanonicalURI(req.URL.Path)
	canonQuery := awsCanonicalQuery(req.URL.Query())

	canonRequest := strings.Join([]string{
		req.Method,
		canonURI,
		canonQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	canonReqHashBytes := sha256.Sum256([]byte(canonRequest))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(canonReqHashBytes[:]),
	}, "\n")

	kSecret := make([]byte, 4+len(secretKey))
	copy(kSecret, "AWS4")
	copy(kSecret[4:], secretKey)
	defer secrets.ZeroBytes(kSecret)

	kDate := hmacSHA256(kSecret, dateStamp)
	defer secrets.ZeroBytes(kDate)
	kRegion := hmacSHA256(kDate, region)
	defer secrets.ZeroBytes(kRegion)
	kService := hmacSHA256(kRegion, service)
	defer secrets.ZeroBytes(kService)
	kSigning := hmacSHA256(kService, "aws4_request")
	defer secrets.ZeroBytes(kSigning)

	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))
	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, sig)
	req.Header.Set("Authorization", authHeader)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func awsCanonicalURI(p string) string {
	if p == "" {
		return "/"
	}
	parts := strings.Split(p, "/")
	for i, part := range parts {
		parts[i] = awsURIEncode(part)
	}
	res := strings.Join(parts, "/")
	if !strings.HasPrefix(res, "/") {
		res = "/" + res
	}
	return res
}

func awsCanonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var pairs []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		encKey := awsURIEncode(k)
		for _, v := range vals {
			pairs = append(pairs, encKey+"="+awsURIEncode(v))
		}
	}
	return strings.Join(pairs, "&")
}

func awsURIEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func formatRoute53Error(action string, statusCode int, body []byte) error {
	var errResp struct {
		Error struct {
			Code    string `xml:"Code"`
			Message string `xml:"Message"`
		} `xml:"Error"`
	}
	if xml.Unmarshal(body, &errResp) == nil && (errResp.Error.Code != "" || errResp.Error.Message != "") {
		msg := strings.TrimSpace(errResp.Error.Message)
		if len(msg) > 256 {
			msg = msg[:256]
		}
		return fmt.Errorf("route53 %s failed (HTTP %d): %s: %s", action, statusCode, errResp.Error.Code, msg)
	}
	return fmt.Errorf("route53 %s failed (HTTP %d)", action, statusCode)
}

func cleanHostedZoneID(id string) string {
	s := strings.TrimSpace(id)
	s = strings.TrimPrefix(s, "/hostedzone/")
	return strings.Trim(s, "/")
}

func (p *Route53Provider) resolveHostedZoneID(ctx context.Context, fqdn string) (string, error) {
	if id := cleanHostedZoneID(p.cfg.HostedZoneID); id != "" {
		return id, nil
	}

	candidates := zoneCandidates(p.cfg.Zone, fqdn)
	for _, candidate := range candidates {
		q := url.Values{}
		q.Set("dnsname", candidate)
		q.Set("maxitems", "10")
		path := "/" + route53APIVersion + "/hostedzonesbyname?" + q.Encode()

		body, status, err := p.doR53(ctx, http.MethodGet, path, nil)
		if err != nil {
			return "", err
		}
		if status < 200 || status >= 300 {
			return "", formatRoute53Error("hosted zone lookup", status, body)
		}

		var resp struct {
			HostedZones []struct {
				ID   string `xml:"Id"`
				Name string `xml:"Name"`
			} `xml:"HostedZones>HostedZone"`
		}
		if err := xml.Unmarshal(body, &resp); err != nil {
			return "", fmt.Errorf("route53 hosted zone lookup: invalid XML response: %w", err)
		}
		target := CanonicalFQDN(candidate)
		for _, hz := range resp.HostedZones {
			if CanonicalFQDN(hz.Name) == target {
				if id := cleanHostedZoneID(hz.ID); id != "" {
					return id, nil
				}
			}
		}
	}

	return "", fmt.Errorf("route53: no hosted zone found matching %s", fqdn)
}

type r53ChangeBatchRequest struct {
	XMLName     xml.Name       `xml:"https://route53.amazonaws.com/doc/2013-04-01/ ChangeResourceRecordSetsRequest"`
	ChangeBatch r53ChangeBatch `xml:"ChangeBatch"`
}

type r53ChangeBatch struct {
	Changes []r53Change `xml:"Changes>Change"`
}

type r53Change struct {
	Action            string               `xml:"Action"`
	ResourceRecordSet r53ResourceRecordSet `xml:"ResourceRecordSet"`
}

type r53ResourceRecordSet struct {
	Name            string              `xml:"Name"`
	Type            string              `xml:"Type"`
	TTL             int                 `xml:"TTL"`
	ResourceRecords []r53ResourceRecord `xml:"ResourceRecords>ResourceRecord"`
}

type r53ResourceRecord struct {
	Value string `xml:"Value"`
}

func (p *Route53Provider) getExistingTXT(ctx context.Context, zoneID, canonFQDN string) (*r53ResourceRecordSet, error) {
	q := url.Values{}
	q.Set("name", canonFQDN)
	q.Set("type", "TXT")
	q.Set("maxitems", "1")
	path := "/" + route53APIVersion + "/hostedzone/" + url.PathEscape(zoneID) + "/rrset?" + q.Encode()

	body, status, err := p.doR53(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, formatRoute53Error("list TXT records", status, body)
	}

	var resp struct {
		ResourceRecordSets []r53ResourceRecordSet `xml:"ResourceRecordSets>ResourceRecordSet"`
	}
	if err := xml.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("route53 list TXT records: invalid XML response: %w", err)
	}
	for i := range resp.ResourceRecordSets {
		rrs := resp.ResourceRecordSets[i]
		if CanonicalFQDN(rrs.Name) == canonFQDN && strings.EqualFold(rrs.Type, "TXT") {
			return &rrs, nil
		}
	}
	return nil, nil
}

func (p *Route53Provider) submitChangeBatch(ctx context.Context, zoneID, action string, rrset r53ResourceRecordSet) error {
	reqXML := r53ChangeBatchRequest{
		ChangeBatch: r53ChangeBatch{
			Changes: []r53Change{
				{
					Action:            action,
					ResourceRecordSet: rrset,
				},
			},
		},
	}

	payload, err := xml.Marshal(reqXML)
	if err != nil {
		return fmt.Errorf("route53 XML marshal failed: %w", err)
	}
	fullPayload := append([]byte(xml.Header), payload...)

	path := "/" + route53APIVersion + "/hostedzone/" + url.PathEscape(zoneID) + "/rrset"
	body, status, err := p.doR53(ctx, http.MethodPost, path, fullPayload)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatRoute53Error(action+" TXT record", status, body)
	}
	return nil
}

func r53TXTValueMatches(rrVal, rawValue string) bool {
	quoted := `"` + rawValue + `"`
	return rrVal == quoted || strings.Trim(rrVal, `"`) == rawValue
}

func (p *Route53Provider) CheckConfig(ctx context.Context) error {
	var path string
	if id := cleanHostedZoneID(p.cfg.HostedZoneID); id != "" {
		path = "/" + route53APIVersion + "/hostedzone/" + url.PathEscape(id)
	} else {
		path = "/" + route53APIVersion + "/hostedzones?maxitems=1"
	}
	body, status, err := p.doR53(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return formatRoute53Error("connectivity check", status, body)
	}
	return nil
}

func (p *Route53Provider) Present(ctx context.Context, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}
	zoneID, err := p.resolveHostedZoneID(ctx, fqdn)
	if err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	canonFQDN := CanonicalFQDN(fqdn)
	existing, err := p.getExistingTXT(ctx, zoneID, canonFQDN)
	if err != nil {
		return err
	}

	quoted := `"` + value + `"`
	ttl := p.ttl
	records := make([]r53ResourceRecord, 0, 1)
	if existing != nil {
		if existing.TTL > 0 {
			ttl = existing.TTL
		}
		for _, rec := range existing.ResourceRecords {
			if r53TXTValueMatches(rec.Value, value) {
				return nil
			}
			records = append(records, rec)
		}
	}
	records = append(records, r53ResourceRecord{Value: quoted})

	return p.submitChangeBatch(ctx, zoneID, "UPSERT", r53ResourceRecordSet{
		Name:            canonFQDN,
		Type:            "TXT",
		TTL:             ttl,
		ResourceRecords: records,
	})
}

func (p *Route53Provider) CleanUp(ctx context.Context, fqdn, value string) error {
	if err := ValidateDNSName(fqdn); err != nil {
		return err
	}
	if err := ValidateTXTValue(value); err != nil {
		return err
	}
	zoneID, err := p.resolveHostedZoneID(ctx, fqdn)
	if err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	canonFQDN := CanonicalFQDN(fqdn)
	existing, err := p.getExistingTXT(ctx, zoneID, canonFQDN)
	if err != nil {
		return err
	}
	if existing == nil {
		return nil
	}

	remaining := make([]r53ResourceRecord, 0, len(existing.ResourceRecords))
	found := false
	for _, rec := range existing.ResourceRecords {
		if r53TXTValueMatches(rec.Value, value) {
			found = true
			continue
		}
		remaining = append(remaining, rec)
	}
	if !found {
		return nil
	}

	if len(remaining) > 0 {
		ttl := existing.TTL
		if ttl <= 0 {
			ttl = p.ttl
		}
		return p.submitChangeBatch(ctx, zoneID, "UPSERT", r53ResourceRecordSet{
			Name:            canonFQDN,
			Type:            "TXT",
			TTL:             ttl,
			ResourceRecords: remaining,
		})
	}

	// Last value removed: DELETE exact existing RRSet (preserving existing TTL).
	delSet := *existing
	delSet.Name = canonFQDN
	delSet.Type = "TXT"
	if delSet.TTL <= 0 {
		delSet.TTL = p.ttl
	}
	return p.submitChangeBatch(ctx, zoneID, "DELETE", delSet)
}
