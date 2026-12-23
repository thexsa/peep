package analyzer

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxCRLSize          = 10 * 1024 * 1024 // 10 MB
	maxRevocationRedirs = 3
)

// CRLResult holds the result of a CRL revocation check.
type CRLResult struct {
	Available    bool      `json:"available"`
	Fetched      bool      `json:"fetched"`
	StatusText   string    `json:"status_text,omitempty"`
	FetchError   string    `json:"fetch_error,omitempty"`
	IsRevoked    bool      `json:"is_revoked"`
	RevokedAt    time.Time `json:"revoked_at,omitempty"`
	RevokeReason string    `json:"revoke_reason,omitempty"`
	ThisUpdate   time.Time `json:"this_update,omitempty"`
	NextUpdate   time.Time `json:"next_update,omitempty"`
	IsStale      bool      `json:"is_stale"`
	CRLEndpoint  string    `json:"crl_endpoint,omitempty"`
	CRLSize      int       `json:"crl_size"`
	EntryCount   int       `json:"entry_count"`
	TLSWarning   string    `json:"tls_warning,omitempty"`
	IsLDAP       bool      `json:"is_ldap,omitempty"`
	LDAPEndpoint string    `json:"ldap_endpoint,omitempty"`
	AllEndpoints []string  `json:"all_endpoints,omitempty"`
	SkippedLDAP  []string  `json:"skipped_ldap,omitempty"`
}

// validateRevocationEndpointURL ensures an AIA/CDP URL uses http/https and does not
// target link-local cloud metadata services (169.254.0.0/16, fe80::/10).
func validateRevocationEndpointURL(rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q (must be http or https)", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("URL has empty host")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
			return fmt.Errorf("refusing revocation fetch to link-local/unspecified address %s", ip)
		}
	}
	return nil
}

func isLoopbackOrLinkLocalHost(host string) bool {
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
	}
	return false
}

// newRevocationHTTPClient builds an HTTP client bounded by timeout that caps
// redirects and prevents open-redirect SSRF from remote endpoints to loopback/link-local hosts.
func newRevocationHTTPClient(timeout time.Duration, skipTLSVerify bool, initialURL string) *http.Client {
	initParsed, _ := url.Parse(initialURL)
	initialIsLoopback := initParsed != nil && isLoopbackOrLinkLocalHost(initParsed.Hostname())

	var transport http.RoundTripper
	if skipTLSVerify {
		transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
	}

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRevocationRedirs {
				return fmt.Errorf("stopped after %d redirects", maxRevocationRedirs)
			}
			if err := validateRevocationEndpointURL(req.URL.String()); err != nil {
				return err
			}
			if !initialIsLoopback && isLoopbackOrLinkLocalHost(req.URL.Hostname()) {
				return fmt.Errorf("refusing redirect to loopback/link-local host %q", req.URL.Hostname())
			}
			return nil
		},
	}
}

// CheckCRL performs a CRL revocation check for the given certificate.
func CheckCRL(cert *x509.Certificate, issuer *x509.Certificate, timeout time.Duration) CRLResult {
	if cert == nil {
		return CRLResult{Available: false, StatusText: "No certificate provided"}
	}
	if len(cert.CRLDistributionPoints) == 0 {
		return CRLResult{Available: false, StatusText: "No CRL distribution points in certificate"}
	}
	if issuer == nil {
		return CRLResult{
			Available:    true,
			AllEndpoints: append([]string(nil), cert.CRLDistributionPoints...),
			FetchError:   "issuer certificate is required to verify CRL signature",
			StatusText:   "Cannot verify CRL without issuer certificate",
		}
	}

	result := CRLResult{
		Available:    true,
		AllEndpoints: append([]string(nil), cert.CRLDistributionPoints...),
	}

	for _, endpoint := range cert.CRLDistributionPoints {
		if isLDAPEndpoint(endpoint) {
			result.SkippedLDAP = append(result.SkippedLDAP, endpoint)
			continue
		}

		if !isHTTPEndpoint(endpoint) {
			continue
		}

		fetchResult := fetchAndCheckCRL(cert, issuer, endpoint, timeout)
		if fetchResult.Fetched {
			fetchResult.Available = true
			fetchResult.AllEndpoints = result.AllEndpoints
			fetchResult.SkippedLDAP = result.SkippedLDAP
			return fetchResult
		}

		if result.FetchError == "" {
			result.CRLEndpoint = endpoint
			result.FetchError = fetchResult.FetchError
			result.StatusText = "CRL fetch failed: " + fetchResult.FetchError
		}
	}

	if len(result.SkippedLDAP) > 0 && result.CRLEndpoint == "" {
		result.IsLDAP = true
		result.LDAPEndpoint = result.SkippedLDAP[0]
		result.CRLEndpoint = result.SkippedLDAP[0]
		result.StatusText = "LDAP CRL distribution point (HTTP fetch skipped)"
	}

	return result
}

func fetchAndCheckCRL(cert *x509.Certificate, issuer *x509.Certificate, endpoint string, timeout time.Duration) CRLResult {
	result := CRLResult{
		CRLEndpoint: endpoint,
	}

	if err := validateRevocationEndpointURL(endpoint); err != nil {
		result.FetchError = err.Error()
		return result
	}

	client := newRevocationHTTPClient(timeout, false, endpoint)
	resp, err := client.Get(endpoint)
	if err != nil && isHTTPS(endpoint) {
		insecureClient := newRevocationHTTPClient(timeout, true, endpoint)
		resp, err = insecureClient.Get(endpoint)
		if err == nil {
			result.TLSWarning = "CRL endpoint has a TLS error (e.g., certificate mismatch). " +
				"CRL data was fetched by skipping TLS verification — the CRL signature was still verified against the issuing CA. " +
				"Clients with hard-fail CRL policies may be unable to reach this endpoint."
		}
	}
	if err != nil {
		errMsg := err.Error()
		if isHTTPS(endpoint) {
			result.FetchError = fmt.Sprintf("CRL endpoint TLS error: %s", errMsg)
		} else {
			result.FetchError = errMsg
		}
		return result
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		result.FetchError = fmt.Sprintf("CRL endpoint returned HTTP %d", resp.StatusCode)
		return result
	}

	crlBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxCRLSize+1))
	if err != nil {
		result.FetchError = fmt.Sprintf("failed to read CRL response: %s", err)
		return result
	}
	if len(crlBytes) > maxCRLSize {
		result.FetchError = "CRL response exceeds 10 MB safety limit"
		return result
	}

	revocationList, err := x509.ParseRevocationList(crlBytes)
	if err != nil {
		result.FetchError = fmt.Sprintf("failed to parse CRL: %s", err)
		return result
	}

	if err := revocationList.CheckSignatureFrom(issuer); err != nil {
		result.FetchError = fmt.Sprintf("CRL signature verification failed: %s", err)
		return result
	}

	result.Fetched = true
	result.CRLSize = len(crlBytes)
	result.ThisUpdate = revocationList.ThisUpdate
	result.NextUpdate = revocationList.NextUpdate
	result.EntryCount = len(revocationList.RevokedCertificateEntries)

	if !revocationList.NextUpdate.IsZero() && revocationList.NextUpdate.Before(time.Now()) {
		result.IsStale = true
	}

	for _, entry := range revocationList.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			result.IsRevoked = true
			result.RevokedAt = entry.RevocationTime
			result.RevokeReason = revokeReasonText(int(entry.ReasonCode))
			break
		}
	}

	switch {
	case result.IsRevoked:
		result.StatusText = "REVOKED — certificate found on CRL!"
	case result.IsStale:
		result.StatusText = "Not revoked (STALE — CRL NextUpdate has passed)"
	default:
		result.StatusText = "Not revoked — serial not found on CRL"
	}

	return result
}

func isHTTPS(rawURL string) bool {
	return len(rawURL) >= 8 && strings.EqualFold(rawURL[:8], "https://")
}

func isHTTPEndpoint(rawURL string) bool {
	lower := strings.ToLower(rawURL)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func isLDAPEndpoint(rawURL string) bool {
	lower := strings.ToLower(rawURL)
	return strings.HasPrefix(lower, "ldap://") || strings.HasPrefix(lower, "ldaps://")
}

// sanitizeLDAPURIForDisplay neutralizes control characters, ANSI escape bytes,
// and shell metacharacters in untrusted certificate LDAP URIs while preserving
// valid RFC 4516 LDAP URI characters (including %20 escapes, ?, =, and commas).
func sanitizeLDAPURIForDisplay(ldapURI string) string {
	var b strings.Builder
	b.Grow(len(ldapURI))
	for _, r := range ldapURI {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		switch r {
		case '"':
			b.WriteString("%22")
		case '\'':
			b.WriteString("%27")
		case '`':
			b.WriteString("%60")
		case '$':
			b.WriteString("%24")
		case '&':
			b.WriteString("%26")
		case '|':
			b.WriteString("%7C")
		case ';':
			b.WriteString("%3B")
		case '<':
			b.WriteString("%3C")
		case '>':
			b.WriteString("%3E")
		case '^':
			b.WriteString("%5E")
		case '!':
			b.WriteString("%21")
		case '\\':
			b.WriteString("%5C")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// LDAPSearchCommand generates a safe ldapsearch command for querying a CRL
// from an LDAP distribution point on Unix/OpenLDAP.
func LDAPSearchCommand(ldapURI string) string {
	safe := sanitizeLDAPURIForDisplay(ldapURI)
	return fmt.Sprintf("ldapsearch -x -H '%s' -s base certificateRevocationList", safe)
}

// WindowsCRLCommand generates a safe Windows certutil command for retrieving/verifying
// an Active Directory LDAP CRL distribution point on Windows machines.
func WindowsCRLCommand(ldapURI string) string {
	safe := sanitizeLDAPURIForDisplay(ldapURI)
	return fmt.Sprintf("certutil -URL \"%s\"", safe)
}
