package acme

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxARIResponseBytes = 64 * 1024

// ARIWindow represents the RFC 9773 suggested renewal window.
type ARIWindow struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// ARIResponse holds parsed RFC 9773 ACME Renewal Information for a certificate.
type ARIResponse struct {
	CertID          string        `json:"cert_id"`
	SuggestedWindow ARIWindow     `json:"suggestedWindow"`
	ExplanationURL  string        `json:"explanationURL,omitempty"`
	RetryAfter      time.Duration `json:"-"`
}

type ariResponseJSON struct {
	CertID            string    `json:"cert_id"`
	SuggestedWindow   ARIWindow `json:"suggestedWindow"`
	ExplanationURL    string    `json:"explanationURL,omitempty"`
	RetryAfterSeconds int64     `json:"retry_after_seconds,omitempty"`
}

// MarshalJSON encodes ARIResponse with RetryAfter serialized as integer seconds
// under "retry_after_seconds" (never Go time.Duration nanoseconds).
func (r ARIResponse) MarshalJSON() ([]byte, error) {
	var secs int64
	if r.RetryAfter > 0 {
		secs = int64(math.Round(r.RetryAfter.Seconds()))
	}
	return json.Marshal(ariResponseJSON{
		CertID:            r.CertID,
		SuggestedWindow:   r.SuggestedWindow,
		ExplanationURL:    r.ExplanationURL,
		RetryAfterSeconds: secs,
	})
}

// UnmarshalJSON decodes an RFC 9773 ARI payload and optional retry_after_seconds field.
func (r *ARIResponse) UnmarshalJSON(data []byte) error {
	var aux ariResponseJSON
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	r.CertID = aux.CertID
	r.SuggestedWindow = aux.SuggestedWindow
	r.ExplanationURL = aux.ExplanationURL
	if aux.RetryAfterSeconds > 0 {
		r.RetryAfter = time.Duration(aux.RetryAfterSeconds) * time.Second
	} else {
		r.RetryAfter = 0
	}
	return nil
}

// ComputeCertID builds the exact RFC 9773 Section 4.1 ARI CertID:
//
//	base64url_nopad(AuthorityKeyId) + "." + base64url_nopad(DER_INTEGER_VALUE_BYTES(SerialNumber))
//
// Leading zero padding bytes required by ASN.1 DER two's-complement encoding of positive
// serial numbers (high bit set) are preserved faithfully.
func ComputeCertID(cert *x509.Certificate) (string, error) {
	if cert == nil {
		return "", fmt.Errorf("cannot compute ARI CertID: certificate is nil")
	}
	if len(cert.AuthorityKeyId) == 0 {
		return "", fmt.Errorf("cannot compute ARI CertID: certificate has no Authority Key Identifier (AKI)")
	}
	if cert.SerialNumber == nil {
		return "", fmt.Errorf("cannot compute ARI CertID: certificate has nil serial number")
	}

	serialDER, err := asn1.Marshal(cert.SerialNumber)
	if err != nil {
		return "", fmt.Errorf("marshal certificate serial number to DER: %w", err)
	}
	var rawInt asn1.RawValue
	if _, err := asn1.Unmarshal(serialDER, &rawInt); err != nil {
		return "", fmt.Errorf("extract DER integer value bytes for serial number: %w", err)
	}
	if rawInt.Class != asn1.ClassUniversal || rawInt.Tag != asn1.TagInteger || len(rawInt.Bytes) == 0 {
		return "", fmt.Errorf("unexpected ASN.1 structure for certificate serial number")
	}

	akiPart := base64.RawURLEncoding.EncodeToString(cert.AuthorityKeyId)
	serialPart := base64.RawURLEncoding.EncodeToString(rawInt.Bytes)
	return akiPart + "." + serialPart, nil
}

// FetchRenewalInfo queries the ACME CA's RFC 9773 renewalInfo endpoint for cert.
// If the CA directory does not advertise "renewalInfo", FetchRenewalInfo returns (nil, nil).
func FetchRenewalInfo(ctx context.Context, httpClient *http.Client, directoryURL string, cert *x509.Certificate) (*ARIResponse, error) {
	allowInsecure := strings.HasPrefix(strings.ToLower(strings.TrimSpace(directoryURL)), "http://")
	return fetchRenewalInfo(ctx, httpClient, directoryURL, cert, allowInsecure)
}

func fetchRenewalInfo(ctx context.Context, httpClient *http.Client, directoryURL string, cert *x509.Certificate, allowInsecure bool) (*ARIResponse, error) {
	if strings.TrimSpace(directoryURL) == "" {
		return nil, fmt.Errorf("directory URL is required for ARI lookup")
	}
	if cert == nil {
		return nil, fmt.Errorf("certificate is required for ARI lookup")
	}
	if err := ValidateDirectoryURL(directoryURL, allowInsecure); err != nil {
		return nil, fmt.Errorf("invalid directory URL for ARI lookup: %w", err)
	}
	if httpClient == nil {
		var err error
		httpClient, err = BuildHTTPClient("", 15*time.Second)
		if err != nil {
			return nil, fmt.Errorf("build HTTP client for ARI: %w", err)
		}
		defer httpClient.CloseIdleConnections()
	}

	renewalInfoURL, err := fetchRenewalInfoURL(ctx, httpClient, directoryURL)
	if err != nil {
		return nil, fmt.Errorf("fetch ACME directory for ARI: %w", err)
	}
	if renewalInfoURL == "" {
		return nil, nil
	}
	if err := ValidateDirectoryURL(renewalInfoURL, allowInsecure); err != nil {
		return nil, fmt.Errorf("invalid CA renewalInfo URL: %w", err)
	}

	certID, err := ComputeCertID(cert)
	if err != nil {
		return nil, err
	}

	endpoint := strings.TrimRight(renewalInfoURL, "/") + "/" + certID
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("create ARI request: %w", err)
	}
	req.Header.Set("User-Agent", defaultUserAgent)
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query ARI endpoint %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxARIResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read ARI response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ARI endpoint returned HTTP %d", resp.StatusCode)
	}

	var parsed ARIResponse
	if err := json.Unmarshal(bytes.TrimSpace(body), &parsed); err != nil {
		return nil, fmt.Errorf("decode ARI JSON response: %w", err)
	}
	parsed.CertID = certID
	if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
		parsed.RetryAfter = parseRetryAfterHeader(ra, time.Now())
	}
	return &parsed, nil
}

func parseRetryAfterHeader(val string, now time.Time) time.Duration {
	if secs, err := strconv.Atoi(val); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(val); err == nil {
		if d := t.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

// ARISelectedTime picks a deterministic RFC 9773 renewal timestamp within ari.SuggestedWindow
// seeded by the certificate's SHA-256 hash so large fleets spread load across the window.
func ARISelectedTime(cert *x509.Certificate, ari *ARIResponse) time.Time {
	if ari == nil || ari.SuggestedWindow.Start.IsZero() {
		return time.Time{}
	}
	start := ari.SuggestedWindow.Start
	end := ari.SuggestedWindow.End
	if end.IsZero() || !end.After(start) {
		return start
	}
	span := end.Sub(start)
	var seed []byte
	if cert != nil && len(cert.Raw) > 0 {
		sum := sha256.Sum256(cert.Raw)
		seed = sum[:]
	} else {
		sum := sha256.Sum256([]byte(ari.CertID))
		seed = sum[:]
	}
	frac := float64(binary.BigEndian.Uint64(seed[:8])) / float64(math.MaxUint64)
	return start.Add(time.Duration(frac * float64(span)))
}

// ShouldRenew evaluates whether cert should be renewed at time now using RFC 9773 ARI
// (when available) and the configured renewBeforeSpec (percentage like "33%" or duration
// like "30d" / "720h"). Returns (true/false, human-readable reason).
func ShouldRenew(cert *x509.Certificate, renewBeforeSpec string, ari *ARIResponse, now time.Time) (bool, string) {
	if cert == nil {
		return true, "no existing certificate found"
	}
	if now.IsZero() {
		now = time.Now()
	}
	if !now.Before(cert.NotAfter) {
		return true, fmt.Sprintf("certificate expired on %s", cert.NotAfter.UTC().Format(time.RFC3339))
	}

	// RFC 9773 Section 4.2 ARI check: select a deterministic renewal time within
	// SuggestedWindow so fleets spread load across the window while still honoring
	// emergency reissuance / elapsed windows ahead of static thresholds.
	var ariSelected time.Time
	if ari != nil && !ari.SuggestedWindow.Start.IsZero() {
		ariSelected = ARISelectedTime(cert, ari)
		if !ariSelected.IsZero() && !now.Before(ariSelected) {
			reason := fmt.Sprintf("ARI early renewal window active (selected %s, window starts %s)",
				ariSelected.UTC().Format(time.RFC3339),
				ari.SuggestedWindow.Start.UTC().Format(time.RFC3339))
			if ari.ExplanationURL != "" {
				reason += fmt.Sprintf(" [%s]", ari.ExplanationURL)
			}
			return true, reason
		}
	}

	spec := strings.TrimSpace(renewBeforeSpec)
	if spec == "" {
		spec = "33%"
	}

	remaining := cert.NotAfter.Sub(now)
	daysRem := int(math.Floor(remaining.Hours() / 24.0))

	if strings.HasSuffix(spec, "%") {
		pctStr := strings.TrimSpace(strings.TrimSuffix(spec, "%"))
		pct, err := strconv.ParseFloat(pctStr, 64)
		if err != nil || math.IsNaN(pct) || math.IsInf(pct, 0) || pct <= 0 || pct >= 100 {
			pct = 33.0
			spec = "33%"
		}
		lifetime := cert.NotAfter.Sub(cert.NotBefore)
		if lifetime <= 0 {
			return true, "certificate has non-positive validity lifetime"
		}
		threshold := time.Duration(float64(lifetime) * (pct / 100.0))
		if remaining <= threshold {
			return true, fmt.Sprintf("%s remaining (<= %s of %s lifetime)",
				formatRemainingShort(remaining), spec, formatRemainingShort(lifetime))
		}
		nextAtTime := cert.NotAfter.Add(-threshold).UTC()
		if !ariSelected.IsZero() && ariSelected.Before(nextAtTime) {
			return false, fmt.Sprintf("%d days remaining (next ARI renewal at %s)", daysRem, ariSelected.UTC().Format(time.RFC3339))
		}
		return false, fmt.Sprintf("%d days remaining (next renewal at %s)", daysRem, nextAtTime.Format(time.RFC3339))
	}

	threshold, err := ParseHumanDuration(spec)
	if err != nil || threshold <= 0 {
		threshold = 30 * 24 * time.Hour
		spec = "30d"
	}
	if remaining <= threshold {
		return true, fmt.Sprintf("%s remaining (<= %s threshold)", formatRemainingShort(remaining), spec)
	}
	nextAtTime := cert.NotAfter.Add(-threshold).UTC()
	if !ariSelected.IsZero() && ariSelected.Before(nextAtTime) {
		return false, fmt.Sprintf("%d days remaining (next ARI renewal at %s)", daysRem, ariSelected.UTC().Format(time.RFC3339))
	}
	return false, fmt.Sprintf("%d days remaining (next renewal at %s)", daysRem, nextAtTime.Format(time.RFC3339))
}

func formatRemainingShort(d time.Duration) string {
	if d < 48*time.Hour {
		hours := math.Max(0, d.Hours())
		if hours < 2 {
			return fmt.Sprintf("%d minutes", int(math.Max(0, d.Minutes())))
		}
		return fmt.Sprintf("%.1f hours", hours)
	}
	days := int(math.Floor(d.Hours() / 24.0))
	if days == 1 {
		return "1 day"
	}
	return fmt.Sprintf("%d days", days)
}
