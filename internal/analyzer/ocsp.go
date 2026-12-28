package analyzer

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/ocsp"
)

const maxOCSPResponseSize = 1 * 1024 * 1024 // 1 MB safety cap

// OCSPResult holds the result of an OCSP check.
type OCSPResult struct {
	Status       OCSPStatus `json:"status"`
	StatusText   string     `json:"status_text"`
	ProducedAt   time.Time  `json:"produced_at,omitempty"`
	ThisUpdate   time.Time  `json:"this_update,omitempty"`
	NextUpdate   time.Time  `json:"next_update,omitempty"`
	IsStale      bool       `json:"is_stale,omitempty"`
	RevokedAt    time.Time  `json:"revoked_at,omitempty"`
	RevokeReason string     `json:"revoke_reason,omitempty"`
	ResponderURL string     `json:"responder_url,omitempty"`
	Error        string     `json:"error,omitempty"`
}

// OCSPStatus represents the OCSP response status.
type OCSPStatus int

const (
	OCSPGood OCSPStatus = iota
	OCSPRevoked
	OCSPUnknown
	OCSPError
)

// CheckOCSP performs a live OCSP check for the given certificate, verifying
// both the issuer signature and target leaf CertID serial number.
func CheckOCSP(cert *x509.Certificate, issuer *x509.Certificate, timeout time.Duration) OCSPResult {
	if cert == nil || issuer == nil {
		return OCSPResult{
			Status:     OCSPError,
			StatusText: "Cannot check OCSP without certificate and issuer",
			Error:      "certificate and issuer are required",
		}
	}

	if len(cert.OCSPServer) == 0 {
		return OCSPResult{
			Status:     OCSPUnknown,
			StatusText: "No OCSP responder URL in certificate",
			Error:      "certificate does not contain an OCSP responder URL",
		}
	}

	ocspReq, err := ocsp.CreateRequest(cert, issuer, nil)
	if err != nil {
		return OCSPResult{
			Status:       OCSPError,
			StatusText:   "Failed to create OCSP request",
			ResponderURL: strings.TrimSpace(cert.OCSPServer[0]),
			Error:        err.Error(),
		}
	}

	var firstErr OCSPResult
	for _, rawURL := range cert.OCSPServer {
		res := queryOCSPEndpoint(cert, issuer, strings.TrimSpace(rawURL), ocspReq, timeout)
		if res.Status != OCSPError {
			return res
		}
		if firstErr.Error == "" {
			firstErr = res
		}
	}
	return firstErr
}

func queryOCSPEndpoint(cert, issuer *x509.Certificate, ocspURL string, ocspReq []byte, timeout time.Duration) OCSPResult {
	if err := validateRevocationEndpointURL(ocspURL); err != nil {
		return OCSPResult{
			Status:       OCSPError,
			StatusText:   "Invalid or blocked OCSP responder URL",
			ResponderURL: ocspURL,
			Error:        err.Error(),
		}
	}

	client := newRevocationHTTPClient(timeout, false, ocspURL)
	defer client.CloseIdleConnections()

	// RFC 6960 Appendix A.1.1: GET {url}/{url-encoding of base-64 of DER OCSPRequest}
	encodedReq := base64.StdEncoding.EncodeToString(ocspReq)
	getURL := strings.TrimRight(ocspURL, "/") + "/" + url.PathEscape(encodedReq)

	var resp *http.Response
	var err error
	if len(getURL) < 255 {
		resp, err = client.Get(getURL)
		if err != nil {
			return OCSPResult{
				Status:       OCSPError,
				StatusText:   "Failed to contact OCSP responder",
				ResponderURL: ocspURL,
				Error:        err.Error(),
			}
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			resp = nil
		}
	}

	if resp == nil {
		resp, err = client.Post(ocspURL, "application/ocsp-request", bytes.NewReader(ocspReq))
		if err != nil {
			return OCSPResult{
				Status:       OCSPError,
				StatusText:   "Failed to contact OCSP responder",
				ResponderURL: ocspURL,
				Error:        err.Error(),
			}
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return OCSPResult{
			Status:       OCSPError,
			StatusText:   fmt.Sprintf("OCSP responder returned HTTP %d", resp.StatusCode),
			ResponderURL: ocspURL,
			Error:        fmt.Sprintf("OCSP responder returned HTTP %d", resp.StatusCode),
		}
	}

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxOCSPResponseSize+1))
	if err != nil {
		return OCSPResult{
			Status:       OCSPError,
			StatusText:   "Failed to read OCSP response",
			ResponderURL: ocspURL,
			Error:        err.Error(),
		}
	}
	if len(respBytes) > maxOCSPResponseSize {
		return OCSPResult{
			Status:       OCSPError,
			StatusText:   "OCSP response exceeded 1 MB limit",
			ResponderURL: ocspURL,
			Error:        "OCSP response exceeded 1 MB safety limit",
		}
	}

	ocspResp, err := ocsp.ParseResponseForCert(respBytes, cert, issuer)
	if err != nil {
		return OCSPResult{
			Status:       OCSPError,
			StatusText:   "Failed to parse or verify OCSP response",
			ResponderURL: ocspURL,
			Error:        err.Error(),
		}
	}

	now := time.Now()
	result := OCSPResult{
		ResponderURL: ocspURL,
		ProducedAt:   ocspResp.ProducedAt,
		ThisUpdate:   ocspResp.ThisUpdate,
		NextUpdate:   ocspResp.NextUpdate,
	}
	if !ocspResp.NextUpdate.IsZero() && ocspResp.NextUpdate.Before(now) {
		result.IsStale = true
	}

	switch ocspResp.Status {
	case ocsp.Good:
		result.Status = OCSPGood
		if result.IsStale {
			result.StatusText = "Good (STALE — OCSP NextUpdate has passed)"
		} else {
			result.StatusText = "Good — certificate is valid and not revoked"
		}
	case ocsp.Revoked:
		result.Status = OCSPRevoked
		result.StatusText = "REVOKED — certificate has been revoked!"
		result.RevokedAt = ocspResp.RevokedAt
		result.RevokeReason = revokeReasonText(ocspResp.RevocationReason)
	case ocsp.Unknown:
		result.Status = OCSPUnknown
		result.StatusText = "Unknown — OCSP responder doesn't know about this cert"
	default:
		result.Status = OCSPError
		result.StatusText = fmt.Sprintf("Unexpected OCSP status: %d", ocspResp.Status)
	}

	return result
}

func revokeReasonText(reason int) string {
	reasons := map[int]string{
		0:  "Unspecified",
		1:  "Key Compromise",
		2:  "CA Compromise",
		3:  "Affiliation Changed",
		4:  "Superseded",
		5:  "Cessation of Operation",
		6:  "Certificate Hold",
		8:  "Remove from CRL",
		9:  "Privilege Withdrawn",
		10: "AA Compromise",
	}
	if text, ok := reasons[reason]; ok {
		return text
	}
	return fmt.Sprintf("Unknown reason (%d)", reason)
}
