package analyzer

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"time"

	"golang.org/x/crypto/ocsp"
)

// OCSPStapleResult holds the result of checking the stapled OCSP response.
type OCSPStapleResult struct {
	Present       bool       `json:"present"`
	Status        OCSPStatus `json:"status"`
	StatusText    string     `json:"status_text"`
	ProducedAt    time.Time  `json:"produced_at,omitempty"`
	ThisUpdate    time.Time  `json:"this_update,omitempty"`
	NextUpdate    time.Time  `json:"next_update,omitempty"`
	IsStale       bool       `json:"is_stale"`
	HasMustStaple bool       `json:"has_must_staple"`
	Error         string     `json:"error,omitempty"`
}

// CheckOCSPStaple inspects the OCSP response stapled to the TLS handshake.
// It parses the response, verifies both the issuer signature and target leaf
// CertID serial number, and checks freshness.
func CheckOCSPStaple(state *tls.ConnectionState, issuer *x509.Certificate, leaf *x509.Certificate) OCSPStapleResult {
	mustStaple := hasMustStaple(leaf)

	if state == nil || len(state.OCSPResponse) == 0 {
		return OCSPStapleResult{
			Present:       false,
			StatusText:    "No OCSP response stapled to handshake",
			HasMustStaple: mustStaple,
		}
	}

	if issuer == nil || leaf == nil {
		return OCSPStapleResult{
			Present:       true,
			Status:        OCSPError,
			StatusText:    "Cannot verify stapled OCSP response without leaf and issuer certificates",
			HasMustStaple: mustStaple,
			Error:         "leaf and issuer certificates are required",
		}
	}

	resp, err := ocsp.ParseResponseForCert(state.OCSPResponse, leaf, issuer)
	if err != nil {
		return OCSPStapleResult{
			Present:       true,
			Status:        OCSPError,
			StatusText:    "Failed to parse or verify stapled OCSP response",
			HasMustStaple: mustStaple,
			Error:         err.Error(),
		}
	}

	result := OCSPStapleResult{
		Present:       true,
		ProducedAt:    resp.ProducedAt,
		ThisUpdate:    resp.ThisUpdate,
		NextUpdate:    resp.NextUpdate,
		HasMustStaple: mustStaple,
	}

	if !resp.NextUpdate.IsZero() && resp.NextUpdate.Before(time.Now()) {
		result.IsStale = true
	}

	switch resp.Status {
	case ocsp.Good:
		result.Status = OCSPGood
		if result.IsStale {
			result.StatusText = "Good (STALE — stapled OCSP NextUpdate has passed)"
		} else {
			result.StatusText = "Good — stapled OCSP response confirms certificate is valid"
		}
	case ocsp.Revoked:
		result.Status = OCSPRevoked
		result.StatusText = "REVOKED — stapled OCSP response indicates certificate is revoked!"
	case ocsp.Unknown:
		result.Status = OCSPUnknown
		result.StatusText = "Unknown — stapled OCSP response status is unknown"
	default:
		result.Status = OCSPError
		result.StatusText = fmt.Sprintf("Unexpected stapled OCSP status: %d", resp.Status)
	}

	return result
}

// hasMustStaple checks whether a certificate has the OCSP Must-Staple
// extension (RFC 7633). This is the TLS Feature extension (OID 1.3.6.1.5.5.7.1.24)
// containing ASN.1 SEQUENCE OF INTEGER with feature ID 5 (status_request).
func hasMustStaple(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}

	tlsFeatureOID := asn1OID{1, 3, 6, 1, 5, 5, 7, 1, 24}

	for _, ext := range cert.Extensions {
		if ext.Id.Equal(tlsFeatureOID) {
			var features []int
			if rest, err := asn1.Unmarshal(ext.Value, &features); err == nil && len(rest) == 0 {
				for _, f := range features {
					if f == 5 {
						return true
					}
				}
			}
		}
	}
	return false
}

type asn1OID = asn1.ObjectIdentifier
