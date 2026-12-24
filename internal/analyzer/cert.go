package analyzer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

var subjectAltNameOID = asn1.ObjectIdentifier{2, 5, 29, 17}

// CleanHostForVerify normalizes a target hostname or IP before X.509 SAN verification.
// Specifically, it strips surrounding IPv6 brackets and any link-local IPv6 zone
// identifier ("%en0") so x509.Certificate.VerifyHostname matches IP SANs accurately.
func CleanHostForVerify(hostname string) string {
	trimmed := strings.TrimSpace(hostname)
	if len(trimmed) >= 2 && trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']' {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.WithZone("").String()
	}
	return trimmed
}

// sameDN compares two X.509 Distinguished Names using raw DER bytes when available,
// falling back to formatted pkix.Name strings for synthetic in-memory test structs.
func sameDN(a, b pkix.Name, rawA, rawB []byte) bool {
	if len(rawA) > 0 && len(rawB) > 0 {
		return bytes.Equal(rawA, rawB)
	}
	return a.String() == b.String()
}

// isSelfSignedCert checks whether cert has matching Subject/Issuer DNs and (when
// raw DER bytes are present) verifies its own signature cryptographically so
// cross-signed root rollover certificates are not misclassified as self-signed roots.
func isSelfSignedCert(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if !sameDN(cert.Subject, cert.Issuer, cert.RawSubject, cert.RawIssuer) {
		return false
	}
	if len(cert.RawTBSCertificate) > 0 && cert.PublicKey != nil {
		return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
	}
	if len(cert.Raw) > 0 && cert.PublicKey != nil {
		return cert.CheckSignatureFrom(cert) == nil
	}
	return true
}

// extractUnhandledSANTypes inspects the raw ASN.1 SubjectAltName extension (OID 2.5.29.17)
// for GeneralName choices not exposed by Go's crypto/x509 typed slices:
// otherName [0], x400Address [3], directoryName [4], ediPartyName [5], registeredID [8].
func extractUnhandledSANTypes(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(subjectAltNameOID) {
			continue
		}
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &seq); err != nil || seq.Tag != asn1.TagSequence {
			continue
		}
		rest := seq.Bytes
		seen := make(map[string]bool)
		var types []string
		for len(rest) > 0 {
			var gn asn1.RawValue
			var err error
			rest, err = asn1.Unmarshal(rest, &gn)
			if err != nil {
				break
			}
			if gn.Class != asn1.ClassContextSpecific {
				continue
			}
			var label string
			switch gn.Tag {
			case 0:
				label = "otherName"
			case 3:
				label = "x400Address"
			case 4:
				label = "directoryName"
			case 5:
				label = "ediPartyName"
			case 8:
				label = "registeredID"
			}
			if label != "" && !seen[label] {
				seen[label] = true
				types = append(types, label)
			}
		}
		return types
	}
	return nil
}

// AnalyzeCert performs a full analysis of a single certificate.
func AnalyzeCert(cert *x509.Certificate, depth int, totalCerts int, targetHost string) CertAnalysis {
	return analyzeCertWithLeafIndex(cert, depth, 0, totalCerts, targetHost)
}

func analyzeCertWithLeafIndex(cert *x509.Certificate, depth int, leafIdx int, totalCerts int, targetHost string) CertAnalysis {
	now := time.Now()
	isLeaf := depth == leafIdx
	analysis := CertAnalysis{
		Depth:        depth,
		Role:         determineRoleWithLeaf(cert, isLeaf),
		Subject:      cert.Subject.String(),
		Issuer:       cert.Issuer.String(),
		CommonName:   cert.Subject.CommonName,
		Organization: strings.Join(cert.Subject.Organization, ", "),
		NotBefore:    cert.NotBefore,
		NotAfter:     cert.NotAfter,
		SerialNumber: fmt.Sprintf("%X", cert.SerialNumber),
		SignatureAlg: cert.SignatureAlgorithm.String(),
		IsCA:         cert.IsCA,
		RawCert:      cert,
	}

	if len(cert.DNSNames) > 0 {
		analysis.DNSNames = append([]string(nil), cert.DNSNames...)
	}
	for _, ip := range cert.IPAddresses {
		analysis.IPAddresses = append(analysis.IPAddresses, ip.String())
	}
	if len(cert.EmailAddresses) > 0 {
		analysis.EmailAddresses = append([]string(nil), cert.EmailAddresses...)
	}
	for _, u := range cert.URIs {
		if u != nil {
			analysis.URIs = append(analysis.URIs, u.String())
		}
	}
	for _, rawAIA := range cert.IssuingCertificateURL {
		trimmed := strings.TrimSpace(rawAIA)
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			analysis.IssuingCertURLs = append(analysis.IssuingCertURLs, trimmed)
		}
	}
	analysis.OtherSANTypes = extractUnhandledSANTypes(cert)

	// Expiry & NotBefore validity analysis
	analysis.DaysRemaining = int(cert.NotAfter.Sub(now).Hours() / 24)
	analysis.ValidityDays = int(cert.NotAfter.Sub(cert.NotBefore).Hours() / 24)
	analysis.IsExpired = now.After(cert.NotAfter)
	analysis.IsNotYetValid = now.Before(cert.NotBefore)
	analysis.ExpiryGrade = gradeExpiry(analysis.DaysRemaining, analysis.IsExpired, analysis.IsNotYetValid)

	// Signature algorithm grading
	analysis.SignatureGrade = gradeSignatureAlg(cert.SignatureAlgorithm)

	// Key type and strength
	analysis.KeyType, analysis.KeyBits = getKeyInfo(cert)
	analysis.KeyGrade = gradeKeyStrength(analysis.KeyType, analysis.KeyBits)

	// Fingerprint
	fingerprint := sha256.Sum256(cert.Raw)
	analysis.Fingerprint = fmt.Sprintf("%X", fingerprint)

	// Self-signed check
	analysis.IsSelfSigned = isSelfSignedCert(cert)

	// Wildcard check
	analysis.IsWildcard = false
	for _, name := range cert.DNSNames {
		if strings.HasPrefix(name, "*.") {
			analysis.IsWildcard = true
			break
		}
	}
	if strings.HasPrefix(cert.Subject.CommonName, "*.") {
		analysis.IsWildcard = true
	}

	// SAN presence and hostname match (only relevant for leaf certs).
	// Modern TLS (RFC 6125 / RFC 9525 / CA-B Forum BRs) requires server leaf
	// certificates to carry DNS or IP Subject Alternative Names and forbids
	// falling back to Subject CommonName.
	if isLeaf {
		analysis.MissingSANs = len(cert.DNSNames) == 0 && len(cert.IPAddresses) == 0
		analysis.HasNonHostSANs = analysis.MissingSANs &&
			(len(analysis.URIs) > 0 || len(analysis.EmailAddresses) > 0 || len(analysis.OtherSANTypes) > 0)
		verifyHost := CleanHostForVerify(targetHost)
		if verifyHost != "" {
			analysis.HostChecked = true
			analysis.HostnameMatch = checkHostnameMatch(cert, verifyHost)
			if !analysis.HostnameMatch {
				analysis.CNOnlyMatch = checkCNMatch(cert.Subject.CommonName, verifyHost)
			}
		} else {
			analysis.HostChecked = false
			analysis.HostnameMatch = !analysis.MissingSANs
		}
	} else {
		analysis.HostnameMatch = true // Not applicable for non-leaf
	}

	// Overall grade for this cert
	analysis.OverallGrade = worstOf(analysis.ExpiryGrade, analysis.SignatureGrade, analysis.KeyGrade)
	if isLeaf && (analysis.MissingSANs || !analysis.HostnameMatch) {
		analysis.OverallGrade = WrittenInCrayon
	}
	if analysis.IsSelfSigned && isLeaf {
		analysis.OverallGrade = worst(analysis.OverallGrade, MallCopCredentials)
	}

	return analysis
}

// determineRole identifies a certificate's role in the chain.
func determineRole(cert *x509.Certificate, depth int) CertRole {
	return determineRoleWithLeaf(cert, depth == 0)
}

func determineRoleWithLeaf(cert *x509.Certificate, isLeaf bool) CertRole {
	if isLeaf {
		return RoleLeaf
	}
	if isSelfSignedCert(cert) {
		return RoleRoot
	}
	return RoleIntermediate
}

// gradeExpiry assigns a health status based on validity bounds and days remaining.
func gradeExpiry(daysLeft int, isExpired bool, isNotYetValid bool) HealthStatus {
	if isExpired || isNotYetValid {
		return WrittenInCrayon
	}
	if daysLeft <= 14 {
		return WrittenInCrayon
	}
	if daysLeft <= 30 {
		return MallCopCredentials
	}
	return MainCharacterEnergy
}

// gradeSignatureAlg grades the signature algorithm.
func gradeSignatureAlg(alg x509.SignatureAlgorithm) HealthStatus {
	switch alg {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512,
		x509.PureEd25519:
		return MainCharacterEnergy
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		return WrittenInCrayon
	case x509.MD5WithRSA, x509.MD2WithRSA:
		return WrittenInCrayon
	default:
		return MallCopCredentials
	}
}

// getKeyInfo extracts key type and bit size from a certificate.
func getKeyInfo(cert *x509.Certificate) (string, int) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		return "RSA", bits
	case *ecdsa.PublicKey:
		bits := pub.Curve.Params().BitSize
		curveName := pub.Curve.Params().Name
		return fmt.Sprintf("ECDSA %s", curveName), bits
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return "Unknown", 0
	}
}

// gradeKeyStrength grades the key strength.
func gradeKeyStrength(keyType string, bits int) HealthStatus {
	if strings.HasPrefix(keyType, "RSA") {
		if bits < 2048 {
			return WrittenInCrayon
		}
		return MainCharacterEnergy
	}
	if strings.HasPrefix(keyType, "ECDSA") {
		if bits < 256 {
			return MallCopCredentials
		}
		return MainCharacterEnergy
	}
	if keyType == "Ed25519" {
		return MainCharacterEnergy
	}
	return MallCopCredentials
}

// checkHostnameMatch strictly verifies whether the certificate's Subject
// Alternative Names (DNSNames or IPAddresses) cover the target host.
func checkHostnameMatch(cert *x509.Certificate, hostname string) bool {
	return cert.VerifyHostname(CleanHostForVerify(hostname)) == nil
}

// checkCNMatch reports whether the target hostname or IP would have matched
// the deprecated Subject CommonName field (used to diagnose CN-only fallback).
func checkCNMatch(commonName, hostname string) bool {
	commonName = strings.TrimSpace(commonName)
	hostname = CleanHostForVerify(hostname)
	if commonName == "" || hostname == "" {
		return false
	}

	if ip := net.ParseIP(hostname); ip != nil {
		cnIP := net.ParseIP(commonName)
		return cnIP != nil && ip.Equal(cnIP)
	}

	return matchHostname(strings.TrimSuffix(commonName, "."), strings.TrimSuffix(hostname, "."))
}

// matchHostname checks if a certificate name matches a hostname,
// supporting single-label wildcard matching.
func matchHostname(pattern, hostname string) bool {
	pattern = strings.ToLower(pattern)
	hostname = strings.ToLower(hostname)

	if pattern == hostname {
		return true
	}

	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".example.com"
		if strings.HasSuffix(hostname, suffix) {
			prefix := hostname[:len(hostname)-len(suffix)]
			if !strings.Contains(prefix, ".") && len(prefix) > 0 {
				return true
			}
		}
	}

	return false
}

// worstOf returns the worst health status from a list.
func worstOf(statuses ...HealthStatus) HealthStatus {
	result := MainCharacterEnergy
	for _, s := range statuses {
		if s > result {
			result = s
		}
	}
	return result
}

// worst returns the worse of two health statuses.
func worst(a, b HealthStatus) HealthStatus {
	if a > b {
		return a
	}
	return b
}
