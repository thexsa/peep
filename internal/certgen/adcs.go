package certgen

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
	"strings"
)

// FormatADCSAttributes formats a SANSet into Microsoft AD CS Web Enrollment
// (certsrv) Additional Attributes syntax, e.g.:
//
//	san:dns=*.apps.example.com&dns=apps.example.com&ipaddress=192.0.2.10
//
// Any SAN entry containing unsafe AD CS attribute delimiters ('&', '='), CR/LF,
// or control characters is omitted to prevent attribute injection.
// Returns an empty string when no safe SAN entries are present.
func FormatADCSAttributes(sans SANSet) string {
	attrs, _ := formatADCSAttributesWithOmitted(sans)
	return attrs
}

func isSafeADCSSANValue(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '&' || r == '=' {
			return false
		}
	}
	return true
}

func formatADCSAttributesWithOmitted(sans SANSet) (attrs string, omitted int) {
	var parts []string

	seenDNS := make(map[string]bool)
	for _, d := range sans.DNSNames {
		if d == "" {
			continue
		}
		if !isSafeADCSSANValue(d) {
			omitted++
			continue
		}
		d = strings.TrimSpace(d)
		if d != "" && !seenDNS[d] {
			seenDNS[d] = true
			parts = append(parts, "dns="+d)
		}
	}

	seenIP := make(map[string]bool)
	for _, ip := range sans.IPAddresses {
		if ip == nil {
			continue
		}
		s := canonicalIP(ip).String()
		if s == "" {
			continue
		}
		if !isSafeADCSSANValue(s) {
			omitted++
			continue
		}
		if !seenIP[s] {
			seenIP[s] = true
			parts = append(parts, "ipaddress="+s)
		}
	}
	for _, ipStr := range sans.IPAddressStrings {
		if ipStr == "" {
			continue
		}
		if !isSafeADCSSANValue(ipStr) {
			omitted++
			continue
		}
		s := strings.TrimSpace(ipStr)
		if s != "" && !seenIP[s] {
			seenIP[s] = true
			parts = append(parts, "ipaddress="+s)
		}
	}

	seenURI := make(map[string]bool)
	for _, u := range sans.URIs {
		if u == nil {
			continue
		}
		raw := u.String()
		if raw == "" {
			continue
		}
		if !isSafeADCSSANValue(raw) {
			omitted++
			continue
		}
		s := strings.TrimSpace(raw)
		if s != "" && !seenURI[s] {
			seenURI[s] = true
			parts = append(parts, "url="+s)
		}
	}
	for _, uStr := range sans.URIStrings {
		if uStr == "" {
			continue
		}
		if !isSafeADCSSANValue(uStr) {
			omitted++
			continue
		}
		s := strings.TrimSpace(uStr)
		if s != "" && !seenURI[s] {
			seenURI[s] = true
			parts = append(parts, "url="+s)
		}
	}

	seenEmail := make(map[string]bool)
	for _, e := range sans.EmailAddresses {
		if e == "" {
			continue
		}
		if !isSafeADCSSANValue(e) {
			omitted++
			continue
		}
		e = strings.TrimSpace(e)
		if e != "" && !seenEmail[e] {
			seenEmail[e] = true
			parts = append(parts, "email="+e)
		}
	}

	if len(parts) == 0 {
		return "", omitted
	}
	return "san:" + strings.Join(parts, "&"), omitted
}

// DetectKeyAlgorithm maps an existing certificate's public key to the matching
// peep gen KeyAlgorithm. Weak RSA keys (< 2048 bits) or weak ECDSA curves
// (< 256 bits) are cleanly upgraded to rsa-2048 or ecdsa-p256 and reported via note.
func DetectKeyAlgorithm(pub crypto.PublicKey) (alg KeyAlgorithm, note string, err error) {
	if pub == nil {
		return "", "", fmt.Errorf("cannot detect key algorithm from nil public key")
	}

	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return "", "", fmt.Errorf("invalid ECDSA public key")
		}
		switch k.Curve {
		case elliptic.P256():
			return KeyAlgECDSAP256, "", nil
		case elliptic.P384():
			return KeyAlgECDSAP384, "", nil
		case elliptic.P521():
			return KeyAlgECDSAP521, "", nil
		default:
			bits := k.Curve.Params().BitSize
			name := k.Curve.Params().Name
			if bits < 256 {
				return KeyAlgECDSAP256, fmt.Sprintf("cloned certificate uses weak ECDSA curve %s (%d-bit); upgraded to %s", name, bits, KeyAlgECDSAP256), nil
			}
			return "", "", fmt.Errorf("unsupported ECDSA curve %s (%d-bit)", name, bits)
		}

	case ed25519.PublicKey:
		return KeyAlgEd25519, "", nil

	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return "", "", fmt.Errorf("invalid RSA public key")
		}
		bits := k.N.BitLen()
		switch {
		case bits < 2048:
			return KeyAlgRSA2048, fmt.Sprintf("cloned certificate uses weak RSA %d-bit key; upgraded to %s", bits, KeyAlgRSA2048), nil
		case bits == 2048:
			return KeyAlgRSA2048, "", nil
		case bits == 3072:
			return KeyAlgRSA3072, "", nil
		case bits == 4096:
			return KeyAlgRSA4096, "", nil
		case bits < 3072:
			return KeyAlgRSA3072, fmt.Sprintf("cloned certificate uses non-standard RSA %d-bit key; mapped to %s", bits, KeyAlgRSA3072), nil
		default:
			return KeyAlgRSA4096, fmt.Sprintf("cloned certificate uses non-standard RSA %d-bit key; mapped to %s", bits, KeyAlgRSA4096), nil
		}

	default:
		return "", "", fmt.Errorf("unsupported public key algorithm %T", pub)
	}
}
