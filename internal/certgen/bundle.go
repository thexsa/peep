package certgen

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"fmt"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// OrderChainWire sorts an arbitrary certificate slice into guaranteed RFC 5246/8446
// TLS wire order (leaf -> issuing intermediate -> ...), deduplicating identical
// certificates and stripping self-signed root CAs unless includeRoot is true.
// A standalone self-signed leaf certificate is always preserved.
func OrderChainWire(certs []*x509.Certificate, includeRoot bool) ([]*x509.Certificate, error) {
	unique := make([]*x509.Certificate, 0, len(certs))
	for _, c := range certs {
		if c == nil {
			continue
		}
		dup := false
		for _, existing := range unique {
			if existing.Equal(c) {
				dup = true
				break
			}
		}
		if !dup {
			unique = append(unique, c)
		}
	}

	if len(unique) == 0 {
		return nil, fmt.Errorf("cannot order empty certificate list")
	}
	if len(unique) == 1 {
		return []*x509.Certificate{unique[0]}, nil
	}

	leafIdx, err := selectChainStartIndex(unique)
	if err != nil {
		return nil, err
	}

	used := make([]bool, len(unique))
	ordered := make([]*x509.Certificate, 0, len(unique))
	curIdx := leafIdx

	for {
		cur := unique[curIdx]
		used[curIdx] = true

		// Strip trailing self-signed root unless includeRoot is requested.
		if len(ordered) > 0 && cur.IsCA && isSelfSignedCert(cur) {
			if includeRoot {
				ordered = append(ordered, cur)
			}
			break
		}

		ordered = append(ordered, cur)

		if isSelfSignedCert(cur) {
			break
		}

		nextIdx := findNextIssuerIndex(cur, unique, used)
		if nextIdx < 0 {
			break
		}
		curIdx = nextIdx
	}

	// Verify that no disconnected or unrelated certificates remain unchained.
	for i, c := range unique {
		if used[i] {
			continue
		}
		// Allow an unlinked self-signed root only if it actually signed the top cert
		// (already handled above via used[i]), so any remaining unused cert is unrelated
		// or failed signature verification (e.g. wrong/re-keyed intermediate).
		return nil, fmt.Errorf("certificate %q is not cryptographically linked to the chain starting from %q",
			certLabel(c), certLabel(unique[leafIdx]))
	}

	return ordered, nil
}

// BuildFullchainPEM orders certs into RFC 5246/8446 wire order and encodes them as PEM.
// Self-signed root certificates are excluded unless includeRoot is true.
func BuildFullchainPEM(certs []*x509.Certificate, includeRoot bool) ([]byte, error) {
	ordered, err := OrderChainWire(certs, includeRoot)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	for _, c := range ordered {
		buf.Write(encodeCertPEM(c))
	}
	return buf.Bytes(), nil
}

// VerifyPrivateKeyMatchesCert verifies that signer's public key cryptographically
// matches cert's public key, returning a descriptive error on mismatch.
func VerifyPrivateKeyMatchesCert(signer crypto.Signer, cert *x509.Certificate) error {
	if signer == nil {
		return fmt.Errorf("private key signer is required")
	}
	if cert == nil {
		return fmt.Errorf("certificate is required for private key verification")
	}
	if !publicKeysEqual(signer.Public(), cert.PublicKey) {
		return fmt.Errorf("private key does not match leaf certificate %q", certLabel(cert))
	}
	return nil
}

// BuildHAProxyPEM builds a combined HAProxy PEM bundle containing the wire-order
// fullchain (excluding self-signed root) followed by the unencrypted PKCS#8 private key.
// Callers must write this output with restrictive 0600 permissions and zero the buffer after use.
func BuildHAProxyPEM(certs []*x509.Certificate, signer crypto.Signer) ([]byte, error) {
	if signer == nil {
		return nil, fmt.Errorf("private key signer is required to build HAProxy PEM bundle")
	}
	ordered, err := OrderChainWire(certs, false)
	if err != nil {
		return nil, err
	}
	if !publicKeysEqual(signer.Public(), ordered[0].PublicKey) {
		return nil, fmt.Errorf("private key does not match leaf certificate %q", certLabel(ordered[0]))
	}

	keyPEM, err := EncodePrivateKeyPEM(signer, KeyFormatPKCS8, nil)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(keyPEM)

	var buf bytes.Buffer
	for _, c := range ordered {
		buf.Write(encodeCertPEM(c))
	}
	buf.Write(keyPEM)
	return buf.Bytes(), nil
}

// BuildDER returns a safe copy of cert's raw ASN.1 DER bytes.
func BuildDER(cert *x509.Certificate) []byte {
	if cert == nil || len(cert.Raw) == 0 {
		return nil
	}
	out := make([]byte, len(cert.Raw))
	copy(out, cert.Raw)
	return out
}

// BuildPKCS12 encodes a leaf certificate, optional CA chain, and private key into a
// DER-encoded PKCS#12 (.p12/.pfx) archive.
//
// Encoding profiles:
//   - password == "": pkcs12.Passwordless (no encryption or MAC)
//   - legacy == true: pkcs12.LegacyDES (3DES + HMAC-SHA-1 for older Windows/Java/F5)
//   - default:        pkcs12.Modern2023 (PBES2 PBKDF2-HMAC-SHA256 + AES-256-CBC + HMAC-SHA-256)
func BuildPKCS12(certs []*x509.Certificate, signer crypto.Signer, password string, legacy bool) ([]byte, error) {
	if signer == nil {
		return nil, fmt.Errorf("private key signer is required to build PKCS#12 bundle")
	}
	ordered, err := OrderChainWire(certs, true)
	if err != nil {
		return nil, err
	}
	leaf := ordered[0]
	if !publicKeysEqual(signer.Public(), leaf.PublicKey) {
		return nil, fmt.Errorf("private key does not match leaf certificate %q", certLabel(leaf))
	}
	var caCerts []*x509.Certificate
	if len(ordered) > 1 {
		caCerts = ordered[1:]
	}

	var encoder *pkcs12.Encoder
	switch {
	case password == "":
		encoder = pkcs12.Passwordless
	case legacy:
		encoder = pkcs12.LegacyDES
	default:
		encoder = pkcs12.Modern2023
	}

	pfxData, err := encoder.Encode(signer, leaf, caCerts, password)
	if err != nil {
		return nil, fmt.Errorf("failed to encode PKCS#12 archive: %w", err)
	}
	return pfxData, nil
}

func selectChainStartIndex(certs []*x509.Certificate) (int, error) {
	// Identify all non-CA leaf candidates.
	var nonCAIndices []int
	for i, c := range certs {
		if !c.IsCA {
			nonCAIndices = append(nonCAIndices, i)
		}
	}
	if len(nonCAIndices) == 1 {
		return nonCAIndices[0], nil
	}
	if len(nonCAIndices) > 1 {
		return -1, fmt.Errorf("ambiguous certificate bundle: found %d end-entity leaf certificates", len(nonCAIndices))
	}

	// All certificates in the bundle are CAs (e.g. intermediate + root):
	// pick the certificate that did not sign any other certificate in the set.
	var lowest []int
	for i, candidate := range certs {
		signedOther := false
		for j, other := range certs {
			if i == j {
				continue
			}
			if other.CheckSignatureFrom(candidate) == nil {
				signedOther = true
				break
			}
		}
		if !signedOther {
			lowest = append(lowest, i)
		}
	}
	if len(lowest) == 1 {
		return lowest[0], nil
	}
	if len(lowest) > 1 {
		return -1, fmt.Errorf("ambiguous CA bundle: multiple unrelated CA certificates found")
	}
	return 0, nil
}

func findNextIssuerIndex(child *x509.Certificate, certs []*x509.Certificate, used []bool) int {
	bestIdx := -1
	bestScore := -1

	for i, cand := range certs {
		if used[i] || cand.Equal(child) {
			continue
		}
		if child.CheckSignatureFrom(cand) != nil {
			continue
		}

		score := 0
		if len(child.AuthorityKeyId) > 0 && bytes.Equal(child.AuthorityKeyId, cand.SubjectKeyId) {
			score += 4
		}
		if cand.IsCA {
			score += 2
		}
		// Prefer non-self-signed intermediate over a cross-signed root if both verify.
		if !isSelfSignedCert(cand) {
			score += 1
		}

		if score > bestScore {
			bestScore = score
			bestIdx = i
		}
	}
	return bestIdx
}

func certLabel(c *x509.Certificate) string {
	if c == nil {
		return "<nil>"
	}
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	if s := c.Subject.String(); s != "" {
		return s
	}
	return fmt.Sprintf("serial %X", c.SerialNumber)
}
