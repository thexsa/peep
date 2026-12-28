package certgen

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// Profile defines the X.509 usage profile for certificate generation and signing.
type Profile string

const (
	ProfileServer       Profile = "server"
	ProfileClient       Profile = "client"
	ProfileMTLS         Profile = "mtls"
	ProfileCodeSigning  Profile = "code-signing"
	ProfileCA           Profile = "ca"
	ProfileIntermediate Profile = "intermediate"
)

const (
	defaultRootCADays         = 3650
	defaultIntermediateCADays = 1825
	defaultLeafCertDays       = 365
	maxCertValidityDays       = 100000
	clockSkewBackdate         = 5 * time.Minute
)

// NewSerialNumber generates a cryptographically random, strictly positive
// 128-bit X.509 certificate serial number.
func NewSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for i := 0; i < 16; i++ {
		n, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, fmt.Errorf("failed to generate random serial number: %w", err)
		}
		if n.Sign() > 0 {
			return n, nil
		}
	}
	return nil, fmt.Errorf("failed to generate non-zero serial number")
}

// ComputeSKI computes a 160-bit (20-byte) Subject Key Identifier per RFC 7093
// Method 1 (leftmost 160 bits of SHA-256 over the ASN.1 subjectPublicKey bit string).
func ComputeSKI(pub crypto.PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, fmt.Errorf("cannot compute SubjectKeyId for nil public key")
	}
	spkiDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key for SubjectKeyId: %w", err)
	}

	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(spkiDER, &spki); err != nil {
		return nil, fmt.Errorf("failed to parse SubjectPublicKeyInfo for SubjectKeyId: %w", err)
	}

	sum := sha256.Sum256(spki.SubjectPublicKey.Bytes)
	ski := make([]byte, 20)
	copy(ski, sum[:20])
	return ski, nil
}

// CAConfig configures Root CA or Intermediate CA certificate generation.
type CAConfig struct {
	Subject               SubjectSpec
	Signer                crypto.Signer
	ParentCert            *x509.Certificate
	ParentSigner          crypto.Signer
	Days                  int
	NotBefore             time.Time
	PathLen               int
	PathLenZero           bool
	PermittedDNSDomains   []string
	ExcludedDNSDomains    []string
	CRLDistributionPoints []string
	OCSPServers           []string
	IssuingCertURLs       []string
}

// GenerateCA mints a Root CA certificate (when ParentCert == nil) or an
// Intermediate CA certificate (when ParentCert != nil).
//
// Defaults:
//   - Root CA: 3650 days, PathLen 1 (unless PathLen or PathLenZero is set).
//   - Intermediate CA: 1825 days, PathLen 0 (when PathLenZero is true or PathLen == 0).
//   - fullchainPEM: for a Root CA, its own PEM; for an Intermediate CA,
//     intermediate + parent if parent is non-root, or just the intermediate if
//     parent is a self-signed root.
func GenerateCA(cfg CAConfig) (cert *x509.Certificate, certPEM []byte, fullchainPEM []byte, err error) {
	if cfg.Signer == nil {
		return nil, nil, nil, fmt.Errorf("CA private key signer is required")
	}
	if err := ValidatePublicKeyStrength(cfg.Signer.Public(), "CA"); err != nil {
		return nil, nil, nil, err
	}
	if cfg.Days < 0 {
		return nil, nil, nil, fmt.Errorf("validity days cannot be negative (%d)", cfg.Days)
	}
	if cfg.Days > maxCertValidityDays {
		return nil, nil, nil, fmt.Errorf("validity days %d exceeds maximum permitted (%d)", cfg.Days, maxCertValidityDays)
	}

	isIntermediate := cfg.ParentCert != nil
	if isIntermediate {
		if cfg.ParentSigner == nil {
			return nil, nil, nil, fmt.Errorf("parent CA private key signer is required when generating an intermediate CA")
		}
		if !cfg.ParentCert.BasicConstraintsValid || !cfg.ParentCert.IsCA {
			return nil, nil, nil, fmt.Errorf("parent certificate %q is not a CA (BasicConstraints CA:FALSE)", cfg.ParentCert.Subject.String())
		}
		if cfg.ParentCert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, nil, nil, fmt.Errorf("parent CA certificate %q lacks KeyUsageCertSign", certLabel(cfg.ParentCert))
		}
		if !publicKeysEqual(cfg.ParentSigner.Public(), cfg.ParentCert.PublicKey) {
			return nil, nil, nil, fmt.Errorf("parent CA private key does not match parent CA certificate public key")
		}
		if cfg.ParentCert.MaxPathLenZero {
			return nil, nil, nil, fmt.Errorf("parent CA %q has pathlen:0 and cannot sign an intermediate CA", cfg.ParentCert.Subject.String())
		}
		caCheckTime := time.Now().UTC()
		if !cfg.NotBefore.IsZero() {
			caCheckTime = cfg.NotBefore.UTC()
		}
		if !cfg.ParentCert.NotBefore.IsZero() && !cfg.ParentCert.NotAfter.IsZero() && cfg.ParentCert.NotAfter.Before(cfg.ParentCert.NotBefore) {
			return nil, nil, nil, fmt.Errorf("parent CA certificate %q has invalid validity window (NotAfter %s precedes NotBefore %s)",
				certLabel(cfg.ParentCert), cfg.ParentCert.NotAfter.UTC().Format(time.RFC3339), cfg.ParentCert.NotBefore.UTC().Format(time.RFC3339))
		}
		if !cfg.ParentCert.NotAfter.IsZero() && caCheckTime.After(cfg.ParentCert.NotAfter) {
			return nil, nil, nil, fmt.Errorf("parent CA certificate %q is expired (NotAfter %s)",
				certLabel(cfg.ParentCert), cfg.ParentCert.NotAfter.UTC().Format(time.RFC3339))
		}
		if !cfg.ParentCert.NotBefore.IsZero() && caCheckTime.Before(cfg.ParentCert.NotBefore) {
			return nil, nil, nil, fmt.Errorf("parent CA certificate %q is not yet valid (NotBefore %s)",
				certLabel(cfg.ParentCert), cfg.ParentCert.NotBefore.UTC().Format(time.RFC3339))
		}
	}

	days := cfg.Days
	if days == 0 {
		if isIntermediate {
			days = defaultIntermediateCADays
		} else {
			days = defaultRootCADays
		}
	}

	notBefore := cfg.NotBefore
	if notBefore.IsZero() {
		notBefore = time.Now().UTC().Add(-clockSkewBackdate)
	}
	notAfter := notBefore.UTC().AddDate(0, 0, days)

	serial, err := NewSerialNumber()
	if err != nil {
		return nil, nil, nil, err
	}

	ski, err := ComputeSKI(cfg.Signer.Public())
	if err != nil {
		return nil, nil, nil, err
	}

	subj := cfg.Subject
	if strings.TrimSpace(subj.CommonName) == "" {
		if org := strings.TrimSpace(subj.Organization); org != "" {
			if isIntermediate {
				subj.CommonName = org + " Intermediate CA"
			} else {
				subj.CommonName = org + " Root CA"
			}
		} else if isIntermediate {
			subj.CommonName = "peep Local Intermediate CA"
		} else {
			subj.CommonName = "peep Local Root CA"
		}
	}

	maxPathLen, maxPathLenZero, err := resolveCAPathLen(cfg, isIntermediate)
	if err != nil {
		return nil, nil, nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subj.ToPKIX(),
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            maxPathLen,
		MaxPathLenZero:        maxPathLenZero,
		SubjectKeyId:          ski,
		CRLDistributionPoints: cleanStringSlice(cfg.CRLDistributionPoints),
		OCSPServer:            cleanStringSlice(cfg.OCSPServers),
		IssuingCertificateURL: cleanStringSlice(cfg.IssuingCertURLs),
	}

	if permitted := cleanStringSlice(cfg.PermittedDNSDomains); len(permitted) > 0 {
		tmpl.PermittedDNSDomains = permitted
		tmpl.PermittedDNSDomainsCritical = true
	}
	if excluded := cleanStringSlice(cfg.ExcludedDNSDomains); len(excluded) > 0 {
		tmpl.ExcludedDNSDomains = excluded
		tmpl.PermittedDNSDomainsCritical = true
	}

	var (
		issuerCert   *x509.Certificate
		issuerSigner crypto.Signer
	)

	if isIntermediate {
		issuerCert = cfg.ParentCert
		issuerSigner = cfg.ParentSigner
		if len(cfg.ParentCert.SubjectKeyId) > 0 {
			tmpl.AuthorityKeyId = append([]byte(nil), cfg.ParentCert.SubjectKeyId...)
		} else {
			aki, akiErr := ComputeSKI(cfg.ParentCert.PublicKey)
			if akiErr != nil {
				return nil, nil, nil, akiErr
			}
			tmpl.AuthorityKeyId = aki
		}
	} else {
		issuerCert = tmpl
		issuerSigner = cfg.Signer
		tmpl.AuthorityKeyId = append([]byte(nil), ski...)
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuerCert, cfg.Signer.Public(), issuerSigner)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to create CA certificate: %w", err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to parse generated CA certificate: %w", err)
	}

	certPEM = encodeCertPEM(cert)
	if isIntermediate && !isSelfSignedCert(cfg.ParentCert) {
		var buf bytes.Buffer
		buf.Write(certPEM)
		buf.Write(encodeCertPEM(cfg.ParentCert))
		fullchainPEM = buf.Bytes()
	} else {
		fullchainPEM = append([]byte(nil), certPEM...)
	}

	return cert, certPEM, fullchainPEM, nil
}

func resolveCAPathLen(cfg CAConfig, isIntermediate bool) (maxPathLen int, maxPathLenZero bool, err error) {
	if cfg.PathLen < -1 {
		return 0, false, fmt.Errorf("invalid pathlen %d: must be -1 (unconstrained) or >= 0", cfg.PathLen)
	}
	if isIntermediate {
		switch {
		case cfg.PathLenZero || cfg.PathLen == 0:
			maxPathLen = 0
			maxPathLenZero = true
		case cfg.PathLen > 0:
			maxPathLen = cfg.PathLen
			maxPathLenZero = false
		default:
			maxPathLen = -1
			maxPathLenZero = false
		}

		// Enforce parent pathLenConstraint when parent is constrained.
		if cfg.ParentCert.MaxPathLen > 0 {
			if maxPathLen < 0 {
				return 0, false, fmt.Errorf("cannot create unconstrained intermediate CA under parent CA with pathlen:%d", cfg.ParentCert.MaxPathLen)
			}
			if maxPathLen >= cfg.ParentCert.MaxPathLen {
				return 0, false, fmt.Errorf("intermediate CA pathlen:%d must be less than parent CA pathlen:%d", maxPathLen, cfg.ParentCert.MaxPathLen)
			}
		}
		return maxPathLen, maxPathLenZero, nil
	}

	// Root CA defaults to pathlen:1 unless explicitly overridden.
	switch {
	case cfg.PathLenZero:
		return 0, true, nil
	case cfg.PathLen > 0:
		return cfg.PathLen, false, nil
	case cfg.PathLen < 0:
		return -1, false, nil
	default:
		return 1, false, nil
	}
}

func isSelfSignedCert(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if len(cert.RawSubject) > 0 && len(cert.RawIssuer) > 0 {
		if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
			return false
		}
	} else if cert.Subject.String() != cert.Issuer.String() {
		return false
	}
	if len(cert.RawTBSCertificate) > 0 && cert.PublicKey != nil {
		return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
	}
	return true
}

func encodeCertPEM(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})
}

func cleanStringSlice(in []string) []string {
	var out []string
	for _, s := range in {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
