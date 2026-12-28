package certgen

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"strings"
	"time"
)

// CertConfig configures self-signed or CA-signed end-entity certificate generation.
type CertConfig struct {
	Subject               SubjectSpec
	SANs                  SANSet
	Profile               Profile
	Signer                crypto.Signer
	Days                  int
	NotBefore             time.Time
	CRLDistributionPoints []string
	OCSPServers           []string
	IssuingCertURLs       []string
}

// SignConfig configures signing an existing PKCS#10 CSR with a CA certificate and key.
type SignConfig struct {
	CSR                   *x509.CertificateRequest
	Subject               *SubjectSpec
	SANs                  *SANSet
	Profile               Profile
	Days                  int
	NotBefore             time.Time
	CACert                *x509.Certificate
	CASigner              crypto.Signer
	ExtraChain            []*x509.Certificate
	CRLDistributionPoints []string
	OCSPServers           []string
	IssuingCertURLs       []string
}

// GenerateSelfSigned mints a self-signed end-entity certificate.
// Default profile is "server" and default validity is 365 days.
// For "server" and "mtls" profiles, at least one DNS or IP SAN is required.
func GenerateSelfSigned(cfg CertConfig) (cert *x509.Certificate, certPEM []byte, err error) {
	if cfg.Signer == nil {
		return nil, nil, fmt.Errorf("private key signer is required")
	}
	if err := ValidatePublicKeyStrength(cfg.Signer.Public(), "certificate"); err != nil {
		return nil, nil, err
	}
	if cfg.Days < 0 {
		return nil, nil, fmt.Errorf("validity days cannot be negative (%d)", cfg.Days)
	}
	if cfg.Days > maxCertValidityDays {
		return nil, nil, fmt.Errorf("validity days %d exceeds maximum permitted (%d)", cfg.Days, maxCertValidityDays)
	}

	profile, keyUsage, extKeyUsage, err := resolveLeafProfile(cfg.Profile, cfg.Signer.Public())
	if err != nil {
		return nil, nil, err
	}

	sans, err := normalizeSANSet(cfg.SANs)
	if err != nil {
		return nil, nil, err
	}

	subj := cfg.Subject
	if strings.TrimSpace(subj.CommonName) == "" {
		subj.CommonName = sans.PrimaryHost()
	}

	if err := validateLeafIdentity(profile, subj.ToPKIX(), sans); err != nil {
		return nil, nil, err
	}

	days := cfg.Days
	if days == 0 {
		days = defaultLeafCertDays
	}
	notBefore := cfg.NotBefore
	if notBefore.IsZero() {
		notBefore = time.Now().UTC().Add(-clockSkewBackdate)
	}
	notAfter := notBefore.UTC().AddDate(0, 0, days)

	serial, err := NewSerialNumber()
	if err != nil {
		return nil, nil, err
	}
	ski, err := ComputeSKI(cfg.Signer.Public())
	if err != nil {
		return nil, nil, err
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subj.ToPKIX(),
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              keyUsage,
		ExtKeyUsage:           extKeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        append([]byte(nil), ski...),
		DNSNames:              sans.DNSNames,
		IPAddresses:           sans.IPAddresses,
		URIs:                  sans.URIs,
		EmailAddresses:        sans.EmailAddresses,
		CRLDistributionPoints: cleanStringSlice(cfg.CRLDistributionPoints),
		OCSPServer:            cleanStringSlice(cfg.OCSPServers),
		IssuingCertificateURL: cleanStringSlice(cfg.IssuingCertURLs),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, cfg.Signer.Public(), cfg.Signer)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create self-signed certificate: %w", err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse self-signed certificate: %w", err)
	}
	return cert, encodeCertPEM(cert), nil
}

// SignCSR signs a PKCS#10 CSR with CACert/CASigner and builds a guaranteed
// wire-order fullchainPEM (leaf -> intermediate(s), excluding self-signed root).
//
// Security invariants enforced:
//   - CACert.IsCA must be true and CASigner must match CACert.PublicKey.
//   - CSR Proof-of-Possession signature is cryptographically verified.
//   - Raw CSR extensions are never copied blindly; BasicConstraintsValid=true
//     and IsCA=false are always strictly enforced (blocking CSR CA:TRUE injection).
func SignCSR(cfg SignConfig) (cert *x509.Certificate, certPEM []byte, fullchainPEM []byte, err error) {
	if cfg.CSR == nil {
		return nil, nil, nil, fmt.Errorf("CSR is required")
	}
	if cfg.CACert == nil {
		return nil, nil, nil, fmt.Errorf("signing CA certificate is required")
	}
	if cfg.CASigner == nil {
		return nil, nil, nil, fmt.Errorf("signing CA private key is required")
	}
	if !cfg.CACert.BasicConstraintsValid || !cfg.CACert.IsCA {
		return nil, nil, nil, fmt.Errorf("signing certificate %q is not a CA (BasicConstraints CA:FALSE)", cfg.CACert.Subject.String())
	}
	if cfg.CACert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, nil, fmt.Errorf("signing CA certificate %q lacks KeyUsageCertSign", certLabel(cfg.CACert))
	}
	if !publicKeysEqual(cfg.CASigner.Public(), cfg.CACert.PublicKey) {
		return nil, nil, nil, fmt.Errorf("signing CA private key does not match CA certificate public key")
	}
	if err := ValidatePublicKeyStrength(cfg.CSR.PublicKey, "CSR"); err != nil {
		return nil, nil, nil, err
	}
	if err := cfg.CSR.CheckSignature(); err != nil {
		return nil, nil, nil, fmt.Errorf("CSR signature verification (Proof-of-Possession) failed: %w", err)
	}
	if cfg.Days < 0 {
		return nil, nil, nil, fmt.Errorf("validity days cannot be negative (%d)", cfg.Days)
	}
	if cfg.Days > maxCertValidityDays {
		return nil, nil, nil, fmt.Errorf("validity days %d exceeds maximum permitted (%d)", cfg.Days, maxCertValidityDays)
	}

	caCheckTime := time.Now().UTC()
	if !cfg.NotBefore.IsZero() {
		caCheckTime = cfg.NotBefore.UTC()
	}
	if !cfg.CACert.NotBefore.IsZero() && !cfg.CACert.NotAfter.IsZero() && cfg.CACert.NotAfter.Before(cfg.CACert.NotBefore) {
		return nil, nil, nil, fmt.Errorf("signing CA certificate %q has invalid validity window (NotAfter %s precedes NotBefore %s)",
			certLabel(cfg.CACert), cfg.CACert.NotAfter.UTC().Format(time.RFC3339), cfg.CACert.NotBefore.UTC().Format(time.RFC3339))
	}
	if !cfg.CACert.NotAfter.IsZero() && caCheckTime.After(cfg.CACert.NotAfter) {
		return nil, nil, nil, fmt.Errorf("signing CA certificate %q is expired (NotAfter %s)",
			certLabel(cfg.CACert), cfg.CACert.NotAfter.UTC().Format(time.RFC3339))
	}
	if !cfg.CACert.NotBefore.IsZero() && caCheckTime.Before(cfg.CACert.NotBefore) {
		return nil, nil, nil, fmt.Errorf("signing CA certificate %q is not yet valid (NotBefore %s)",
			certLabel(cfg.CACert), cfg.CACert.NotBefore.UTC().Format(time.RFC3339))
	}

	profile, keyUsage, extKeyUsage, err := resolveLeafProfile(cfg.Profile, cfg.CSR.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}

	csrSANs, err := normalizeSANSet(SANSet{
		DNSNames:       cfg.CSR.DNSNames,
		IPAddresses:    cfg.CSR.IPAddresses,
		URIs:           cfg.CSR.URIs,
		EmailAddresses: cfg.CSR.EmailAddresses,
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid SAN in CSR: %w", err)
	}

	mergedSANs := csrSANs
	if cfg.SANs != nil {
		extraSANs, normErr := normalizeSANSet(*cfg.SANs)
		if normErr != nil {
			return nil, nil, nil, normErr
		}
		mergedSANs = mergeSANSets(csrSANs, extraSANs)
	}

	subject := mergeSubjectWithOverride(cfg.CSR.Subject, cfg.Subject)
	if strings.TrimSpace(subject.CommonName) == "" {
		subject.CommonName = mergedSANs.PrimaryHost()
	}

	if err := validateLeafIdentity(profile, subject, mergedSANs); err != nil {
		return nil, nil, nil, err
	}

	if err := checkCANameConstraints(cfg.CACert, mergedSANs); err != nil {
		return nil, nil, nil, err
	}
	for _, extra := range cfg.ExtraChain {
		if extra != nil && extra.IsCA {
			if err := checkCANameConstraints(extra, mergedSANs); err != nil {
				return nil, nil, nil, err
			}
		}
	}

	days := cfg.Days
	if days == 0 {
		days = defaultLeafCertDays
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
	ski, err := ComputeSKI(cfg.CSR.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}

	var aki []byte
	if len(cfg.CACert.SubjectKeyId) > 0 {
		aki = append([]byte(nil), cfg.CACert.SubjectKeyId...)
	} else {
		aki, err = ComputeSKI(cfg.CACert.PublicKey)
		if err != nil {
			return nil, nil, nil, err
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              keyUsage,
		ExtKeyUsage:           extKeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        aki,
		DNSNames:              mergedSANs.DNSNames,
		IPAddresses:           mergedSANs.IPAddresses,
		URIs:                  mergedSANs.URIs,
		EmailAddresses:        mergedSANs.EmailAddresses,
		CRLDistributionPoints: cleanStringSlice(cfg.CRLDistributionPoints),
		OCSPServer:            cleanStringSlice(cfg.OCSPServers),
		IssuingCertificateURL: cleanStringSlice(cfg.IssuingCertURLs),
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, cfg.CACert, cfg.CSR.PublicKey, cfg.CASigner)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to sign certificate from CSR: %w", err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to parse signed certificate: %w", err)
	}

	chainInputs := make([]*x509.Certificate, 0, 2+len(cfg.ExtraChain))
	chainInputs = append(chainInputs, cert, cfg.CACert)
	for _, extra := range cfg.ExtraChain {
		if extra != nil {
			chainInputs = append(chainInputs, extra)
		}
	}

	orderedChain, err := OrderChainWire(chainInputs, true)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to assemble wire-order fullchain: %w", err)
	}

	if err := verifySignedCertAgainstCA(orderedChain, caCheckTime); err != nil {
		return nil, nil, nil, fmt.Errorf("signed certificate violates CA constraints: %w", err)
	}

	fullchainPEM, err = BuildFullchainPEM(orderedChain, false)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to assemble wire-order fullchain: %w", err)
	}

	return cert, encodeCertPEM(cert), fullchainPEM, nil
}

// GenerateCASignedLeaf mints an end-entity certificate signed directly by caCert/caSigner
// using cfg.Signer, returning the leaf cert, leaf PEM, and guaranteed wire-order fullchainPEM.
func GenerateCASignedLeaf(cfg CertConfig, caCert *x509.Certificate, caSigner crypto.Signer, extraChain []*x509.Certificate) (cert *x509.Certificate, certPEM []byte, fullchainPEM []byte, err error) {
	if cfg.Signer == nil {
		return nil, nil, nil, fmt.Errorf("leaf private key signer is required")
	}

	_, csrDER, err := GenerateCSR(CSRRequest{
		Subject: cfg.Subject,
		SANs:    cfg.SANs,
		Signer:  cfg.Signer,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to parse internal CSR: %w", err)
	}

	return SignCSR(SignConfig{
		CSR:                   csr,
		Profile:               cfg.Profile,
		Days:                  cfg.Days,
		NotBefore:             cfg.NotBefore,
		CACert:                caCert,
		CASigner:              caSigner,
		ExtraChain:            extraChain,
		CRLDistributionPoints: cfg.CRLDistributionPoints,
		OCSPServers:           cfg.OCSPServers,
		IssuingCertURLs:       cfg.IssuingCertURLs,
	})
}

func resolveLeafProfile(p Profile, pub crypto.PublicKey) (Profile, x509.KeyUsage, []x509.ExtKeyUsage, error) {
	norm := Profile(strings.ToLower(strings.TrimSpace(string(p))))
	if norm == "" {
		norm = ProfileServer
	}

	_, isRSA := pub.(*rsa.PublicKey)

	switch norm {
	case ProfileServer:
		ku := x509.KeyUsageDigitalSignature
		if isRSA {
			ku |= x509.KeyUsageKeyEncipherment
		}
		return norm, ku, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil

	case ProfileClient:
		return norm, x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, nil

	case ProfileMTLS:
		ku := x509.KeyUsageDigitalSignature
		if isRSA {
			ku |= x509.KeyUsageKeyEncipherment
		}
		return norm, ku, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, nil

	case ProfileCodeSigning:
		return norm, x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, nil

	case ProfileCA, ProfileIntermediate:
		return "", 0, nil, fmt.Errorf("profile %q is a CA profile; use GenerateCA to mint Root or Intermediate CA certificates", norm)

	default:
		return "", 0, nil, fmt.Errorf("unsupported certificate profile %q (supported leaf profiles: server, client, mtls, code-signing)", p)
	}
}

func validateLeafIdentity(profile Profile, subject pkix.Name, sans SANSet) error {
	switch profile {
	case ProfileServer, ProfileMTLS:
		if !sans.HasHostSAN() {
			return fmt.Errorf("profile %q requires at least one DNS or IP Subject Alternative Name (CN-only certificates are rejected by modern TLS clients)", profile)
		}
	case ProfileClient:
		if sans.IsEmpty() && strings.TrimSpace(subject.CommonName) == "" {
			return fmt.Errorf("profile %q requires at least one SAN (URI, email, DNS, or IP) or a Subject CommonName", profile)
		}
	case ProfileCodeSigning:
		if sans.IsEmpty() && strings.TrimSpace(subject.CommonName) == "" {
			return fmt.Errorf("profile %q requires a Subject CommonName or SAN", profile)
		}
	}
	return nil
}

func mergeSubjectWithOverride(base pkix.Name, override *SubjectSpec) pkix.Name {
	if override == nil {
		return base
	}
	out := base
	ov := override.ToPKIX()
	if ov.CommonName != "" {
		out.CommonName = ov.CommonName
	}
	if len(ov.Organization) > 0 {
		out.Organization = ov.Organization
	}
	if len(ov.OrganizationalUnit) > 0 {
		out.OrganizationalUnit = ov.OrganizationalUnit
	}
	if len(ov.Country) > 0 {
		out.Country = ov.Country
	}
	if len(ov.Province) > 0 {
		out.Province = ov.Province
	}
	if len(ov.Locality) > 0 {
		out.Locality = ov.Locality
	}
	if ov.SerialNumber != "" {
		out.SerialNumber = ov.SerialNumber
	}
	return out
}

func checkCANameConstraints(ca *x509.Certificate, sans SANSet) error {
	if ca == nil {
		return nil
	}

	if len(ca.PermittedDNSDomains) > 0 {
		for _, dns := range sans.DNSNames {
			matched := false
			for _, perm := range ca.PermittedDNSDomains {
				if domainMatchesNameConstraint(dns, perm) {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("DNS SAN %q is not permitted by CA %q Name Constraints (permitted: %s)",
					dns, certLabel(ca), strings.Join(ca.PermittedDNSDomains, ", "))
			}
		}
	}
	if len(ca.ExcludedDNSDomains) > 0 {
		for _, dns := range sans.DNSNames {
			for _, excl := range ca.ExcludedDNSDomains {
				if domainMatchesNameConstraint(dns, excl) {
					return fmt.Errorf("DNS SAN %q is excluded by CA %q Name Constraints (%s)",
						dns, certLabel(ca), excl)
				}
			}
		}
	}

	if len(ca.PermittedIPRanges) > 0 {
		for _, ip := range sans.IPAddresses {
			matched := false
			for _, ipNet := range ca.PermittedIPRanges {
				if ipNet != nil && ipNet.Contains(ip) {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("IP SAN %s is not permitted by CA %q IP Name Constraints", ip, certLabel(ca))
			}
		}
	}
	if len(ca.ExcludedIPRanges) > 0 {
		for _, ip := range sans.IPAddresses {
			for _, ipNet := range ca.ExcludedIPRanges {
				if ipNet != nil && ipNet.Contains(ip) {
					return fmt.Errorf("IP SAN %s is excluded by CA %q IP Name Constraints (%s)", ip, certLabel(ca), ipNet.String())
				}
			}
		}
	}

	if len(ca.PermittedEmailAddresses) > 0 {
		for _, email := range sans.EmailAddresses {
			matched := false
			for _, perm := range ca.PermittedEmailAddresses {
				if emailMatchesNameConstraint(email, perm) {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("email SAN %q is not permitted by CA %q Name Constraints", email, certLabel(ca))
			}
		}
	}
	if len(ca.ExcludedEmailAddresses) > 0 {
		for _, email := range sans.EmailAddresses {
			for _, excl := range ca.ExcludedEmailAddresses {
				if emailMatchesNameConstraint(email, excl) {
					return fmt.Errorf("email SAN %q is excluded by CA %q Name Constraints (%s)", email, certLabel(ca), excl)
				}
			}
		}
	}

	if len(ca.PermittedURIDomains) > 0 {
		for _, u := range sans.URIs {
			if u == nil {
				continue
			}
			host := u.Hostname()
			matched := false
			for _, perm := range ca.PermittedURIDomains {
				if domainMatchesNameConstraint(host, perm) {
					matched = true
					break
				}
			}
			if !matched {
				return fmt.Errorf("URI SAN %q is not permitted by CA %q URI Name Constraints", u.String(), certLabel(ca))
			}
		}
	}
	if len(ca.ExcludedURIDomains) > 0 {
		for _, u := range sans.URIs {
			if u == nil {
				continue
			}
			host := u.Hostname()
			for _, excl := range ca.ExcludedURIDomains {
				if domainMatchesNameConstraint(host, excl) {
					return fmt.Errorf("URI SAN %q is excluded by CA %q URI Name Constraints (%s)", u.String(), certLabel(ca), excl)
				}
			}
		}
	}

	return nil
}

func domainMatchesNameConstraint(name, constraint string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	constraint = strings.ToLower(strings.TrimSpace(constraint))
	if constraint == "" {
		return true
	}
	if strings.HasPrefix(constraint, ".") {
		return strings.HasSuffix(name, constraint) && len(name) > len(constraint)
	}
	if name == constraint {
		return true
	}
	return strings.HasSuffix(name, "."+constraint)
}

func emailMatchesNameConstraint(email, constraint string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	constraint = strings.ToLower(strings.TrimSpace(constraint))
	if strings.Contains(constraint, "@") {
		return email == constraint
	}
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 {
		return false
	}
	return domainMatchesNameConstraint(parts[1], constraint)
}

func verifySignedCertAgainstCA(orderedChain []*x509.Certificate, verifyTime time.Time) error {
	if len(orderedChain) < 2 {
		return fmt.Errorf("incomplete certificate chain for CA verification")
	}
	leaf := orderedChain[0]
	for _, ca := range orderedChain[1:] {
		if !ca.BasicConstraintsValid || !ca.IsCA {
			return fmt.Errorf("CA certificate %q is not a CA (BasicConstraints CA:FALSE)", certLabel(ca))
		}
		if ca.KeyUsage&x509.KeyUsageCertSign == 0 {
			return fmt.Errorf("CA certificate %q lacks KeyUsageCertSign", certLabel(ca))
		}
	}
	roots := x509.NewCertPool()
	inters := x509.NewCertPool()
	roots.AddCert(orderedChain[len(orderedChain)-1])
	for _, c := range orderedChain[1 : len(orderedChain)-1] {
		inters.AddCert(c)
	}
	keyUsages := leaf.ExtKeyUsage
	if len(keyUsages) == 0 {
		keyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   verifyTime,
		KeyUsages:     keyUsages,
	})
	return err
}
