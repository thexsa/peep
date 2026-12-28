package certgen

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strings"
)

const maxCSRFileBytes = 1 * 1024 * 1024 // 1 MB safety cap for CSR files

var oidBasicConstraints = asn1.ObjectIdentifier{2, 5, 29, 19}

// CSRRequest describes parameters for generating an X.509 Certificate Signing Request.
type CSRRequest struct {
	Subject SubjectSpec
	SANs    SANSet
	Signer  crypto.Signer
}

// CSRAnalysis contains the structured inspection report for an X.509 CSR.
type CSRAnalysis struct {
	Subject            string       `json:"subject"`
	CommonName         string       `json:"common_name"`
	DNSNames           []string     `json:"dns_names,omitempty"`
	IPAddresses        []string     `json:"ip_addresses,omitempty"`
	URIs               []string     `json:"uris,omitempty"`
	EmailAddresses     []string     `json:"email_addresses,omitempty"`
	KeyType            string       `json:"key_type"`
	KeyBits            int          `json:"key_bits"`
	SignatureAlgorithm string       `json:"signature_algorithm"`
	SignatureValid     bool         `json:"signature_valid"`
	PublicKeySHA256    string       `json:"public_key_sha256"`
	PublicKeyPin       string       `json:"public_key_pin,omitempty"`
	ADCSAttributes     string       `json:"adcs_attributes,omitempty"`
	Warnings           []string     `json:"warnings,omitempty"`
	KeyMatch           *CSRKeyMatch `json:"key_match,omitempty"`
}

// CSRKeyMatch reports whether a supplied private key matches a CSR's public key.
type CSRKeyMatch struct {
	Checked bool   `json:"checked"`
	Matched bool   `json:"matched"`
	Detail  string `json:"detail"`
}

// GenerateCSR creates a signed PKCS#10 Certificate Signing Request in PEM and DER formats.
// If Subject.CommonName is empty, it is automatically populated from the first DNS or IP SAN.
func GenerateCSR(req CSRRequest) (csrPEM []byte, csrDER []byte, err error) {
	if req.Signer == nil {
		return nil, nil, fmt.Errorf("cannot generate CSR without a private key signer")
	}
	if err := ValidatePublicKeyStrength(req.Signer.Public(), "CSR"); err != nil {
		return nil, nil, err
	}

	sans, err := normalizeSANSet(req.SANs)
	if err != nil {
		return nil, nil, err
	}

	subj := req.Subject
	if strings.TrimSpace(subj.CommonName) == "" {
		subj.CommonName = sans.PrimaryHost()
	}

	tmpl := &x509.CertificateRequest{
		Subject:        subj.ToPKIX(),
		DNSNames:       sans.DNSNames,
		IPAddresses:    sans.IPAddresses,
		URIs:           sans.URIs,
		EmailAddresses: sans.EmailAddresses,
	}

	csrDER, err = x509.CreateCertificateRequest(rand.Reader, tmpl, req.Signer)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create certificate signing request: %w", err)
	}

	csrPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE REQUEST",
		Bytes: csrDER,
	})
	return csrPEM, csrDER, nil
}

// LoadCSR reads and parses a PKCS#10 CSR from path in PEM or DER format (capped at 1 MB).
// It returns the parsed CSR and a format string ("PEM" or "DER").
func LoadCSR(path string) (*x509.CertificateRequest, string, error) {
	raw, err := readBoundedFile(path, maxCSRFileBytes, "CSR")
	if err != nil {
		return nil, "", err
	}

	rest := raw
	sawPEM := false
	var blockTypes []string

	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		upperType := strings.ToUpper(strings.TrimSpace(block.Type))
		blockTypes = append(blockTypes, upperType)
		if upperType == "CERTIFICATE REQUEST" || upperType == "NEW CERTIFICATE REQUEST" {
			csr, parseErr := x509.ParseCertificateRequest(block.Bytes)
			if parseErr != nil {
				return nil, "", fmt.Errorf("failed to parse CSR PEM block in %q: %w", path, parseErr)
			}
			return csr, "PEM", nil
		}
	}

	if sawPEM {
		return nil, "", fmt.Errorf("no CERTIFICATE REQUEST PEM block found in %q (found: %s)", path, strings.Join(blockTypes, ", "))
	}

	csr, derErr := x509.ParseCertificateRequest(raw)
	if derErr != nil {
		return nil, "", fmt.Errorf("failed to parse %q as PEM or DER PKCS#10 CSR: %w", path, derErr)
	}
	return csr, "DER", nil
}

// IsCSRFile reports whether path exists and contains a valid PEM or DER PKCS#10 CSR.
func IsCSRFile(path string) bool {
	csr, _, err := LoadCSR(path)
	return err == nil && csr != nil
}

// InspectCSR parses a CSR file, verifies its Proof-of-Possession signature,
// audits SANs/key strength/requested extensions, and optionally checks whether
// keyPath (decrypted with keyPassphrase if encrypted) matches the CSR public key.
func InspectCSR(path string, keyPath string, keyPassphrase []byte) (*CSRAnalysis, error) {
	csr, _, err := LoadCSR(path)
	if err != nil {
		return nil, err
	}

	_, keyType, keyBits, err := describePublicKey(csr.PublicKey)
	if err != nil {
		keyType = "Unknown"
		keyBits = 0
	}

	var spkiHex, spkiPin string
	if len(csr.RawSubjectPublicKeyInfo) > 0 {
		sum := sha256.Sum256(csr.RawSubjectPublicKeyInfo)
		spkiHex = fmt.Sprintf("%X", sum)
		spkiPin = base64.StdEncoding.EncodeToString(sum[:])
	} else if csr.PublicKey != nil {
		spkiHex, spkiPin, err = SPKISHA256(csr.PublicKey)
		if err != nil {
			return nil, err
		}
	}

	sigErr := csr.CheckSignature()
	analysis := &CSRAnalysis{
		Subject:            csr.Subject.String(),
		CommonName:         csr.Subject.CommonName,
		SignatureAlgorithm: csr.SignatureAlgorithm.String(),
		SignatureValid:     sigErr == nil,
		KeyType:            keyType,
		KeyBits:            keyBits,
		PublicKeySHA256:    spkiHex,
		PublicKeyPin:       spkiPin,
	}

	if len(csr.DNSNames) > 0 {
		analysis.DNSNames = append([]string(nil), csr.DNSNames...)
	}
	for _, ip := range csr.IPAddresses {
		if ip != nil {
			analysis.IPAddresses = append(analysis.IPAddresses, canonicalIP(ip).String())
		}
	}
	for _, u := range csr.URIs {
		if u != nil {
			analysis.URIs = append(analysis.URIs, u.String())
		}
	}
	if len(csr.EmailAddresses) > 0 {
		analysis.EmailAddresses = append([]string(nil), csr.EmailAddresses...)
	}

	adcsAttrs, omittedADCS := formatADCSAttributesWithOmitted(SANSet{
		DNSNames:         analysis.DNSNames,
		IPAddressStrings: analysis.IPAddresses,
		URIStrings:       analysis.URIs,
		EmailAddresses:   analysis.EmailAddresses,
	})
	analysis.ADCSAttributes = adcsAttrs
	if omittedADCS > 0 {
		analysis.Warnings = append(analysis.Warnings, fmt.Sprintf(
			"Omitted %d SAN entry/entries from AD CS attributes due to unsafe delimiter or control characters ('&', '=', CR/LF, or control chars)",
			omittedADCS,
		))
	}

	if sigErr != nil {
		analysis.Warnings = append(analysis.Warnings, fmt.Sprintf("CSR signature verification (Proof-of-Possession) failed: %v", sigErr))
	}

	if len(analysis.DNSNames) == 0 && len(analysis.IPAddresses) == 0 &&
		len(analysis.URIs) == 0 && len(analysis.EmailAddresses) == 0 {
		analysis.Warnings = append(analysis.Warnings, "CSR has no Subject Alternative Names (SANs); modern TLS clients reject CN-only certificates")
	}

	if strings.HasPrefix(keyType, "RSA") && keyBits < 2048 {
		analysis.Warnings = append(analysis.Warnings, fmt.Sprintf("Weak RSA key size (%d-bit); minimum recommended is 2048-bit", keyBits))
	} else if strings.HasPrefix(keyType, "ECDSA") && keyBits < 256 {
		analysis.Warnings = append(analysis.Warnings, fmt.Sprintf("Weak ECDSA curve (%s, %d-bit); minimum recommended is P-256", keyType, keyBits))
	} else if keyType == "Unknown" {
		analysis.Warnings = append(analysis.Warnings, "Unrecognized CSR public key algorithm")
	}

	switch csr.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		analysis.Warnings = append(analysis.Warnings, fmt.Sprintf("Weak CSR signature algorithm (%s)", csr.SignatureAlgorithm.String()))
	}

	if csrRequestsCA(csr) {
		analysis.Warnings = append(analysis.Warnings, "CSR requests BasicConstraints CA:TRUE; signing CAs should enforce IsCA=false for leaf certificates")
	}

	if strings.TrimSpace(keyPath) != "" {
		signer, meta, keyErr := LoadPrivateKey(keyPath, keyPassphrase)
		if keyErr != nil {
			return nil, keyErr
		}
		matched := publicKeysEqual(signer.Public(), csr.PublicKey)
		detail := fmt.Sprintf("Private key (%s) matches CSR public key", formatKeySummary(meta.KeyType, meta.KeyBits))
		if !matched {
			detail = fmt.Sprintf("Private key (%s) does NOT match CSR public key (%s)",
				formatKeySummary(meta.KeyType, meta.KeyBits), formatKeySummary(keyType, keyBits))
		}
		analysis.KeyMatch = &CSRKeyMatch{
			Checked: true,
			Matched: matched,
			Detail:  detail,
		}
	}

	return analysis, nil
}

func csrRequestsCA(csr *x509.CertificateRequest) bool {
	if csr == nil {
		return false
	}
	type basicConstraints struct {
		IsCA       bool `asn1:"optional"`
		MaxPathLen int  `asn1:"optional,default:-1"`
	}
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal(oidBasicConstraints) {
			continue
		}
		var bc basicConstraints
		if _, err := asn1.Unmarshal(ext.Value, &bc); err == nil && bc.IsCA {
			return true
		}
	}
	return false
}

func formatKeySummary(keyType string, bits int) string {
	if bits > 0 && keyType == "RSA" {
		return fmt.Sprintf("RSA %d-bit", bits)
	}
	return keyType
}

func readBoundedFile(path string, maxBytes int64, label string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("cannot access %s file %q: %w", label, path, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("%s path %q is a directory", label, path)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s file %q: %w", label, path, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read %s file %q: %w", label, path, err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%s file %q exceeded %d byte safety limit", label, path, maxBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%s file %q is empty", label, path)
	}
	return raw, nil
}
