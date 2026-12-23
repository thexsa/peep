package analyzer

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	maxLocalCertFileBytes = 10 * 1024 * 1024 // 10 MB cap for local PEM/DER bundles
	maxPrivateKeyBytes    = 1 * 1024 * 1024  // 1 MB cap for local private key files
)

// LoadLocalCertificates reads a local PEM bundle or DER certificate file offline,
// preserving the exact certificate order present in the file.
// Returns the parsed certificates, a format label ("PEM" or "DER"), or an error.
func LoadLocalCertificates(path string) ([]*x509.Certificate, string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, "", fmt.Errorf("cannot access certificate file %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, "", fmt.Errorf("path %q is a directory, not a certificate file", path)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, "", fmt.Errorf("cannot open certificate file %q: %w", path, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxLocalCertFileBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("cannot read certificate file %q: %w", path, err)
	}
	if len(raw) > maxLocalCertFileBytes {
		return nil, "", fmt.Errorf("certificate file %q exceeded 10 MB safety limit", path)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, "", fmt.Errorf("certificate file %q is empty", path)
	}

	// Attempt PEM decoding first, preserving exact block order.
	var (
		certs       []*x509.Certificate
		sawPEMBlock bool
		blockTypes  []string
	)
	rest := raw
	blockIdx := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEMBlock = true
		blockIdx++
		upperType := strings.ToUpper(strings.TrimSpace(block.Type))
		blockTypes = append(blockTypes, upperType)

		switch upperType {
		case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
			cert, parseErr := x509.ParseCertificate(block.Bytes)
			if parseErr != nil {
				return nil, "", fmt.Errorf("failed to parse PEM certificate block #%d in %q: %w", blockIdx, path, parseErr)
			}
			certs = append(certs, cert)
		default:
			// Ignore non-certificate blocks (e.g. embedded PRIVATE KEY or EC PARAMETERS in HAProxy bundles).
		}
	}

	if sawPEMBlock {
		if len(certs) == 0 {
			return nil, "", fmt.Errorf("no CERTIFICATE PEM blocks found in %q (found: %s)", path, strings.Join(blockTypes, ", "))
		}
		return certs, "PEM", nil
	}

	// Fallback: raw DER certificate(s)
	derCerts, derErr := x509.ParseCertificates(raw)
	if derErr != nil || len(derCerts) == 0 {
		return nil, "", fmt.Errorf("failed to parse %q as PEM or DER X.509 certificate: %w", path, derErr)
	}
	return derCerts, "DER", nil
}

// CheckPrivateKeyMatch parses a local RSA, ECDSA, or Ed25519 private key (PKCS#1,
// PKCS#8, or SEC1 PEM/DER) and verifies whether its public key cryptographically
// matches leaf.PublicKey. Raw private key material is zeroed in memory after parsing
// and is never formatted, returned, or serialized anywhere.
func CheckPrivateKeyMatch(leaf *x509.Certificate, keyPath string) (*KeyMatchResult, error) {
	if leaf == nil {
		return nil, fmt.Errorf("cannot check private key match: no leaf certificate available")
	}

	info, err := os.Stat(keyPath)
	if err != nil {
		return nil, fmt.Errorf("cannot access private key file %q: %w", keyPath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("private key path %q is a directory", keyPath)
	}

	f, err := os.Open(keyPath)
	if err != nil {
		return nil, fmt.Errorf("cannot open private key file %q: %w", keyPath, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxPrivateKeyBytes+1))
	defer zeroBytes(raw)
	if err != nil {
		return nil, fmt.Errorf("cannot read private key file %q: %w", keyPath, err)
	}
	if len(raw) > maxPrivateKeyBytes {
		return nil, fmt.Errorf("private key file %q exceeded 1 MB safety limit", keyPath)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("private key file %q is empty", keyPath)
	}

	pubKey, keyType, keyBits, err := extractPublicKeyFromPrivateKeyBytes(raw)
	if err != nil {
		return nil, err
	}

	certKeyType, certKeyBits := getKeyInfo(leaf)

	matched := publicKeysEqual(pubKey, leaf.PublicKey)
	res := &KeyMatchResult{
		Checked:     true,
		Matched:     matched,
		KeyType:     keyType,
		KeyBits:     keyBits,
		CertKeyType: certKeyType,
		CertKeyBits: certKeyBits,
	}

	if matched {
		if keyBits > 0 {
			res.Detail = fmt.Sprintf("Private key (%s %d-bit) matches leaf certificate public key", keyType, keyBits)
		} else {
			res.Detail = fmt.Sprintf("Private key (%s) matches leaf certificate public key", keyType)
		}
	} else {
		res.Detail = fmt.Sprintf("Private key (%s) does NOT match leaf certificate public key (%s)",
			formatKeyLabel(keyType, keyBits), formatKeyLabel(certKeyType, certKeyBits))
	}

	return res, nil
}

func formatKeyLabel(kType string, bits int) string {
	if bits > 0 && !strings.Contains(kType, "(") {
		return fmt.Sprintf("%s %d-bit", kType, bits)
	}
	return kType
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func isEncryptedPEMBlock(block *pem.Block) bool {
	if block == nil {
		return false
	}
	upperType := strings.ToUpper(strings.TrimSpace(block.Type))
	if strings.Contains(upperType, "ENCRYPTED") {
		return true
	}
	for k, v := range block.Headers {
		if strings.EqualFold(k, "DEK-Info") {
			return true
		}
		if strings.EqualFold(k, "Proc-Type") && strings.Contains(strings.ToUpper(v), "ENCRYPTED") {
			return true
		}
	}
	return false
}

func extractPublicKeyFromPrivateKeyBytes(raw []byte) (crypto.PublicKey, string, int, error) {
	rest := raw
	sawPEM := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		defer zeroBytes(block.Bytes)

		if isEncryptedPEMBlock(block) {
			return nil, "", 0, fmt.Errorf("private key is passphrase-encrypted (ENCRYPTED PEM); decrypt to an unencrypted key first to verify key match")
		}

		upperType := strings.ToUpper(strings.TrimSpace(block.Type))
		switch upperType {
		case "EC PARAMETERS", "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
			continue
		case "OPENSSH PRIVATE KEY":
			return nil, "", 0, fmt.Errorf("OpenSSH private key format is not an X.509/TLS key format; convert to PKCS#8 PEM first")
		}

		pub, kt, kb, err := parseDERPrivateKey(block.Bytes, upperType)
		if err != nil {
			return nil, "", 0, err
		}
		return pub, kt, kb, nil
	}

	if sawPEM {
		return nil, "", 0, fmt.Errorf("no private key PEM block found in key file")
	}

	// Fallback: try raw DER PKCS#8 / PKCS#1 / SEC1
	return parseDERPrivateKey(raw, "")
}

func parseDERPrivateKey(der []byte, pemType string) (crypto.PublicKey, string, int, error) {
	switch pemType {
	case "RSA PRIVATE KEY":
		priv, err := x509.ParsePKCS1PrivateKey(der)
		if err != nil {
			return nil, "", 0, fmt.Errorf("failed to parse RSA PKCS#1 private key")
		}
		return describePrivateKey(priv)
	case "EC PRIVATE KEY":
		priv, err := x509.ParseECPrivateKey(der)
		if err != nil {
			return nil, "", 0, fmt.Errorf("failed to parse ECDSA SEC1 private key")
		}
		return describePrivateKey(priv)
	case "PRIVATE KEY":
		priv, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, "", 0, fmt.Errorf("failed to parse PKCS#8 private key")
		}
		return describePrivateKey(priv)
	}

	// Unknown or raw DER: try PKCS#8 -> PKCS#1 -> SEC1
	if priv, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return describePrivateKey(priv)
	}
	if priv, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return describePrivateKey(priv)
	}
	if priv, err := x509.ParseECPrivateKey(der); err == nil {
		return describePrivateKey(priv)
	}
	return nil, "", 0, fmt.Errorf("unsupported or malformed private key (expected RSA, ECDSA, or Ed25519 in PKCS#8, PKCS#1, or SEC1 format)")
}

func describePrivateKey(priv any) (crypto.PublicKey, string, int, error) {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey, "RSA", k.N.BitLen(), nil
	case *ecdsa.PrivateKey:
		curveName := k.Curve.Params().Name
		return &k.PublicKey, fmt.Sprintf("ECDSA (%s)", curveName), k.Curve.Params().BitSize, nil
	case ed25519.PrivateKey:
		return k.Public(), "Ed25519", 256, nil
	default:
		return nil, "", 0, fmt.Errorf("unsupported private key algorithm %T (supported: RSA, ECDSA, Ed25519)", priv)
	}
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type equaler interface {
		Equal(crypto.PublicKey) bool
	}
	if eq, ok := a.(equaler); ok {
		return eq.Equal(b)
	}
	return false
}
