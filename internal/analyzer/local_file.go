package analyzer

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
)

const (
	maxLocalCertFileBytes = 10 * 1024 * 1024 // 10 MB cap for local PEM/DER/PKCS#7 bundles
	maxPrivateKeyBytes    = 1 * 1024 * 1024  // 1 MB cap for local private key files
	maxPKCS7BERDepth      = 64               // recursion guard for BER-to-DER normalization
)

var oidPKCS7SignedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}

// LoadLocalCertificates reads a local PEM bundle, DER certificate, or PKCS#7 (.p7b/.p7c)
// chain file offline, preserving the exact certificate order present in the file.
// Returns the parsed certificates, a format label ("PEM", "DER", or "PKCS7"), or an error.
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
		sawPKCS7PEM bool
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
			certBytes := block.Bytes
			if upperType == "TRUSTED CERTIFICATE" {
				var rawCert asn1.RawValue
				if _, uErr := asn1.Unmarshal(block.Bytes, &rawCert); uErr == nil && len(rawCert.FullBytes) > 0 {
					certBytes = rawCert.FullBytes
				}
			}
			cert, parseErr := x509.ParseCertificate(certBytes)
			if parseErr != nil {
				return nil, "", fmt.Errorf("failed to parse PEM certificate block #%d in %q: %w", blockIdx, path, parseErr)
			}
			certs = append(certs, cert)
		case "PKCS7", "CMS", "PKCS #7 SIGNED DATA":
			p7Certs, p7Err := ParsePKCS7Certificates(block.Bytes)
			if p7Err != nil {
				return nil, "", fmt.Errorf("failed to parse PEM %s block #%d in %q: %w", upperType, blockIdx, path, p7Err)
			}
			certs = append(certs, p7Certs...)
			sawPKCS7PEM = true
		default:
			// Ignore non-certificate blocks (e.g. embedded PRIVATE KEY or EC PARAMETERS in HAProxy bundles).
		}
	}

	if sawPEMBlock {
		if len(certs) == 0 {
			return nil, "", fmt.Errorf("no CERTIFICATE or PKCS7 PEM blocks found in %q (found: %s)", path, strings.Join(blockTypes, ", "))
		}
		if sawPKCS7PEM {
			return certs, "PKCS7", nil
		}
		return certs, "PEM", nil
	}

	// Fallback: raw DER certificate(s), then PKCS#7 (.p7b/.p7c) DER/BER SignedData chain.
	derCerts, derErr := x509.ParseCertificates(raw)
	if derErr == nil && len(derCerts) > 0 {
		return derCerts, "DER", nil
	}
	p7Certs, p7Err := ParsePKCS7Certificates(raw)
	if p7Err == nil && len(p7Certs) > 0 {
		return p7Certs, "PKCS7", nil
	}
	if derErr != nil && p7Err != nil {
		return nil, "", fmt.Errorf("failed to parse %q as PEM, DER, or PKCS#7 X.509 certificate (DER: %w; PKCS#7: %w)", path, derErr, p7Err)
	}
	if p7Err != nil {
		return nil, "", fmt.Errorf("failed to parse %q as PEM, DER, or PKCS#7 X.509 certificate: %w", path, p7Err)
	}
	return nil, "", fmt.Errorf("failed to parse %q as PEM, DER, or PKCS#7 X.509 certificate: %w", path, derErr)
}

type pkcs7ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"optional,tag:0"`
}

type pkcs7SignedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	ContentInfo      asn1.RawValue
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      asn1.RawValue `asn1:"optional"`
}

// ParsePKCS7Certificates extracts all X.509 certificates from a PKCS#7 / CMS
// SignedData bundle in PEM (-----BEGIN PKCS7----- / -----BEGIN CMS-----) or raw
// DER / BER (including Microsoft AD CS indefinite-length .p7b) encoding.
func ParsePKCS7Certificates(raw []byte) ([]*x509.Certificate, error) {
	if len(raw) > maxLocalCertFileBytes {
		return nil, fmt.Errorf("PKCS#7 input exceeded 10 MB safety limit")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("PKCS#7 input is empty")
	}

	var (
		certs       []*x509.Certificate
		sawPEM      bool
		sawPKCS7PEM bool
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
		sawPEM = true
		blockIdx++
		upperType := strings.ToUpper(strings.TrimSpace(block.Type))
		blockTypes = append(blockTypes, upperType)
		switch upperType {
		case "PKCS7", "CMS", "PKCS #7 SIGNED DATA":
			sawPKCS7PEM = true
			p7Certs, err := parsePKCS7SignedDataDER(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse PEM %s block #%d: %w", upperType, blockIdx, err)
			}
			certs = append(certs, p7Certs...)
		}
	}

	if sawPEM {
		if !sawPKCS7PEM {
			return nil, fmt.Errorf("no PKCS7 or CMS PEM block found (found: %s)", strings.Join(blockTypes, ", "))
		}
		if len(certs) == 0 {
			return nil, fmt.Errorf("PKCS#7 PEM bundle contains no X.509 certificates")
		}
		return certs, nil
	}

	return parsePKCS7SignedDataDER(raw)
}

func parsePKCS7SignedDataDER(raw []byte) ([]*x509.Certificate, error) {
	der, err := berToDER(raw)
	if err != nil {
		return nil, fmt.Errorf("failed to decode PKCS#7 ASN.1 structure: %w", err)
	}

	var ci pkcs7ContentInfo
	rest, err := asn1.Unmarshal(der, &ci)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal PKCS#7 ContentInfo: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("unexpected trailing bytes (%d) after PKCS#7 ContentInfo", len(rest))
	}
	if !ci.ContentType.Equal(oidPKCS7SignedData) {
		return nil, fmt.Errorf("unsupported PKCS#7 content type OID %s (expected SignedData %s)", ci.ContentType, oidPKCS7SignedData)
	}
	if ci.Content.Class != asn1.ClassContextSpecific || ci.Content.Tag != 0 || !ci.Content.IsCompound || len(ci.Content.Bytes) == 0 {
		return nil, fmt.Errorf("PKCS#7 SignedData content field [0] is missing or empty")
	}

	var sd pkcs7SignedData
	sdRest, err := asn1.Unmarshal(ci.Content.Bytes, &sd)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal PKCS#7 SignedData: %w", err)
	}
	if len(sdRest) != 0 {
		return nil, fmt.Errorf("unexpected trailing bytes (%d) after PKCS#7 SignedData", len(sdRest))
	}
	if sd.Certificates.Class != asn1.ClassContextSpecific || sd.Certificates.Tag != 0 || !sd.Certificates.IsCompound || len(sd.Certificates.Bytes) == 0 {
		return nil, fmt.Errorf("PKCS#7 SignedData contains no certificates")
	}

	var certs []*x509.Certificate
	certRest := sd.Certificates.Bytes
	idx := 0
	for len(certRest) > 0 {
		var rawCert asn1.RawValue
		var uErr error
		certRest, uErr = asn1.Unmarshal(certRest, &rawCert)
		if uErr != nil {
			return nil, fmt.Errorf("failed to read certificate entry #%d from PKCS#7 bundle: %w", idx+1, uErr)
		}
		idx++
		if rawCert.Class == asn1.ClassContextSpecific {
			continue
		}
		if rawCert.Class != asn1.ClassUniversal || rawCert.Tag != asn1.TagSequence || !rawCert.IsCompound {
			return nil, fmt.Errorf("unexpected ASN.1 element (class=%d tag=%d) in PKCS#7 certificate set", rawCert.Class, rawCert.Tag)
		}
		cert, parseErr := x509.ParseCertificate(rawCert.FullBytes)
		if parseErr != nil {
			return nil, fmt.Errorf("failed to parse X.509 certificate #%d in PKCS#7 bundle: %w", idx, parseErr)
		}
		certs = append(certs, cert)
	}

	if len(certs) == 0 {
		return nil, fmt.Errorf("PKCS#7 SignedData contains no X.509 certificates")
	}
	return certs, nil
}

// berToDER normalizes ASN.1 BER (including indefinite-length 0x80 ... 0x00 0x00
// envelopes commonly emitted by Microsoft AD CS and OpenSSL .p7b exports) into
// definite-length DER while keeping definite-length X.509 certificate bytes verbatim.
func berToDER(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty ASN.1 input")
	}
	out, consumed, _, err := normalizeBERElement(raw, 0)
	if err != nil {
		return nil, err
	}
	if consumed != len(raw) {
		return nil, fmt.Errorf("unexpected trailing data (%d bytes) after ASN.1 element", len(raw)-consumed)
	}
	return out, nil
}

func normalizeBERElement(data []byte, depth int) (out []byte, consumed int, changed bool, err error) {
	if depth > maxPKCS7BERDepth {
		return nil, 0, false, fmt.Errorf("ASN.1 nesting depth exceeded %d", maxPKCS7BERDepth)
	}
	tagBytes, isConstructed, afterTag, err := parseBERTag(data)
	if err != nil {
		return nil, 0, false, err
	}
	length, indefinite, lenBytesLen, err := parseBERLength(afterTag)
	if err != nil {
		return nil, 0, false, err
	}
	hdrLen := len(tagBytes) + lenBytesLen

	if indefinite {
		if !isConstructed {
			return nil, 0, false, fmt.Errorf("invalid BER: primitive tag cannot use indefinite length")
		}
		pos := hdrLen
		var body bytes.Buffer
		terminated := false
		for pos < len(data) {
			if pos+2 <= len(data) && data[pos] == 0x00 && data[pos+1] == 0x00 {
				pos += 2
				terminated = true
				break
			}
			child, childConsumed, _, cErr := normalizeBERElement(data[pos:], depth+1)
			if cErr != nil {
				return nil, 0, false, cErr
			}
			body.Write(child)
			pos += childConsumed
		}
		if !terminated {
			return nil, 0, false, fmt.Errorf("invalid BER: unterminated indefinite-length element")
		}
		res := make([]byte, 0, len(tagBytes)+5+body.Len())
		res = append(res, tagBytes...)
		res = appendDERLength(res, body.Len())
		res = append(res, body.Bytes()...)
		return res, pos, true, nil
	}

	end := hdrLen + length
	if end < hdrLen || end > len(data) {
		return nil, 0, false, fmt.Errorf("truncated ASN.1 element (need %d bytes, have %d)", end, len(data))
	}

	nonCanonicalLen := lenBytesLen != derLengthSize(length)
	if !isConstructed {
		if !nonCanonicalLen {
			return data[:end], end, false, nil
		}
		res := make([]byte, 0, len(tagBytes)+derLengthSize(length)+length)
		res = append(res, tagBytes...)
		res = appendDERLength(res, length)
		res = append(res, data[hdrLen:end]...)
		return res, end, true, nil
	}

	var (
		childChanged bool
		children     [][]byte
		totalBodyLen int
	)
	pos := hdrLen
	for pos < end {
		child, childConsumed, cChanged, cErr := normalizeBERElement(data[pos:end], depth+1)
		if cErr != nil {
			return nil, 0, false, cErr
		}
		if cChanged {
			childChanged = true
		}
		children = append(children, child)
		totalBodyLen += len(child)
		pos += childConsumed
	}

	if !childChanged && !nonCanonicalLen {
		return data[:end], end, false, nil
	}

	res := make([]byte, 0, len(tagBytes)+derLengthSize(totalBodyLen)+totalBodyLen)
	res = append(res, tagBytes...)
	res = appendDERLength(res, totalBodyLen)
	for _, ch := range children {
		res = append(res, ch...)
	}
	return res, end, true, nil
}

func parseBERTag(data []byte) (tagBytes []byte, isConstructed bool, rest []byte, err error) {
	if len(data) == 0 {
		return nil, false, nil, fmt.Errorf("truncated ASN.1 tag")
	}
	b0 := data[0]
	isConstructed = (b0 & 0x20) != 0
	if (b0 & 0x1f) < 0x1f {
		return data[:1], isConstructed, data[1:], nil
	}
	i := 1
	for i < len(data) && i <= 6 {
		b := data[i]
		i++
		if (b & 0x80) == 0 {
			return data[:i], isConstructed, data[i:], nil
		}
	}
	return nil, false, nil, fmt.Errorf("invalid or truncated high-tag-number ASN.1 tag")
}

func parseBERLength(data []byte) (length int, indefinite bool, consumed int, err error) {
	if len(data) == 0 {
		return 0, false, 0, fmt.Errorf("truncated ASN.1 length")
	}
	b := data[0]
	if b == 0x80 {
		return 0, true, 1, nil
	}
	if (b & 0x80) == 0 {
		return int(b), false, 1, nil
	}
	numOctets := int(b & 0x7f)
	if numOctets == 0x7f || numOctets > 4 {
		return 0, false, 0, fmt.Errorf("invalid ASN.1 length octet count %d", numOctets)
	}
	if len(data) < 1+numOctets {
		return 0, false, 0, fmt.Errorf("truncated ASN.1 long-form length")
	}
	length = 0
	for i := 0; i < numOctets; i++ {
		length = (length << 8) | int(data[1+i])
	}
	if length < 0 || length > maxLocalCertFileBytes {
		return 0, false, 0, fmt.Errorf("ASN.1 element length %d out of bounds", length)
	}
	return length, false, 1 + numOctets, nil
}

func derLengthSize(n int) int {
	switch {
	case n < 0x80:
		return 1
	case n <= 0xff:
		return 2
	case n <= 0xffff:
		return 3
	case n <= 0xffffff:
		return 4
	default:
		return 5
	}
}

func appendDERLength(dst []byte, n int) []byte {
	if n < 0x80 {
		return append(dst, byte(n))
	}
	var buf [4]byte
	i := len(buf)
	for v := n; v > 0; v >>= 8 {
		i--
		buf[i] = byte(v & 0xff)
	}
	numOctets := len(buf) - i
	dst = append(dst, byte(0x80|numOctets))
	return append(dst, buf[i:]...)
}

// CheckPrivateKeyMatch parses a local RSA, ECDSA, or Ed25519 private key (PKCS#1,
// PKCS#8, or SEC1 PEM/DER) and verifies whether its public key cryptographically
// matches leaf.PublicKey. Decoded private key buffers are scrubbed on a best-effort
// basis after parsing and are never formatted, returned, or serialized anywhere.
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
		res.Detail = fmt.Sprintf("Private key (%s) matches leaf certificate public key", formatKeyLabel(keyType, keyBits))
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
	runtime.KeepAlive(b)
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

		if isEncryptedPEMBlock(block) {
			zeroBytes(block.Bytes)
			return nil, "", 0, fmt.Errorf("private key is passphrase-encrypted (ENCRYPTED PEM); decrypt to an unencrypted key first to verify key match")
		}

		upperType := strings.ToUpper(strings.TrimSpace(block.Type))
		switch upperType {
		case "EC PARAMETERS", "DH PARAMETERS", "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE",
			"PUBLIC KEY", "RSA PUBLIC KEY", "EC PUBLIC KEY", "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST", "X509 CRL", "PKCS7", "CMS", "PKCS #7 SIGNED DATA":
			zeroBytes(block.Bytes)
			continue
		case "OPENSSH PRIVATE KEY":
			zeroBytes(block.Bytes)
			return nil, "", 0, fmt.Errorf("OpenSSH private key format is not an X.509/TLS key format; convert to PKCS#8 PEM first")
		}

		pub, kt, kb, err := parseDERPrivateKey(block.Bytes, upperType)
		zeroBytes(block.Bytes)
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
		return &k.PublicKey, fmt.Sprintf("ECDSA %s", curveName), k.Curve.Params().BitSize, nil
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
