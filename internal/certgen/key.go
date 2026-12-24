package certgen

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/crypto/pbkdf2"
)

// KeyAlgorithm identifies a supported asymmetric key generation algorithm.
type KeyAlgorithm string

const (
	KeyAlgECDSAP256 KeyAlgorithm = "ecdsa-p256"
	KeyAlgECDSAP384 KeyAlgorithm = "ecdsa-p384"
	KeyAlgECDSAP521 KeyAlgorithm = "ecdsa-p521"
	KeyAlgEd25519   KeyAlgorithm = "ed25519"
	KeyAlgRSA2048   KeyAlgorithm = "rsa-2048"
	KeyAlgRSA3072   KeyAlgorithm = "rsa-3072"
	KeyAlgRSA4096   KeyAlgorithm = "rsa-4096"
)

// KeyFormat identifies the PEM serialization format for unencrypted private keys.
type KeyFormat string

const (
	KeyFormatPKCS8  KeyFormat = "pkcs8"
	KeyFormatLegacy KeyFormat = "legacy"
)

const (
	maxPrivateKeyFileBytes = 1 * 1024 * 1024 // 1 MB safety cap
	// DefaultPBKDF2Iterations follows OWASP PBKDF2-HMAC-SHA256 recommendations.
	DefaultPBKDF2Iterations = 600000
	maxPBKDF2Iterations     = 10000000
)

// KeyMetadata describes non-sensitive metadata for a generated or loaded private key.
// It never contains private key bytes or passphrases.
type KeyMetadata struct {
	Algorithm       string `json:"algorithm"`
	KeyType         string `json:"key_type"`
	KeyBits         int    `json:"key_bits"`
	Format          string `json:"format"`
	Encrypted       bool   `json:"encrypted"`
	PublicKeySHA256 string `json:"public_key_sha256"`
	PublicKeyPin    string `json:"public_key_pin,omitempty"`
}

// SupportedKeyAlgorithms returns the canonical list of supported algorithms.
func SupportedKeyAlgorithms() []KeyAlgorithm {
	return []KeyAlgorithm{
		KeyAlgECDSAP256,
		KeyAlgECDSAP384,
		KeyAlgECDSAP521,
		KeyAlgEd25519,
		KeyAlgRSA2048,
		KeyAlgRSA3072,
		KeyAlgRSA4096,
	}
}

// GeneratePrivateKey generates a new cryptographic private key for alg.
// An empty alg defaults to "ecdsa-p256". Weak RSA (< 2048 bits) and unknown
// algorithms are rejected.
func GeneratePrivateKey(alg KeyAlgorithm) (crypto.Signer, KeyMetadata, error) {
	normalized := KeyAlgorithm(strings.ToLower(strings.TrimSpace(string(alg))))
	if normalized == "" {
		normalized = KeyAlgECDSAP256
	}

	var (
		signer crypto.Signer
		err    error
	)

	switch normalized {
	case KeyAlgECDSAP256:
		signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyAlgECDSAP384:
		signer, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case KeyAlgECDSAP521:
		signer, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case KeyAlgEd25519:
		_, priv, genErr := ed25519.GenerateKey(rand.Reader)
		signer, err = priv, genErr
	case KeyAlgRSA2048:
		signer, err = rsa.GenerateKey(rand.Reader, 2048)
	case KeyAlgRSA3072:
		signer, err = rsa.GenerateKey(rand.Reader, 3072)
	case KeyAlgRSA4096:
		signer, err = rsa.GenerateKey(rand.Reader, 4096)
	default:
		if strings.HasPrefix(string(normalized), "rsa-") {
			bitsStr := strings.TrimPrefix(string(normalized), "rsa-")
			if bits, parseErr := strconv.Atoi(bitsStr); parseErr == nil && bits < 2048 {
				return nil, KeyMetadata{}, fmt.Errorf("weak RSA key size %d is not permitted (minimum is 2048 bits; supported: rsa-2048, rsa-3072, rsa-4096)", bits)
			}
		}
		return nil, KeyMetadata{}, fmt.Errorf("unsupported key algorithm %q (supported: ecdsa-p256, ecdsa-p384, ecdsa-p521, ed25519, rsa-2048, rsa-3072, rsa-4096)", alg)
	}
	if err != nil {
		return nil, KeyMetadata{}, fmt.Errorf("failed to generate %s key: %w", normalized, err)
	}

	meta, err := buildKeyMetadata(signer, KeyFormatPKCS8, false)
	if err != nil {
		return nil, KeyMetadata{}, err
	}
	return signer, meta, nil
}

// EncodePrivateKeyPEM encodes signer to PEM.
// When passphrase is empty, format selects PKCS#8 ("pkcs8", default) or legacy
// PKCS#1/SEC1 ("legacy"; Ed25519 always uses PKCS#8).
// When passphrase is non-empty, the key is encrypted as a modern PKCS#8
// "ENCRYPTED PRIVATE KEY" using PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC).
func EncodePrivateKeyPEM(signer crypto.Signer, format KeyFormat, passphrase []byte) ([]byte, error) {
	if signer == nil {
		return nil, fmt.Errorf("cannot encode nil private key")
	}

	normFormat := KeyFormat(strings.ToLower(strings.TrimSpace(string(format))))
	if normFormat == "" {
		normFormat = KeyFormatPKCS8
	}
	if normFormat != KeyFormatPKCS8 && normFormat != KeyFormatLegacy {
		return nil, fmt.Errorf("unsupported key format %q (supported: pkcs8, legacy)", format)
	}

	if len(passphrase) > 0 {
		pkcs8DER, err := x509.MarshalPKCS8PrivateKey(signer)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal private key as PKCS#8: %w", err)
		}
		defer ZeroBytes(pkcs8DER)

		encDER, err := encryptPKCS8PBES2(pkcs8DER, passphrase, DefaultPBKDF2Iterations)
		if err != nil {
			return nil, err
		}
		return pem.EncodeToMemory(&pem.Block{
			Type:  "ENCRYPTED PRIVATE KEY",
			Bytes: encDER,
		}), nil
	}

	if normFormat == KeyFormatPKCS8 {
		der, err := x509.MarshalPKCS8PrivateKey(signer)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal private key as PKCS#8: %w", err)
		}
		defer ZeroBytes(der)
		return pem.EncodeToMemory(&pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: der,
		}), nil
	}

	switch k := signer.(type) {
	case *rsa.PrivateKey:
		der := x509.MarshalPKCS1PrivateKey(k)
		defer ZeroBytes(der)
		return pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: der,
		}), nil
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal ECDSA private key as SEC1: %w", err)
		}
		defer ZeroBytes(der)
		return pem.EncodeToMemory(&pem.Block{
			Type:  "EC PRIVATE KEY",
			Bytes: der,
		}), nil
	case ed25519.PrivateKey:
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal Ed25519 private key as PKCS#8: %w", err)
		}
		defer ZeroBytes(der)
		return pem.EncodeToMemory(&pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: der,
		}), nil
	default:
		return nil, fmt.Errorf("unsupported private key type %T", signer)
	}
}

// LoadPrivateKey reads a PEM or DER private key from path (PKCS#8, PKCS#1, SEC1,
// or PBES2 PKCS#8 ENCRYPTED PRIVATE KEY when passphrase is supplied).
// Decoded raw key byte buffers are scrubbed on a best-effort basis before returning.
func LoadPrivateKey(path string, passphrase []byte) (crypto.Signer, KeyMetadata, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, KeyMetadata{}, fmt.Errorf("cannot access private key file %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, KeyMetadata{}, fmt.Errorf("private key path %q is a directory", path)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, KeyMetadata{}, fmt.Errorf("cannot open private key file %q: %w", path, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxPrivateKeyFileBytes+1))
	defer ZeroBytes(raw)
	if err != nil {
		return nil, KeyMetadata{}, fmt.Errorf("cannot read private key file %q: %w", path, err)
	}
	if len(raw) > maxPrivateKeyFileBytes {
		return nil, KeyMetadata{}, fmt.Errorf("private key file %q exceeded 1 MB safety limit", path)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, KeyMetadata{}, fmt.Errorf("private key file %q is empty", path)
	}

	return parsePrivateKeyBytes(raw, passphrase)
}

func parsePrivateKeyBytes(raw []byte, passphrase []byte) (crypto.Signer, KeyMetadata, error) {
	rest := raw
	sawPEM := false

	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true

		upperType := strings.ToUpper(strings.TrimSpace(block.Type))
		switch upperType {
		case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE", "EC PARAMETERS":
			ZeroBytes(block.Bytes)
			continue
		case "OPENSSH PRIVATE KEY":
			ZeroBytes(block.Bytes)
			return nil, KeyMetadata{}, fmt.Errorf("OpenSSH private key format is not supported; convert to PKCS#8 PEM first")
		case "ENCRYPTED PRIVATE KEY":
			if len(passphrase) == 0 {
				ZeroBytes(block.Bytes)
				return nil, KeyMetadata{}, fmt.Errorf("private key is passphrase-encrypted (PKCS#8 ENCRYPTED PRIVATE KEY); provide a passphrase to decrypt")
			}
			plainDER, err := decryptPKCS8PBES2(block.Bytes, passphrase)
			ZeroBytes(block.Bytes)
			if err != nil {
				return nil, KeyMetadata{}, err
			}
			defer ZeroBytes(plainDER)
			signer, err := parsePKCS8Signer(plainDER)
			if err != nil {
				return nil, KeyMetadata{}, fmt.Errorf("failed to parse decrypted PKCS#8 private key (check passphrase): %w", err)
			}
			meta, err := buildKeyMetadata(signer, KeyFormatPKCS8, true)
			if err != nil {
				return nil, KeyMetadata{}, err
			}
			return signer, meta, nil
		}

		if hasLegacyPEMEncryptionHeaders(block) {
			ZeroBytes(block.Bytes)
			return nil, KeyMetadata{}, fmt.Errorf("legacy PEM-encrypted private keys (Proc-Type/DEK-Info) are deprecated and unsupported; convert to modern PKCS#8 PBES2 with 'openssl pkcs8 -topk8'")
		}

		signer, format, err := parseUnencryptedDERKey(block.Bytes, upperType)
		ZeroBytes(block.Bytes)
		if err != nil {
			return nil, KeyMetadata{}, err
		}
		meta, err := buildKeyMetadata(signer, format, false)
		if err != nil {
			return nil, KeyMetadata{}, err
		}
		return signer, meta, nil
	}

	if sawPEM {
		return nil, KeyMetadata{}, fmt.Errorf("no private key PEM block found in file")
	}

	// Fallback: raw DER (PKCS#8, PKCS#1, SEC1, or encrypted PKCS#8 DER).
	if signer, format, err := parseUnencryptedDERKey(raw, ""); err == nil {
		meta, metaErr := buildKeyMetadata(signer, format, false)
		if metaErr != nil {
			return nil, KeyMetadata{}, metaErr
		}
		return signer, meta, nil
	}

	// Check if raw DER is an EncryptedPrivateKeyInfo structure.
	if looksLikeEncryptedPKCS8DER(raw) {
		if len(passphrase) == 0 {
			return nil, KeyMetadata{}, fmt.Errorf("private key is passphrase-encrypted (PKCS#8 DER); provide a passphrase to decrypt")
		}
		plainDER, err := decryptPKCS8PBES2(raw, passphrase)
		if err != nil {
			return nil, KeyMetadata{}, err
		}
		defer ZeroBytes(plainDER)
		signer, err := parsePKCS8Signer(plainDER)
		if err != nil {
			return nil, KeyMetadata{}, fmt.Errorf("failed to parse decrypted PKCS#8 DER private key (check passphrase): %w", err)
		}
		meta, err := buildKeyMetadata(signer, KeyFormatPKCS8, true)
		if err != nil {
			return nil, KeyMetadata{}, err
		}
		return signer, meta, nil
	}

	return nil, KeyMetadata{}, fmt.Errorf("unsupported or malformed private key (expected RSA, ECDSA, or Ed25519 in PKCS#8, PKCS#1, or SEC1 format)")
}

func hasLegacyPEMEncryptionHeaders(block *pem.Block) bool {
	if block == nil {
		return false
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

func parseUnencryptedDERKey(der []byte, pemType string) (crypto.Signer, KeyFormat, error) {
	switch pemType {
	case "PRIVATE KEY":
		signer, err := parsePKCS8Signer(der)
		if err != nil {
			return nil, "", fmt.Errorf("failed to parse PKCS#8 private key: %w", err)
		}
		return signer, KeyFormatPKCS8, nil
	case "RSA PRIVATE KEY":
		priv, err := x509.ParsePKCS1PrivateKey(der)
		if err != nil {
			return nil, "", fmt.Errorf("failed to parse RSA PKCS#1 private key: %w", err)
		}
		return priv, KeyFormatLegacy, nil
	case "EC PRIVATE KEY":
		priv, err := x509.ParseECPrivateKey(der)
		if err != nil {
			return nil, "", fmt.Errorf("failed to parse ECDSA SEC1 private key: %w", err)
		}
		return priv, KeyFormatLegacy, nil
	}

	if signer, err := parsePKCS8Signer(der); err == nil {
		return signer, KeyFormatPKCS8, nil
	}
	if priv, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return priv, KeyFormatLegacy, nil
	}
	if priv, err := x509.ParseECPrivateKey(der); err == nil {
		return priv, KeyFormatLegacy, nil
	}
	return nil, "", fmt.Errorf("unsupported or malformed private key")
}

func parsePKCS8Signer(der []byte) (crypto.Signer, error) {
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return k, nil
	case *ecdsa.PrivateKey:
		return k, nil
	case ed25519.PrivateKey:
		return k, nil
	default:
		return nil, fmt.Errorf("unsupported private key algorithm %T (supported: RSA, ECDSA, Ed25519)", key)
	}
}

// PublicKeyPEM encodes pub as a SubjectPublicKeyInfo (PKIX) PEM block.
func PublicKeyPEM(pub crypto.PublicKey) ([]byte, error) {
	if pub == nil {
		return nil, fmt.Errorf("cannot encode nil public key")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}), nil
}

// SPKISHA256 computes the SHA-256 digest of the DER-encoded SubjectPublicKeyInfo
// for pub, returning both uppercase hex and standard Base64 pin strings.
func SPKISHA256(pub crypto.PublicKey) (hexStr string, pinBase64 string, err error) {
	if pub == nil {
		return "", "", fmt.Errorf("cannot hash nil public key")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("failed to marshal SubjectPublicKeyInfo: %w", err)
	}
	sum := sha256.Sum256(der)
	return fmt.Sprintf("%X", sum), base64.StdEncoding.EncodeToString(sum[:]), nil
}

func describePublicKey(pub crypto.PublicKey) (alg string, keyType string, bits int, err error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		b := k.N.BitLen()
		return fmt.Sprintf("rsa-%d", b), "RSA", b, nil
	case *ecdsa.PublicKey:
		curve := k.Curve.Params().Name
		b := k.Curve.Params().BitSize
		algName := "ecdsa-" + strings.ToLower(strings.ReplaceAll(curve, "-", ""))
		return algName, fmt.Sprintf("ECDSA %s", curve), b, nil
	case ed25519.PublicKey:
		return string(KeyAlgEd25519), "Ed25519", 256, nil
	default:
		return "", "", 0, fmt.Errorf("unsupported public key type %T", pub)
	}
}

func buildKeyMetadata(signer crypto.Signer, format KeyFormat, encrypted bool) (KeyMetadata, error) {
	alg, keyType, bits, err := describePublicKey(signer.Public())
	if err != nil {
		return KeyMetadata{}, err
	}
	hexStr, pinB64, err := SPKISHA256(signer.Public())
	if err != nil {
		return KeyMetadata{}, err
	}
	return KeyMetadata{
		Algorithm:       alg,
		KeyType:         keyType,
		KeyBits:         bits,
		Format:          string(format),
		Encrypted:       encrypted,
		PublicKeySHA256: hexStr,
		PublicKeyPin:    pinB64,
	}, nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	type equaler interface {
		Equal(crypto.PublicKey) bool
	}
	if eq, ok := a.(equaler); ok {
		return eq.Equal(b)
	}
	return false
}

// ValidatePublicKeyStrength enforces minimum cryptographic key strength:
// RSA >= 2048 bits, ECDSA >= P-256 (256 bits), or Ed25519.
func ValidatePublicKeyStrength(pub crypto.PublicKey, label string) error {
	if label == "" {
		label = "certificate"
	}
	if pub == nil {
		return fmt.Errorf("%s public key is nil", label)
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k == nil || k.N == nil {
			return fmt.Errorf("invalid %s RSA public key", label)
		}
		if bits := k.N.BitLen(); bits < 2048 {
			return fmt.Errorf("weak %s RSA key size (%d-bit); minimum permitted is 2048-bit", label, bits)
		}
		return nil
	case *ecdsa.PublicKey:
		if k == nil || k.Curve == nil {
			return fmt.Errorf("invalid %s ECDSA public key", label)
		}
		bits := k.Curve.Params().BitSize
		if bits < 256 {
			return fmt.Errorf("weak %s ECDSA curve %s (%d-bit); minimum permitted is P-256 (256-bit)", label, k.Curve.Params().Name, bits)
		}
		return nil
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid %s Ed25519 public key length (%d bytes)", label, len(k))
		}
		return nil
	default:
		return fmt.Errorf("unsupported %s public key algorithm %T (supported: RSA >= 2048-bit, ECDSA >= P-256, Ed25519)", label, pub)
	}
}

// --- RFC 5958 / RFC 8018 PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC) ---

var (
	oidPBES2          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACWithSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACWithSHA224 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 8}
	oidHMACWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
	oidAES128CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC      = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidDESEDE3CBC     = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
)

type encryptedPrivateKeyInfo struct {
	EncryptionAlgorithm pkix.AlgorithmIdentifier
	EncryptedData       []byte
}

type pbes2Params struct {
	KeyDerivationFunc pkix.AlgorithmIdentifier
	EncryptionScheme  pkix.AlgorithmIdentifier
}

type pbkdf2ParamsEncode struct {
	Salt           []byte
	IterationCount int
	PRF            pkix.AlgorithmIdentifier
}

type pbkdf2ParamsDecode struct {
	Salt           []byte
	IterationCount int
	KeyLength      int                      `asn1:"optional"`
	PRF            pkix.AlgorithmIdentifier `asn1:"optional"`
}

func looksLikeEncryptedPKCS8DER(der []byte) bool {
	var epki encryptedPrivateKeyInfo
	rest, err := asn1.Unmarshal(der, &epki)
	if err != nil || len(rest) != 0 {
		return false
	}
	return epki.EncryptionAlgorithm.Algorithm.Equal(oidPBES2) && len(epki.EncryptedData) > 0
}

func encryptPKCS8PBES2(pkcs8DER []byte, passphrase []byte, iterations int) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, fmt.Errorf("passphrase cannot be empty for PBES2 encryption")
	}
	if iterations < 1 {
		iterations = DefaultPBKDF2Iterations
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("failed to generate PBKDF2 salt: %w", err)
	}
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("failed to generate AES-CBC IV: %w", err)
	}

	dk := pbkdf2.Key(passphrase, salt, iterations, 32, sha256.New)
	defer ZeroBytes(dk)

	block, err := aes.NewCipher(dk)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize AES-256 cipher: %w", err)
	}

	padded := pkcs7Pad(pkcs8DER, aes.BlockSize)
	defer ZeroBytes(padded)

	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	kdfParamsDER, err := asn1.Marshal(pbkdf2ParamsEncode{
		Salt:           salt,
		IterationCount: iterations,
		PRF: pkix.AlgorithmIdentifier{
			Algorithm:  oidHMACWithSHA256,
			Parameters: asn1.NullRawValue,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal PBKDF2 parameters: %w", err)
	}

	ivDER, err := asn1.Marshal(iv)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal AES-CBC IV: %w", err)
	}

	pbes2DER, err := asn1.Marshal(pbes2Params{
		KeyDerivationFunc: pkix.AlgorithmIdentifier{
			Algorithm:  oidPBKDF2,
			Parameters: asn1.RawValue{FullBytes: kdfParamsDER},
		},
		EncryptionScheme: pkix.AlgorithmIdentifier{
			Algorithm:  oidAES256CBC,
			Parameters: asn1.RawValue{FullBytes: ivDER},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal PBES2 parameters: %w", err)
	}

	out, err := asn1.Marshal(encryptedPrivateKeyInfo{
		EncryptionAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm:  oidPBES2,
			Parameters: asn1.RawValue{FullBytes: pbes2DER},
		},
		EncryptedData: ciphertext,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal EncryptedPrivateKeyInfo: %w", err)
	}
	return out, nil
}

func decryptPKCS8PBES2(encDER []byte, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, fmt.Errorf("passphrase required to decrypt PKCS#8 private key")
	}

	var epki encryptedPrivateKeyInfo
	rest, err := asn1.Unmarshal(encDER, &epki)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("failed to parse PKCS#8 EncryptedPrivateKeyInfo ASN.1 structure")
	}

	if !epki.EncryptionAlgorithm.Algorithm.Equal(oidPBES2) {
		return nil, fmt.Errorf("unsupported PKCS#8 encryption algorithm OID %s (only PBES2 is supported)", epki.EncryptionAlgorithm.Algorithm)
	}

	var params pbes2Params
	rest, err = asn1.Unmarshal(epki.EncryptionAlgorithm.Parameters.FullBytes, &params)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("failed to parse PBES2 parameters")
	}

	if !params.KeyDerivationFunc.Algorithm.Equal(oidPBKDF2) {
		return nil, fmt.Errorf("unsupported PBES2 KDF OID %s (only PBKDF2 is supported)", params.KeyDerivationFunc.Algorithm)
	}

	var kdf pbkdf2ParamsDecode
	rest, err = asn1.Unmarshal(params.KeyDerivationFunc.Parameters.FullBytes, &kdf)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("failed to parse PBKDF2 parameters")
	}
	if len(kdf.Salt) == 0 {
		return nil, fmt.Errorf("invalid PBKDF2 parameters: empty salt")
	}
	if kdf.IterationCount < 1 || kdf.IterationCount > maxPBKDF2Iterations {
		return nil, fmt.Errorf("invalid PBKDF2 iteration count %d", kdf.IterationCount)
	}

	hashFunc, err := resolvePBKDF2PRF(kdf.PRF.Algorithm)
	if err != nil {
		return nil, err
	}

	keyLen, blockSize, newCipher, err := resolvePBES2Cipher(params.EncryptionScheme.Algorithm)
	if err != nil {
		return nil, err
	}
	if kdf.KeyLength > 0 && kdf.KeyLength != keyLen {
		return nil, fmt.Errorf("PBKDF2 key length %d does not match cipher key length %d", kdf.KeyLength, keyLen)
	}

	var iv []byte
	rest, err = asn1.Unmarshal(params.EncryptionScheme.Parameters.FullBytes, &iv)
	if err != nil || len(rest) != 0 || len(iv) != blockSize {
		return nil, fmt.Errorf("invalid PBES2 cipher IV (expected %d bytes)", blockSize)
	}

	if len(epki.EncryptedData) == 0 || len(epki.EncryptedData)%blockSize != 0 {
		return nil, fmt.Errorf("invalid PBES2 ciphertext length")
	}

	dk := pbkdf2.Key(passphrase, kdf.Salt, kdf.IterationCount, keyLen, hashFunc)
	defer ZeroBytes(dk)

	block, err := newCipher(dk)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize PBES2 cipher: %w", err)
	}

	plaintext := make([]byte, len(epki.EncryptedData))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, epki.EncryptedData)

	unpadded, err := pkcs7Unpad(plaintext, blockSize)
	if err != nil {
		ZeroBytes(plaintext)
		return nil, fmt.Errorf("failed to decrypt private key (incorrect passphrase or corrupted key)")
	}
	out := append([]byte(nil), unpadded...)
	ZeroBytes(plaintext)
	return out, nil
}

func resolvePBKDF2PRF(oid asn1.ObjectIdentifier) (func() hash.Hash, error) {
	if len(oid) == 0 || oid.Equal(oidHMACWithSHA1) {
		return sha1.New, nil
	}
	if oid.Equal(oidHMACWithSHA224) {
		return sha256.New224, nil
	}
	if oid.Equal(oidHMACWithSHA256) {
		return sha256.New, nil
	}
	if oid.Equal(oidHMACWithSHA384) {
		return sha512.New384, nil
	}
	if oid.Equal(oidHMACWithSHA512) {
		return sha512.New, nil
	}
	return nil, fmt.Errorf("unsupported PBKDF2 PRF OID %s", oid)
}

func resolvePBES2Cipher(oid asn1.ObjectIdentifier) (keyLen int, blockSize int, newCipher func([]byte) (cipher.Block, error), err error) {
	switch {
	case oid.Equal(oidAES256CBC):
		return 32, aes.BlockSize, aes.NewCipher, nil
	case oid.Equal(oidAES192CBC):
		return 24, aes.BlockSize, aes.NewCipher, nil
	case oid.Equal(oidAES128CBC):
		return 16, aes.BlockSize, aes.NewCipher, nil
	case oid.Equal(oidDESEDE3CBC):
		return 24, des.BlockSize, des.NewTripleDESCipher, nil
	default:
		return 0, 0, nil, fmt.Errorf("unsupported PBES2 encryption scheme OID %s", oid)
	}
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padLen)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid padded length")
	}
	padLen := int(data[len(data)-1])
	if padLen < 1 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New("invalid padding byte")
	}
	var diff byte
	for i := len(data) - padLen; i < len(data); i++ {
		diff |= data[i] ^ byte(padLen)
	}
	if diff != 0 {
		return nil, errors.New("invalid padding bytes")
	}
	return data[:len(data)-padLen], nil
}
