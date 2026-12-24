package certgen

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const maxTrustCertFileBytes = 10 * 1024 * 1024

// TrustAction describes an OS trust-store install or uninstall plan/result.
type TrustAction struct {
	OS                string   `json:"os"`
	Store             string   `json:"store"`
	Command           []string `json:"command,omitempty"`
	TargetPath        string   `json:"target_path,omitempty"`
	NeedsAdmin        bool     `json:"needs_admin"`
	Notes             string   `json:"notes,omitempty"`
	Subject           string   `json:"subject,omitempty"`
	FingerprintSHA1   string   `json:"fingerprint_sha1,omitempty"`
	FingerprintSHA256 string   `json:"fingerprint_sha256,omitempty"`
}

// TrustOptions customizes OS trust-store operations.
type TrustOptions struct {
	// UserStore targets the current user's trust store instead of the system-wide
	// trust store where supported (macOS login keychain, Windows CurrentUser\Root).
	UserStore bool
}

type validatedCACert struct {
	Cert    *x509.Certificate
	AbsPath string
	PEM     []byte
	SHA1    string
	SHA256  string
	Stem    string
}

// PlanTrustInstall validates caPath as a CA certificate and returns the exact
// OS-specific install plan without modifying system state (safe for --dry-run).
func PlanTrustInstall(caPath string) (*TrustAction, error) {
	return PlanTrustInstallWithOptions(caPath, TrustOptions{})
}

// PlanTrustUninstall validates caPath as a CA certificate and returns the exact
// OS-specific uninstall plan without modifying system state (safe for --dry-run).
func PlanTrustUninstall(caPath string) (*TrustAction, error) {
	return PlanTrustUninstallWithOptions(caPath, TrustOptions{})
}

// InstallTrustCA validates caPath as a CA certificate and installs it into the
// host OS trust store.
func InstallTrustCA(caPath string) (*TrustAction, error) {
	return InstallTrustCAWithOptions(caPath, TrustOptions{})
}

// UninstallTrustCA validates caPath as a CA certificate and removes it from the
// host OS trust store.
func UninstallTrustCA(caPath string) (*TrustAction, error) {
	return UninstallTrustCAWithOptions(caPath, TrustOptions{})
}

// PlanTrustInstallWithOptions validates caPath as a CA certificate and returns
// the OS-specific install plan using opts without mutating the trust store.
func PlanTrustInstallWithOptions(caPath string, opts TrustOptions) (*TrustAction, error) {
	info, err := loadAndValidateCACert(caPath)
	if err != nil {
		return nil, err
	}
	return planTrustInstallOS(info, opts)
}

// PlanTrustUninstallWithOptions validates caPath as a CA certificate and returns
// the OS-specific uninstall plan using opts without mutating the trust store.
func PlanTrustUninstallWithOptions(caPath string, opts TrustOptions) (*TrustAction, error) {
	info, err := loadAndValidateCACert(caPath)
	if err != nil {
		return nil, err
	}
	return planTrustUninstallOS(info, opts)
}

// InstallTrustCAWithOptions validates caPath and installs it into the OS trust store.
func InstallTrustCAWithOptions(caPath string, opts TrustOptions) (*TrustAction, error) {
	info, err := loadAndValidateCACert(caPath)
	if err != nil {
		return nil, err
	}
	return installTrustCAOS(info, opts)
}

// UninstallTrustCAWithOptions validates caPath and removes it from the OS trust store.
func UninstallTrustCAWithOptions(caPath string, opts TrustOptions) (*TrustAction, error) {
	info, err := loadAndValidateCACert(caPath)
	if err != nil {
		return nil, err
	}
	return uninstallTrustCAOS(info, opts)
}

func loadAndValidateCACert(caPath string) (*validatedCACert, error) {
	if strings.TrimSpace(caPath) == "" {
		return nil, fmt.Errorf("CA certificate path cannot be empty")
	}
	absPath, err := filepath.Abs(caPath)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve absolute path for %q: %w", caPath, err)
	}

	raw, err := readBoundedFile(absPath, maxTrustCertFileBytes, "CA certificate")
	if err != nil {
		return nil, err
	}

	cert, err := parseFirstCert(raw, caPath)
	if err != nil {
		return nil, err
	}

	if !cert.IsCA {
		return nil, fmt.Errorf("certificate %q (%s) is not a CA certificate (BasicConstraints CA:FALSE); refusing to trust an end-entity certificate as a root CA",
			caPath, certLabel(cert))
	}

	sum1 := sha1.Sum(cert.Raw)
	sum256 := sha256.Sum256(cert.Raw)
	sha1Hex := fmt.Sprintf("%X", sum1)
	sha256Hex := fmt.Sprintf("%X", sum256)

	return &validatedCACert{
		Cert:    cert,
		AbsPath: absPath,
		PEM:     encodeCertPEM(cert),
		SHA1:    sha1Hex,
		SHA256:  sha256Hex,
		Stem:    trustCertStem(cert, sha256Hex),
	}, nil
}

func parseFirstCert(raw []byte, path string) (*x509.Certificate, error) {
	rest := raw
	sawPEM := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		upper := strings.ToUpper(strings.TrimSpace(block.Type))
		if upper == "CERTIFICATE" || upper == "TRUSTED CERTIFICATE" || upper == "X509 CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse PEM certificate in %q: %w", path, err)
			}
			return cert, nil
		}
	}
	if sawPEM {
		return nil, fmt.Errorf("no CERTIFICATE PEM block found in %q", path)
	}

	certs, err := x509.ParseCertificates(raw)
	if err != nil || len(certs) == 0 {
		return nil, fmt.Errorf("failed to parse %q as PEM or DER X.509 certificate: %w", path, err)
	}
	return certs[0], nil
}

func trustCertStem(cert *x509.Certificate, sha256Hex string) string {
	name := cert.Subject.CommonName
	if name == "" && len(cert.Subject.Organization) > 0 {
		name = cert.Subject.Organization[0]
	}
	if name == "" {
		name = "ca"
	}

	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(name) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
		if b.Len() >= 40 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "ca"
	}

	shortHash := strings.ToLower(sha256Hex)
	if len(shortHash) > 8 {
		shortHash = shortHash[:8]
	}
	return "peep-" + slug + "-" + shortHash
}

func pathExistsDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// resolveSystemBinary prefers trusted absolute OS binary paths before falling
// back to exec.LookPath so privileged trust operations are resilient to PATH hijacking.
func resolveSystemBinary(preferredPaths []string, fallbackName string) string {
	for _, p := range preferredPaths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil || fi.IsDir() {
			continue
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o111 == 0 {
			continue
		}
		return p
	}
	if found, err := exec.LookPath(fallbackName); err == nil && found != "" {
		return found
	}
	return fallbackName
}

// writeValidatedTrustTempFile materializes validated PEM bytes into a private
// owner-only temporary directory so privileged trust commands never consume an
// untrusted user-writable path directly (preventing TOCTOU swap attacks).
func writeValidatedTrustTempFile(pemData []byte) (string, func(), error) {
	tmpDir, err := os.MkdirTemp("", "peep-trust-*")
	if err != nil {
		return "", nil, fmt.Errorf("failed to create secure temporary directory: %w", err)
	}
	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}
	if err := restrictDirOwnerOnly(tmpDir); err != nil {
		cleanup()
		return "", nil, err
	}
	tmpPath := filepath.Join(tmpDir, "ca.pem")
	if err := WriteFileAtomic(tmpPath, pemData, 0o600, true); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("failed to materialize validated CA certificate: %w", err)
	}
	return tmpPath, cleanup, nil
}

// shellQuotePOSIX returns a POSIX-shell single-quoted copy of s.
func shellQuotePOSIX(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}
