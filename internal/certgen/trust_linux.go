//go:build linux

package certgen

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type linuxTrustBackend struct {
	store        string
	anchorDir    string
	ext          string
	installCmd   []string
	uninstallCmd []string
}

func resolveLinuxTrustBinary(name string) string {
	switch name {
	case "update-ca-certificates":
		return resolveSystemBinary([]string{
			"/usr/sbin/update-ca-certificates",
			"/usr/bin/update-ca-certificates",
			"/sbin/update-ca-certificates",
		}, name)
	case "update-ca-trust":
		return resolveSystemBinary([]string{
			"/usr/bin/update-ca-trust",
			"/usr/sbin/update-ca-trust",
		}, name)
	default:
		return resolveSystemBinary(nil, name)
	}
}

func hasLinuxTrustBinary(name string) bool {
	resolved := resolveLinuxTrustBinary(name)
	if filepath.IsAbs(resolved) {
		return true
	}
	_, err := exec.LookPath(name)
	return err == nil
}

func detectLinuxTrustBackend() (*linuxTrustBackend, bool) {
	b, ok := detectLinuxTrustBackendWith(pathExistsDir, hasLinuxTrustBinary)
	if !ok {
		return nil, false
	}
	if len(b.installCmd) > 0 {
		b.installCmd[0] = resolveLinuxTrustBinary(b.installCmd[0])
	}
	if len(b.uninstallCmd) > 0 {
		b.uninstallCmd[0] = resolveLinuxTrustBinary(b.uninstallCmd[0])
	}
	return b, true
}

func detectLinuxTrustBackendWith(dirExists func(string) bool, hasBinary func(string) bool) (*linuxTrustBackend, bool) {
	// Check anchor directories first to distinguish SUSE from Debian/Ubuntu
	// (both ship update-ca-certificates).
	switch {
	case dirExists("/usr/local/share/ca-certificates"):
		return &linuxTrustBackend{
			store:        "Debian/Ubuntu CA certificates (/usr/local/share/ca-certificates)",
			anchorDir:    "/usr/local/share/ca-certificates",
			ext:          ".crt",
			installCmd:   []string{"update-ca-certificates"},
			uninstallCmd: []string{"update-ca-certificates", "--fresh"},
		}, true

	case dirExists("/etc/pki/ca-trust/source/anchors"):
		return &linuxTrustBackend{
			store:        "RHEL/Fedora/CentOS CA trust (/etc/pki/ca-trust/source/anchors)",
			anchorDir:    "/etc/pki/ca-trust/source/anchors",
			ext:          ".pem",
			installCmd:   []string{"update-ca-trust", "extract"},
			uninstallCmd: []string{"update-ca-trust", "extract"},
		}, true

	case dirExists("/etc/pki/trust/anchors"):
		return &linuxTrustBackend{
			store:        "SUSE CA trust (/etc/pki/trust/anchors)",
			anchorDir:    "/etc/pki/trust/anchors",
			ext:          ".pem",
			installCmd:   []string{"update-ca-certificates"},
			uninstallCmd: []string{"update-ca-certificates"},
		}, true

	case dirExists("/etc/ca-certificates/trust-source/anchors"):
		return &linuxTrustBackend{
			store:        "Arch Linux CA trust (/etc/ca-certificates/trust-source/anchors)",
			anchorDir:    "/etc/ca-certificates/trust-source/anchors",
			ext:          ".crt",
			installCmd:   []string{"update-ca-trust"},
			uninstallCmd: []string{"update-ca-trust"},
		}, true

	case hasBinary("update-ca-certificates"):
		return &linuxTrustBackend{
			store:        "Debian/Ubuntu CA certificates (/usr/local/share/ca-certificates)",
			anchorDir:    "/usr/local/share/ca-certificates",
			ext:          ".crt",
			installCmd:   []string{"update-ca-certificates"},
			uninstallCmd: []string{"update-ca-certificates", "--fresh"},
		}, true

	case hasBinary("update-ca-trust"):
		return &linuxTrustBackend{
			store:        "RHEL/Fedora/CentOS CA trust (/etc/pki/ca-trust/source/anchors)",
			anchorDir:    "/etc/pki/ca-trust/source/anchors",
			ext:          ".pem",
			installCmd:   []string{"update-ca-trust", "extract"},
			uninstallCmd: []string{"update-ca-trust", "extract"},
		}, true
	}

	return nil, false
}

func validateLinuxTrustOptions(opts TrustOptions) error {
	if opts.UserStore {
		return fmt.Errorf("--user trust store is not supported on Linux (system CA trust anchors are system-wide only); omit --user with sudo, or use --ca-bundle / SSL_CERT_FILE for per-user trust")
	}
	return nil
}

func planTrustInstallOS(info *validatedCACert, opts TrustOptions) (*TrustAction, error) {
	if err := validateLinuxTrustOptions(opts); err != nil {
		return nil, err
	}

	backend, ok := detectLinuxTrustBackend()
	if !ok {
		return &TrustAction{
			OS:                "linux",
			Store:             "unsupported",
			NeedsAdmin:        true,
			Notes:             fmt.Sprintf("Could not detect a standard Linux CA trust store tool (update-ca-certificates or update-ca-trust). Use --ca-bundle %s or set SSL_CERT_FILE=%s instead.", info.AbsPath, info.AbsPath),
			Subject:           info.Cert.Subject.String(),
			FingerprintSHA1:   info.SHA1,
			FingerprintSHA256: info.SHA256,
		}, nil
	}

	targetPath := filepath.Join(backend.anchorDir, info.Stem+backend.ext)
	return &TrustAction{
		OS:                "linux",
		Store:             backend.store,
		Command:           append([]string(nil), backend.installCmd...),
		TargetPath:        targetPath,
		NeedsAdmin:        true,
		Notes:             fmt.Sprintf("Writes PEM CA certificate to %s (mode 0644) and runs %s (requires root/sudo).", targetPath, strings.Join(backend.installCmd, " ")),
		Subject:           info.Cert.Subject.String(),
		FingerprintSHA1:   info.SHA1,
		FingerprintSHA256: info.SHA256,
	}, nil
}

func planTrustUninstallOS(info *validatedCACert, opts TrustOptions) (*TrustAction, error) {
	if err := validateLinuxTrustOptions(opts); err != nil {
		return nil, err
	}

	backend, ok := detectLinuxTrustBackend()
	if !ok {
		return &TrustAction{
			OS:                "linux",
			Store:             "unsupported",
			NeedsAdmin:        true,
			Notes:             "Could not detect a standard Linux CA trust store tool (update-ca-certificates or update-ca-trust).",
			Subject:           info.Cert.Subject.String(),
			FingerprintSHA1:   info.SHA1,
			FingerprintSHA256: info.SHA256,
		}, nil
	}

	targetPath := filepath.Join(backend.anchorDir, info.Stem+backend.ext)
	return &TrustAction{
		OS:                "linux",
		Store:             backend.store,
		Command:           append([]string(nil), backend.uninstallCmd...),
		TargetPath:        targetPath,
		NeedsAdmin:        true,
		Notes:             fmt.Sprintf("Removes %s and runs %s (requires root/sudo).", targetPath, strings.Join(backend.uninstallCmd, " ")),
		Subject:           info.Cert.Subject.String(),
		FingerprintSHA1:   info.SHA1,
		FingerprintSHA256: info.SHA256,
	}, nil
}

func installTrustCAOS(info *validatedCACert, opts TrustOptions) (*TrustAction, error) {
	action, err := planTrustInstallOS(info, opts)
	if err != nil {
		return nil, err
	}
	if action.TargetPath == "" || len(action.Command) == 0 {
		return action, fmt.Errorf("%s", action.Notes)
	}

	return installLinuxTrustWithRunner(action, info.PEM, runLinuxTrustCommand)
}

func installLinuxTrustWithRunner(action *TrustAction, pemData []byte, runner func([]string) error) (*TrustAction, error) {
	prevData, prevErr := os.ReadFile(action.TargetPath)
	hadPrev := prevErr == nil

	if err := WriteFileAtomic(action.TargetPath, pemData, 0o644, true); err != nil {
		return action, fmt.Errorf("failed to install CA certificate to %q (retry with sudo): %w", action.TargetPath, err)
	}
	if err := runner(action.Command); err != nil {
		// Roll back the anchor file so no orphan/corrupt CA remains on disk.
		if hadPrev {
			if restoreErr := WriteFileAtomic(action.TargetPath, prevData, 0o644, true); restoreErr != nil {
				_ = os.Remove(action.TargetPath)
			}
		} else {
			_ = os.Remove(action.TargetPath)
		}
		return action, err
	}
	return action, nil
}

func uninstallTrustCAOS(info *validatedCACert, opts TrustOptions) (*TrustAction, error) {
	action, err := planTrustUninstallOS(info, opts)
	if err != nil {
		return nil, err
	}
	if action.TargetPath == "" || len(action.Command) == 0 {
		return action, fmt.Errorf("%s", action.Notes)
	}

	return uninstallLinuxTrustWithRunner(action, runLinuxTrustCommand)
}

func uninstallLinuxTrustWithRunner(action *TrustAction, runner func([]string) error) (*TrustAction, error) {
	prevData, prevErr := os.ReadFile(action.TargetPath)
	hadPrev := prevErr == nil

	if err := os.Remove(action.TargetPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return action, fmt.Errorf("failed to remove CA certificate %q (retry with sudo): %w", action.TargetPath, err)
	}
	if err := runner(action.Command); err != nil {
		if hadPrev {
			_ = WriteFileAtomic(action.TargetPath, prevData, 0o644, true)
		}
		return action, err
	}
	return action, nil
}

func runLinuxTrustCommand(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("no trust command configured")
	}
	bin := args[0]
	if !filepath.IsAbs(bin) {
		bin = resolveLinuxTrustBinary(bin)
	}
	out, err := exec.Command(bin, args[1:]...).CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return fmt.Errorf("trust update command %q failed (retry with sudo): %w: %s", strings.Join(args, " "), err, detail)
		}
		return fmt.Errorf("trust update command %q failed (retry with sudo): %w", strings.Join(args, " "), err)
	}
	return nil
}
