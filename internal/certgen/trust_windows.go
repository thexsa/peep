//go:build windows

package certgen

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func resolveWindowsCertutilBinary() string {
	sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = strings.TrimSpace(os.Getenv("WINDIR"))
	}
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	preferred := []string{filepath.Join(sysRoot, "System32", "certutil.exe")}
	return resolveSystemBinary(preferred, "certutil.exe")
}

func buildWindowsInstallCommand(certutilBin, certPath string, userStore bool) []string {
	if userStore {
		return []string{certutilBin, "-user", "-addstore", "-f", "Root", certPath}
	}
	return []string{certutilBin, "-addstore", "-f", "Root", certPath}
}

func planTrustInstallOS(info *validatedCACert, opts TrustOptions) (*TrustAction, error) {
	certutilBin := resolveWindowsCertutilBinary()
	if opts.UserStore {
		return &TrustAction{
			OS:                "windows",
			Store:             `CurrentUser\Root`,
			Command:           buildWindowsInstallCommand(certutilBin, info.AbsPath, true),
			NeedsAdmin:        false,
			Notes:             "Adds CA to the current user's Trusted Root Certification Authorities store (Windows may display a confirmation dialog).",
			Subject:           info.Cert.Subject.String(),
			FingerprintSHA1:   info.SHA1,
			FingerprintSHA256: info.SHA256,
		}, nil
	}

	return &TrustAction{
		OS:                "windows",
		Store:             `LocalMachine\Root`,
		Command:           buildWindowsInstallCommand(certutilBin, info.AbsPath, false),
		NeedsAdmin:        true,
		Notes:             "Adds CA to the LocalMachine Trusted Root Certification Authorities store (requires elevated Administrator terminal). Use --user for CurrentUser\\Root.",
		Subject:           info.Cert.Subject.String(),
		FingerprintSHA1:   info.SHA1,
		FingerprintSHA256: info.SHA256,
	}, nil
}

func planTrustUninstallOS(info *validatedCACert, opts TrustOptions) (*TrustAction, error) {
	certutilBin := resolveWindowsCertutilBinary()
	if opts.UserStore {
		return &TrustAction{
			OS:                "windows",
			Store:             `CurrentUser\Root`,
			Command:           []string{certutilBin, "-user", "-delstore", "Root", info.SHA1},
			NeedsAdmin:        false,
			Notes:             "Removes CA from CurrentUser\\Root by SHA-1 thumbprint.",
			Subject:           info.Cert.Subject.String(),
			FingerprintSHA1:   info.SHA1,
			FingerprintSHA256: info.SHA256,
		}, nil
	}

	return &TrustAction{
		OS:                "windows",
		Store:             `LocalMachine\Root`,
		Command:           []string{certutilBin, "-delstore", "Root", info.SHA1},
		NeedsAdmin:        true,
		Notes:             "Removes CA from LocalMachine\\Root by SHA-1 thumbprint (requires elevated Administrator terminal).",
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
	tmpCertPath, cleanup, err := writeValidatedTrustTempFile(info.PEM)
	if err != nil {
		return action, err
	}
	defer cleanup()

	execCmd := buildWindowsInstallCommand(action.Command[0], tmpCertPath, opts.UserStore)
	if err := runWindowsTrustCommand(execCmd, action.NeedsAdmin); err != nil {
		return action, err
	}
	return action, nil
}

func uninstallTrustCAOS(info *validatedCACert, opts TrustOptions) (*TrustAction, error) {
	action, err := planTrustUninstallOS(info, opts)
	if err != nil {
		return nil, err
	}
	if err := runWindowsTrustCommand(action.Command, action.NeedsAdmin); err != nil {
		return action, err
	}
	return action, nil
}

func runWindowsTrustCommand(args []string, needsAdmin bool) error {
	if len(args) == 0 {
		return fmt.Errorf("no trust command configured")
	}
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		hint := ""
		if needsAdmin {
			hint = " (retry from an elevated Administrator prompt or use --user)"
		}
		if detail != "" {
			return fmt.Errorf("trust command %q failed: %w: %s%s", strings.Join(args, " "), err, detail, hint)
		}
		return fmt.Errorf("trust command %q failed: %w%s", strings.Join(args, " "), err, hint)
	}
	return nil
}
