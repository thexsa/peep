//go:build darwin

package certgen

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const darwinSystemKeychain = "/Library/Keychains/System.keychain"

func resolveDarwinSecurityBinary() string {
	return resolveSystemBinary([]string{"/usr/bin/security"}, "security")
}

func darwinKeychainPath(opts TrustOptions) (string, bool, error) {
	if opts.UserStore {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", false, fmt.Errorf("failed to resolve home directory for user login keychain: %w", err)
		}
		return filepath.Join(home, "Library", "Keychains", "login.keychain-db"), false, nil
	}
	return darwinSystemKeychain, true, nil
}

func darwinTrustResultType(info *validatedCACert) string {
	if info != nil && info.Cert != nil && !isSelfSignedCert(info.Cert) {
		return "trustAsRoot"
	}
	return "trustRoot"
}

func buildDarwinInstallCommand(securityBin, trustResult, keychain, certPath string, userStore bool) []string {
	if userStore {
		return []string{securityBin, "add-trusted-cert", "-r", trustResult, "-k", keychain, certPath}
	}
	return []string{securityBin, "add-trusted-cert", "-d", "-r", trustResult, "-k", keychain, certPath}
}

func buildDarwinUninstallCommand(securityBin, certPath string, userStore bool) []string {
	if userStore {
		return []string{securityBin, "remove-trusted-cert", certPath}
	}
	return []string{securityBin, "remove-trusted-cert", "-d", certPath}
}

func planTrustInstallOS(info *validatedCACert, opts TrustOptions) (*TrustAction, error) {
	keychain, needsAdmin, err := darwinKeychainPath(opts)
	if err != nil {
		return nil, err
	}

	securityBin := resolveDarwinSecurityBinary()
	trustResult := darwinTrustResultType(info)
	cmd := buildDarwinInstallCommand(securityBin, trustResult, keychain, info.AbsPath, opts.UserStore)

	var notes string
	if opts.UserStore {
		notes = "Adds CA to the current user's login keychain without root privileges; macOS may prompt for keychain authentication."
	} else {
		notes = "Adds CA to the macOS System keychain (requires sudo/administrator privileges). Use --user to install in your login keychain instead."
	}

	return &TrustAction{
		OS:                "darwin",
		Store:             keychain,
		Command:           cmd,
		NeedsAdmin:        needsAdmin,
		Notes:             notes,
		Subject:           info.Cert.Subject.String(),
		FingerprintSHA1:   info.SHA1,
		FingerprintSHA256: info.SHA256,
	}, nil
}

func planTrustUninstallOS(info *validatedCACert, opts TrustOptions) (*TrustAction, error) {
	keychain, needsAdmin, err := darwinKeychainPath(opts)
	if err != nil {
		return nil, err
	}

	securityBin := resolveDarwinSecurityBinary()
	cmd := buildDarwinUninstallCommand(securityBin, info.AbsPath, opts.UserStore)
	quotedKeychain := shellQuotePOSIX(keychain)

	var notes string
	if opts.UserStore {
		notes = fmt.Sprintf("Removes user trust settings for the CA. To also remove the certificate entry from login keychain, run: %s delete-certificate -Z %s %s", securityBin, info.SHA1, quotedKeychain)
	} else {
		notes = fmt.Sprintf("Removes system trust settings for the CA (requires sudo). To also delete the certificate entry, run: sudo %s delete-certificate -Z %s %s", securityBin, info.SHA1, quotedKeychain)
	}

	return &TrustAction{
		OS:                "darwin",
		Store:             keychain,
		Command:           cmd,
		NeedsAdmin:        needsAdmin,
		Notes:             notes,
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

	execCmd := buildDarwinInstallCommand(action.Command[0], darwinTrustResultType(info), action.Store, tmpCertPath, opts.UserStore)
	if err := runTrustCommand(execCmd, action.NeedsAdmin); err != nil {
		return action, err
	}
	return action, nil
}

func uninstallTrustCAOS(info *validatedCACert, opts TrustOptions) (*TrustAction, error) {
	action, err := planTrustUninstallOS(info, opts)
	if err != nil {
		return nil, err
	}
	tmpCertPath, cleanup, err := writeValidatedTrustTempFile(info.PEM)
	if err != nil {
		return action, err
	}
	defer cleanup()

	execCmd := buildDarwinUninstallCommand(action.Command[0], tmpCertPath, opts.UserStore)
	if err := runTrustCommand(execCmd, action.NeedsAdmin); err != nil {
		return action, err
	}
	return action, nil
}

func runTrustCommand(args []string, needsAdmin bool) error {
	if len(args) == 0 {
		return fmt.Errorf("no trust command configured")
	}
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		detail := strings.TrimSpace(string(out))
		hint := ""
		if needsAdmin {
			hint = " (retry with sudo or use --user for the login keychain)"
		}
		if detail != "" {
			return fmt.Errorf("trust command %q failed: %w: %s%s", strings.Join(args, " "), err, detail, hint)
		}
		return fmt.Errorf("trust command %q failed: %w%s", strings.Join(args, " "), err, hint)
	}
	return nil
}
