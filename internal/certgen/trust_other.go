//go:build !darwin && !linux && !windows

package certgen

import (
	"fmt"
	"runtime"
)

func planTrustInstallOS(info *validatedCACert, _ TrustOptions) (*TrustAction, error) {
	return &TrustAction{
		OS:         runtime.GOOS,
		Store:      "manual",
		NeedsAdmin: false,
		Notes: fmt.Sprintf(
			"Automatic system trust-store installation is not supported on %s. Pass --ca-bundle %s directly to peep, or export SSL_CERT_FILE=%s (or place the PEM in your OpenSSL SSL_CERT_DIR) for system TLS clients.",
			runtime.GOOS, info.AbsPath, info.AbsPath,
		),
		Subject:           info.Cert.Subject.String(),
		FingerprintSHA1:   info.SHA1,
		FingerprintSHA256: info.SHA256,
	}, nil
}

func planTrustUninstallOS(info *validatedCACert, _ TrustOptions) (*TrustAction, error) {
	return &TrustAction{
		OS:         runtime.GOOS,
		Store:      "manual",
		NeedsAdmin: false,
		Notes: fmt.Sprintf(
			"Automatic system trust-store removal is not supported on %s. Unset SSL_CERT_FILE / remove %s from your custom CA bundle or SSL_CERT_DIR manually.",
			runtime.GOOS, info.AbsPath,
		),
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
	return action, fmt.Errorf("automatic trust-store installation is unsupported on %s; use --ca-bundle %s or set SSL_CERT_FILE=%s",
		runtime.GOOS, info.AbsPath, info.AbsPath)
}

func uninstallTrustCAOS(info *validatedCACert, opts TrustOptions) (*TrustAction, error) {
	action, err := planTrustUninstallOS(info, opts)
	if err != nil {
		return nil, err
	}
	return action, fmt.Errorf("automatic trust-store removal is unsupported on %s; remove %s from your custom CA bundle or SSL_CERT_FILE manually",
		runtime.GOOS, info.AbsPath)
}
