//go:build !windows

package dns

import (
	"context"
	"errors"
)

func defaultMSDNSMode(hasWinRMCreds bool) string {
	if hasWinRMCreds {
		return "winrm"
	}
	return "rfc2136"
}

func runLocalPowerShell(_ context.Context, _ string) error {
	return errors.New("msdns powershell mode is only available on Windows hosts (use msdns_mode 'winrm' or 'rfc2136' on non-Windows systems)")
}
