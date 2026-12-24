//go:build windows

package dns

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func defaultMSDNSMode(_ bool) string {
	return "powershell"
}

func resolvePowerShellExe() string {
	sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = strings.TrimSpace(os.Getenv("WINDIR"))
	}
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	pinned := filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if info, err := os.Stat(pinned); err == nil && !info.IsDir() {
		return pinned
	}
	if path, err := exec.LookPath("powershell.exe"); err == nil {
		return path
	}
	return "powershell.exe"
}

func runLocalPowerShell(ctx context.Context, script string) error {
	cmd := exec.CommandContext(ctx, resolvePowerShellExe(), "-NoProfile", "-NonInteractive", "-Command", script)
	var out bytes.Buffer
	limited := &limitedWriter{w: &out, max: maxHookOutputBytes}
	cmd.Stdout = limited
	cmd.Stderr = limited

	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if msg != "" {
			return fmt.Errorf("msdns powershell execution failed: %w: %s", err, msg)
		}
		return fmt.Errorf("msdns powershell execution failed: %w", err)
	}
	return nil
}
