//go:build windows

package acme

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func buildHookCommand(ctx context.Context, cmdStr string) *exec.Cmd {
	sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	cmdBin, err := resolveSystemBinary("cmd.exe", filepath.Join(sysRoot, "System32", "cmd.exe"))
	if err != nil {
		cmdBin = "cmd.exe"
	}
	cmd := exec.CommandContext(ctx, cmdBin)
	// Pass raw CmdLine with /S /C "..." so Go's EscapeArg does not turn embedded
	// quotes into \" (which cmd.exe treats as literal filename characters).
	// With /S, cmd.exe unconditionally strips only the outer quotes and runs cmdStr verbatim.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine: fmt.Sprintf(`"%s" /S /C "%s"`, cmdBin, cmdStr),
	}
	configureHookProcessGroup(cmd)
	return cmd
}

// configureHookProcessGroup bounds stdout/stderr pipe wait time after hook cancellation
// so background child processes cannot block StateLock indefinitely.
func configureHookProcessGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 3 * time.Second
}
