//go:build !windows

package acme

import (
	"context"
	"os/exec"
	"syscall"
	"time"
)

func buildHookCommand(ctx context.Context, cmdStr string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "sh", "-c", cmdStr)
	configureHookProcessGroup(cmd)
	return cmd
}

// configureHookProcessGroup isolates post-deploy hook execution in its own process group
// so timeouts terminate both the shell and any child/grandchild processes cleanly.
func configureHookProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 3 * time.Second
}
