//go:build windows

package acme

import (
	"os/exec"
	"time"
)

// configureHookProcessGroup bounds stdout/stderr pipe wait time after hook cancellation
// so background child processes cannot block StateLock indefinitely.
func configureHookProcessGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 3 * time.Second
}
