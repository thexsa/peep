//go:build !windows

package acme

import "os"

// IsPrivilegedUser reports whether the current process is running as root (euid 0).
func IsPrivilegedUser() bool {
	return os.Geteuid() == 0
}

// restrictPathPermissions is a no-op on POSIX platforms where file and directory
// mode bits are enforced directly by the kernel.
func restrictPathPermissions(_ string, _ os.FileMode, _ bool) error {
	return nil
}

func ensureRestrictedDir(dir string, perm os.FileMode) error {
	return os.MkdirAll(dir, perm)
}
