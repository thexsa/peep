//go:build !windows

package certgen

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// WriteFileAtomic atomically writes data to path with the specified file mode.
// Parent directories are created with mode 0755 if they do not exist.
// When overwrite is false, existing files are never clobbered and an error
// advising --overwrite is returned.
// Files are created directly with exact mode via O_CREATE|O_EXCL before writing
// so sensitive files (such as 0600 private keys) never exist with looser permissions.
func WriteFileAtomic(path string, data []byte, mode os.FileMode, overwrite bool) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("output file path cannot be empty")
	}
	cleanPath := filepath.Clean(path)
	dir := filepath.Dir(cleanPath)

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("failed to create parent directory %q: %w", dir, err)
	}

	if info, err := os.Lstat(cleanPath); err == nil {
		if info.IsDir() {
			return fmt.Errorf("output path %q is a directory", cleanPath)
		}
		if !overwrite {
			return fmt.Errorf("refusing to overwrite existing file %q (pass --overwrite to replace)", cleanPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("failed to inspect output path %q: %w", cleanPath, err)
	}

	tmpPath, err := writeTempFileExclusive(dir, data, mode)
	if err != nil {
		return err
	}

	removeTmp := true
	defer func() {
		if removeTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	// Verify private-key restrictive permissions before exposing at final path.
	if mode.Perm() == 0o600 {
		info, statErr := os.Stat(tmpPath)
		if statErr != nil {
			return fmt.Errorf("failed to verify permissions on temporary file %q: %w", tmpPath, statErr)
		}
		if info.Mode().Perm() != 0o600 {
			return fmt.Errorf("temporary file %q created with unexpected permissions %04o (expected 0600)", tmpPath, info.Mode().Perm())
		}
	}

	if !overwrite {
		// Use hard-link + unlink for atomic no-clobber on POSIX filesystems.
		if linkErr := os.Link(tmpPath, cleanPath); linkErr == nil {
			_ = os.Remove(tmpPath)
			removeTmp = false
		} else if errors.Is(linkErr, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %q (pass --overwrite to replace)", cleanPath)
		} else {
			// Fallback for filesystems that do not support hard links.
			if _, statErr := os.Lstat(cleanPath); statErr == nil {
				return fmt.Errorf("refusing to overwrite existing file %q (pass --overwrite to replace)", cleanPath)
			}
			if renameErr := os.Rename(tmpPath, cleanPath); renameErr != nil {
				return fmt.Errorf("failed to move temporary file into place %q: %w", cleanPath, renameErr)
			}
			removeTmp = false
		}
	} else {
		if err := os.Rename(tmpPath, cleanPath); err != nil {
			return fmt.Errorf("failed to move temporary file into place %q: %w", cleanPath, err)
		}
		removeTmp = false
	}

	if mode.Perm() == 0o600 {
		info, statErr := os.Stat(cleanPath)
		if statErr != nil {
			return fmt.Errorf("failed to verify permissions on %q: %w", cleanPath, statErr)
		}
		if info.Mode().Perm() != 0o600 {
			return fmt.Errorf("file %q has unexpected permissions %04o (expected 0600)", cleanPath, info.Mode().Perm())
		}
	}

	return nil
}

func openTempFileExclusive(path string, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
}

func restrictDirOwnerOnly(dir string) error {
	return os.Chmod(dir, 0o700)
}
