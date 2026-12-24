package certgen

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// ZeroBytes overwrites every byte in b with zero as a best-effort memory
// scrubbing measure (Go's runtime and garbage collector may retain copies of
// slices elsewhere in memory). Use with defer on slices containing raw private
// key material, passphrases, or derived symmetric encryption keys.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}

// writeTempFileExclusive creates a new uniquely named temporary file in dir
// directly with exact permissions mode (never widening permissions first),
// writes all of data, fsyncs, and closes the file.
// On error, any partially created temporary file is removed.
func writeTempFileExclusive(dir string, data []byte, mode os.FileMode) (string, error) {
	const maxAttempts = 16
	var (
		f       *os.File
		tmpPath string
		err     error
	)

	for attempt := 0; attempt < maxAttempts; attempt++ {
		var rnd [16]byte
		if _, err = rand.Read(rnd[:]); err != nil {
			return "", fmt.Errorf("failed to generate temp filename entropy: %w", err)
		}
		tmpPath = filepath.Join(dir, ".peep-tmp-"+hex.EncodeToString(rnd[:]))
		f, err = openTempFileExclusive(tmpPath, mode)
		if err == nil {
			break
		}
		if !os.IsExist(err) {
			return "", fmt.Errorf("failed to create temporary file in %q: %w", dir, err)
		}
	}
	if f == nil {
		return "", fmt.Errorf("failed to create unique temporary file in %q: %w", dir, err)
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	written := 0
	for written < len(data) {
		n, writeErr := f.Write(data[written:])
		if writeErr != nil {
			return "", fmt.Errorf("failed to write temporary file %q: %w", tmpPath, writeErr)
		}
		if n == 0 {
			return "", fmt.Errorf("short write to temporary file %q", tmpPath)
		}
		written += n
	}

	if err := f.Sync(); err != nil {
		return "", fmt.Errorf("failed to sync temporary file %q: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("failed to close temporary file %q: %w", tmpPath, err)
	}

	cleanup = false
	return tmpPath, nil
}
