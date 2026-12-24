//go:build !windows

package acme

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// tryLockFile acquires an exclusive non-blocking POSIX fcntl record lock across the
// entire file. Using FcntlFlock (rather than BSD flock) guarantees portability across
// Linux, macOS, FreeBSD, and IBM AIX.
func tryLockFile(f *os.File) error {
	lk := &syscall.Flock_t{
		Type:   syscall.F_WRLCK,
		Whence: io.SeekStart,
		Start:  0,
		Len:    0,
	}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, lk); err != nil {
		if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EACCES) {
			return ErrLockBusy
		}
		return err
	}
	return nil
}

// unlockFile releases the POSIX fcntl record lock on f.
func unlockFile(f *os.File) error {
	lk := &syscall.Flock_t{
		Type:   syscall.F_UNLCK,
		Whence: io.SeekStart,
		Start:  0,
		Len:    0,
	}
	return syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, lk)
}
