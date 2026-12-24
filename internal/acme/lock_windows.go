//go:build windows

package acme

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	winLockfileFailImmediately = 0x00000001
	winLockfileExclusiveLock   = 0x00000002
	winErrLockViolation        = syscall.Errno(33)
	winErrIOPending            = syscall.Errno(997)
)

var (
	kernel32DLL      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32DLL.NewProc("LockFileEx")
	procUnlockFileEx = kernel32DLL.NewProc("UnlockFileEx")
)

// tryLockFile acquires an exclusive non-blocking Windows LockFileEx byte-range lock
// using pure stdlib syscall bindings (zero external dependencies or cgo).
func tryLockFile(f *os.File) error {
	var ov syscall.Overlapped
	r1, _, e1 := procLockFileEx.Call(
		f.Fd(),
		uintptr(winLockfileExclusiveLock|winLockfileFailImmediately),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ov)),
	)
	if r1 == 0 {
		if e1 == winErrLockViolation || e1 == winErrIOPending {
			return ErrLockBusy
		}
		if e1 != nil && e1 != syscall.Errno(0) {
			return e1
		}
		return ErrLockBusy
	}
	return nil
}

// unlockFile releases the Windows LockFileEx byte-range lock on f.
func unlockFile(f *os.File) error {
	var ov syscall.Overlapped
	r1, _, e1 := procUnlockFileEx.Call(
		f.Fd(),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ov)),
	)
	if r1 == 0 && e1 != nil && e1 != syscall.Errno(0) {
		return e1
	}
	return nil
}
