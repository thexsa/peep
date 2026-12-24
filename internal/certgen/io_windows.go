//go:build windows

package certgen

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	movefileReplaceExisting          = 0x00000001
	sddlRevision1                    = 1
	seFileObject                     = 1
	daclSecurityInformation          = 0x00000004
	protectedDaclSecurityInformation = 0x80000000
)

var (
	modKernel32                                        = syscall.NewLazyDLL("kernel32.dll")
	procMoveFileExW                                    = modKernel32.NewProc("MoveFileExW")
	modAdvapi32                                        = syscall.NewLazyDLL("advapi32.dll")
	procConvertStringSecurityDescriptorToSecurityDescW = modAdvapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDacl                      = modAdvapi32.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfoW                          = modAdvapi32.NewProc("SetNamedSecurityInfoW")
)

// WriteFileAtomic atomically writes data to path with the specified file mode.
// Parent directories are created if they do not exist.
// When mode restricts group/other access (e.g. 0600 private keys), an explicit
// protected Windows NTFS DACL granting access only to the current user (owner),
// SYSTEM, and Administrators is applied before writing secret bytes and verified
// after moving into place.
// When overwrite is false, MoveFileExW without MOVEFILE_REPLACE_EXISTING is used
// so existing files can never be clobbered even under concurrent races.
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

	isPrivate := isRestrictedWindowsMode(mode)
	if isPrivate {
		if err := applyRestrictedWindowsDACL(tmpPath, false); err != nil {
			return fmt.Errorf("failed to apply restrictive NTFS ACL to temporary file %q: %w", tmpPath, err)
		}
	}

	if !overwrite {
		if err := moveFileEx(tmpPath, cleanPath, 0); err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("refusing to overwrite existing file %q (pass --overwrite to replace)", cleanPath)
			}
			return fmt.Errorf("failed to move temporary file into place %q: %w", cleanPath, err)
		}
		removeTmp = false
	} else {
		if err := moveFileEx(tmpPath, cleanPath, movefileReplaceExisting); err != nil {
			// Clear any read-only DOS attribute on an existing target and retry replacement.
			_ = os.Chmod(cleanPath, 0o600)
			if retryErr := moveFileEx(tmpPath, cleanPath, movefileReplaceExisting); retryErr != nil {
				if rmErr := os.Remove(cleanPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
					return fmt.Errorf("failed to replace existing file %q: %w", cleanPath, rmErr)
				}
				if finalErr := moveFileEx(tmpPath, cleanPath, 0); finalErr != nil {
					return fmt.Errorf("failed to move temporary file into place %q: %w", cleanPath, finalErr)
				}
			}
		}
		removeTmp = false
	}

	if isPrivate {
		if err := applyRestrictedWindowsDACL(cleanPath, false); err != nil {
			return fmt.Errorf("failed to enforce restrictive NTFS ACL on %q: %w", cleanPath, err)
		}
	}

	return nil
}

func isRestrictedWindowsMode(mode os.FileMode) bool {
	perm := mode.Perm()
	return perm != 0 && perm&0o077 == 0
}

func openTempFileExclusive(path string, mode os.FileMode) (*os.File, error) {
	if !isRestrictedWindowsMode(mode) {
		return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	}

	sd, err := createRestrictedSecurityDescriptor(false)
	if err != nil {
		return nil, fmt.Errorf("failed to create Windows security descriptor: %w", err)
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}

	sa := syscall.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(syscall.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}

	h, err := syscall.CreateFile(
		pathPtr,
		syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		&sa,
		syscall.CREATE_NEW,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	runtime.KeepAlive(&sa)
	if err != nil {
		if errors.Is(err, syscall.ERROR_FILE_EXISTS) || errors.Is(err, syscall.ERROR_ALREADY_EXISTS) {
			return nil, os.ErrExist
		}
		return nil, err
	}

	f := os.NewFile(uintptr(h), path)
	if f == nil {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("failed to wrap Windows file handle for %q", path)
	}

	// Immediately enforce protected DACL via SetNamedSecurityInfoW while the file
	// is still empty so inherited parent ACEs are stripped before any bytes are written.
	if aclErr := applyRestrictedWindowsDACL(path, false); aclErr != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("failed to apply restrictive NTFS ACL to %q: %w", path, aclErr)
	}

	return f, nil
}

func restrictDirOwnerOnly(dir string) error {
	if err := applyRestrictedWindowsDACL(dir, true); err != nil {
		return fmt.Errorf("failed to apply restrictive NTFS ACL to directory %q: %w", dir, err)
	}
	return nil
}

func moveFileEx(from, to string, flags uint32) error {
	fromPtr, err := syscall.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	toPtr, err := syscall.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	r1, _, callErr := procMoveFileExW.Call(
		uintptr(unsafe.Pointer(fromPtr)),
		uintptr(unsafe.Pointer(toPtr)),
		uintptr(flags),
	)
	runtime.KeepAlive(fromPtr)
	runtime.KeepAlive(toPtr)
	if r1 != 0 {
		return nil
	}
	if errors.Is(callErr, syscall.ERROR_ALREADY_EXISTS) || errors.Is(callErr, syscall.ERROR_FILE_EXISTS) {
		return os.ErrExist
	}
	return callErr
}

func buildRestrictedWindowsSDDL(isDir bool) string {
	inherit := ""
	if isDir {
		inherit = "OICI"
	}

	ownerSID := currentWindowsUserSID()
	if ownerSID == "" {
		return fmt.Sprintf("D:P(A;%s;FA;;;SY)(A;%s;FA;;;BA)(A;%s;FA;;;OW)", inherit, inherit, inherit)
	}
	if strings.EqualFold(ownerSID, "S-1-5-18") {
		return fmt.Sprintf("D:P(A;%s;FA;;;SY)(A;%s;FA;;;BA)", inherit, inherit)
	}
	return fmt.Sprintf("D:P(A;%s;FA;;;SY)(A;%s;FA;;;BA)(A;%s;FA;;;%s)", inherit, inherit, inherit, ownerSID)
}

func currentWindowsUserSID() string {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return ""
	}
	defer token.Close()

	tu, err := token.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return ""
	}
	sidStr, err := tu.User.Sid.String()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(sidStr)
}

func createRestrictedSecurityDescriptor(isDir bool) (uintptr, error) {
	sddl := buildRestrictedWindowsSDDL(isDir)
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return 0, err
	}

	var sd uintptr
	r1, _, callErr := procConvertStringSecurityDescriptorToSecurityDescW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	runtime.KeepAlive(sddlPtr)
	if r1 == 0 {
		return 0, fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: %w", callErr)
	}
	return sd, nil
}

func applyRestrictedWindowsDACL(path string, isDir bool) error {
	sd, err := createRestrictedSecurityDescriptor(isDir)
	if err != nil {
		return err
	}
	defer syscall.LocalFree(syscall.Handle(sd))

	var daclPresent uint32
	var dacl uintptr
	var daclDefaulted uint32
	r1, _, callErr := procGetSecurityDescriptorDacl.Call(
		sd,
		uintptr(unsafe.Pointer(&daclPresent)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&daclDefaulted)),
	)
	if r1 == 0 {
		return fmt.Errorf("GetSecurityDescriptorDacl failed: %w", callErr)
	}
	if daclPresent == 0 {
		return fmt.Errorf("constructed security descriptor has no DACL")
	}

	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return err
	}

	r1, _, _ = procSetNamedSecurityInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		daclSecurityInformation|protectedDaclSecurityInformation,
		0,
		0,
		dacl,
		0,
	)
	runtime.KeepAlive(pathPtr)
	if r1 != 0 {
		return fmt.Errorf("SetNamedSecurityInfoW failed: %w", syscall.Errno(r1))
	}
	return nil
}
