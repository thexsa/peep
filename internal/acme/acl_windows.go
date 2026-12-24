//go:build windows

package acme

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	sddlRevision1                    = 1
	seFileObject                     = 1
	daclSecurityInformation          = 0x00000004
	protectedDaclSecurityInformation = 0x80000000
)

var (
	advapi32DLL              = syscall.NewLazyDLL("advapi32.dll")
	procConvertStringSDToSDW = advapi32DLL.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSDDacl            = advapi32DLL.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfo = advapi32DLL.NewProc("SetNamedSecurityInfoW")
	procCheckTokenMembership = advapi32DLL.NewProc("CheckTokenMembership")
	procLocalFree            = kernel32DLL.NewProc("LocalFree")
)

// IsPrivilegedUser reports whether the current process token is a member of
// BUILTIN\Administrators on Windows.
func IsPrivilegedUser() bool {
	adminSid, err := syscall.StringToSid("S-1-5-32-544")
	if err != nil {
		return false
	}
	var isMember int32
	r1, _, _ := procCheckTokenMembership.Call(
		0,
		uintptr(unsafe.Pointer(adminSid)),
		uintptr(unsafe.Pointer(&isMember)),
	)
	runtime.KeepAlive(adminSid)
	return r1 != 0 && isMember != 0
}

func currentUserSIDString() string {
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
	return sidStr
}

func buildRestrictedSDDL(isDir bool) string {
	aceFlags := ""
	if isDir {
		aceFlags = "OICI"
	}

	// Protected DACL (D:P) blocks inherited BUILTIN\Users / Authenticated Users read ACEs.
	var b strings.Builder
	b.WriteString("D:P")
	fmt.Fprintf(&b, "(A;%s;FA;;;SY)", aceFlags)
	fmt.Fprintf(&b, "(A;%s;FA;;;BA)", aceFlags)

	userSID := currentUserSIDString()
	switch {
	case userSID == "":
		fmt.Fprintf(&b, "(A;%s;FA;;;OW)", aceFlags)
	case !strings.EqualFold(userSID, "S-1-5-18") && !strings.EqualFold(userSID, "S-1-5-32-544"):
		fmt.Fprintf(&b, "(A;%s;FA;;;%s)", aceFlags, userSID)
	}
	return b.String()
}

// restrictPathPermissions applies a protected NTFS DACL restricting sensitive files and
// directories (any mode with zero world/other bits, e.g. 0600, 0700, 0640, 0750) to
// SYSTEM, Administrators, and the current user only.
func restrictPathPermissions(path string, perm os.FileMode, isDir bool) error {
	if perm&0o007 != 0 {
		return nil
	}
	sddl := buildRestrictedSDDL(isDir)
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return fmt.Errorf("encode Windows SDDL: %w", err)
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode path %q for Windows ACL: %w", path, err)
	}

	var sd uintptr
	r1, _, e1 := procConvertStringSDToSDW.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		sddlRevision1,
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	runtime.KeepAlive(sddlPtr)
	if r1 == 0 {
		return fmt.Errorf("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: %w", e1)
	}
	defer procLocalFree.Call(sd)

	var (
		daclPresent   int32
		dacl          uintptr
		daclDefaulted int32
	)
	r1, _, e1 = procGetSDDacl.Call(
		sd,
		uintptr(unsafe.Pointer(&daclPresent)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&daclDefaulted)),
	)
	if r1 == 0 || daclPresent == 0 {
		if e1 != nil && e1 != syscall.Errno(0) {
			return fmt.Errorf("GetSecurityDescriptorDacl failed: %w", e1)
		}
		return fmt.Errorf("GetSecurityDescriptorDacl: DACL not present")
	}

	secInfo := uint32(daclSecurityInformation | protectedDaclSecurityInformation)
	r1, _, _ = procSetNamedSecurityInfo.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		seFileObject,
		uintptr(secInfo),
		0,
		0,
		dacl,
		0,
	)
	runtime.KeepAlive(pathPtr)
	if r1 != 0 {
		return fmt.Errorf("SetNamedSecurityInfoW(%q): %w", path, syscall.Errno(r1))
	}
	return nil
}

func ensureRestrictedDir(dir string, perm os.FileMode) error {
	if err := os.MkdirAll(dir, perm); err != nil {
		return err
	}
	return restrictPathPermissions(dir, perm, true)
}
