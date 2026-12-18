//go:build windows

package security

import (
	"fmt"
	"syscall"
	"unsafe"
)

var (
	advapi32                                               = syscall.NewLazyDLL("advapi32.dll")
	procConvertStringSecurityDescriptorToSecurityDescriptor = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	procGetSecurityDescriptorDacl                          = advapi32.NewProc("GetSecurityDescriptorDacl")
	procSetNamedSecurityInfo                               = advapi32.NewProc("SetNamedSecurityInfoW")
)

const (
	sddlRevision1                    = 1
	seFileObject                     = 1
	daclSecurityInformation          = 0x00000004
	protectedDaclSecurityInformation = 0x80000000
)

func applyPrivateDirACL(dir string) error {
	sid, err := currentUserSID()
	if err != nil {
		return err
	}
	return setProtectedUserDACL(dir, "D:P(A;OICI;FA;;;"+sid+")")
}

func applyPrivateFileACL(path string) error {
	sid, err := currentUserSID()
	if err != nil {
		return err
	}
	return setProtectedUserDACL(path, "D:P(A;;FA;;;"+sid+")")
}

func currentUserSID() (string, error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", fmt.Errorf("open current process token: %w", err)
	}
	defer tok.Close()

	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("get token user: %w", err)
	}
	sidStr, err := tu.User.Sid.String()
	if err != nil {
		return "", fmt.Errorf("format user SID: %w", err)
	}
	return sidStr, nil
}

func setProtectedUserDACL(path, sddl string) error {
	sddlPtr, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return fmt.Errorf("encode SDDL: %w", err)
	}
	pathPtr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode path %s: %w", path, err)
	}

	var sd uintptr
	r1, _, e1 := procConvertStringSecurityDescriptorToSecurityDescriptor.Call(
		uintptr(unsafe.Pointer(sddlPtr)),
		uintptr(sddlRevision1),
		uintptr(unsafe.Pointer(&sd)),
		0,
	)
	if r1 == 0 {
		return fmt.Errorf("convert security descriptor: %w", e1)
	}
	defer func() {
		_, _ = syscall.LocalFree(syscall.Handle(sd))
	}()

	var daclPresent int32
	var dacl uintptr
	var daclDefaulted int32
	r1, _, e1 = procGetSecurityDescriptorDacl.Call(
		sd,
		uintptr(unsafe.Pointer(&daclPresent)),
		uintptr(unsafe.Pointer(&dacl)),
		uintptr(unsafe.Pointer(&daclDefaulted)),
	)
	if r1 == 0 {
		return fmt.Errorf("get security descriptor DACL: %w", e1)
	}
	if daclPresent == 0 || dacl == 0 {
		return fmt.Errorf("security descriptor missing DACL")
	}

	const secInfo uintptr = daclSecurityInformation | protectedDaclSecurityInformation
	ret, _, _ := procSetNamedSecurityInfo.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(seFileObject),
		secInfo,
		0,
		0,
		dacl,
		0,
	)
	if ret != 0 {
		return fmt.Errorf("set NTFS DACL on %s: %w", path, syscall.Errno(ret))
	}
	return nil
}
