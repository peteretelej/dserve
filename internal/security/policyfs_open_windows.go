//go:build windows

package security

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

var (
	ntdll                        = syscall.NewLazyDLL("ntdll.dll")
	procNtCreateFile             = ntdll.NewProc("NtCreateFile")
	procRtlNtStatusToDosErrorNoT = ntdll.NewProc("RtlNtStatusToDosErrorNoTeb")
	kernel32FS                   = syscall.NewLazyDLL("kernel32.dll")
	procGetFinalPathNameByHandle = kernel32FS.NewProc("GetFinalPathNameByHandleW")
)

const (
	ntFileReadData       = 0x00000001
	ntFileReadEA         = 0x00000008
	ntFileTraverse       = 0x00000020
	ntFileReadAttributes = 0x00000080
	ntReadControl        = 0x00020000
	ntSynchronize        = 0x00100000

	ntFileGenericRead   = ntReadControl | ntFileReadData | ntFileReadAttributes | ntFileReadEA | ntSynchronize
	ntFileDirReadAccess = ntFileReadData | ntFileTraverse | ntFileReadAttributes | ntSynchronize

	ntObjCaseInsensitive = 0x00000040

	ntFileOpen                  = 0x00000001
	ntFileDirectoryFile         = 0x00000001
	ntFileSynchronousIONonAlert = 0x00000020
	ntFileOpenForBackupIntent   = 0x00004000
	ntFileOpenReparsePoint      = 0x00200000

	ntStatusObjectNameNotFound      = 0xC0000034
	ntStatusObjectPathNotFound      = 0xC000003A
	ntStatusNotADirectory           = 0xC0000103
	ntStatusReparsePointEncountered = 0xC000050B
)

type ntUnicodeString struct {
	Length        uint16
	MaximumLength uint16
	Buffer        *uint16
}

type ntObjectAttributes struct {
	Length             uint32
	RootDirectory      syscall.Handle
	ObjectName         *ntUnicodeString
	Attributes         uint32
	SecurityDescriptor uintptr
	SecurityQoS        uintptr
}

type ntIOStatusBlock struct {
	Status      uint32
	Information uintptr
}

func verifyOpenedRoot(canonicalDir string, root *os.Root) error {
	dot, err := root.Open(".")
	if err != nil {
		return ErrPolicyPathDenied
	}
	defer dot.Close()

	finalPath, err := getFinalPathByHandle(syscall.Handle(dot.Fd()))
	runtime.KeepAlive(dot)
	if err != nil || !sameCanonicalPath(finalPath, canonicalDir) {
		return ErrPolicyPathDenied
	}
	return nil
}

func getFinalPathByHandle(h syscall.Handle) (string, error) {
	buf := make([]uint16, 260)
	for {
		r1, _, e1 := procGetFinalPathNameByHandle.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			0, // FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
		)
		if r1 == 0 {
			return "", e1
		}
		if int(r1) < len(buf) {
			return stripWinExtendedPrefix(syscall.UTF16ToString(buf[:r1])), nil
		}
		buf = make([]uint16, r1+1)
	}
}

func stripWinExtendedPrefix(p string) string {
	if strings.HasPrefix(p, `\\?\UNC\`) {
		return `\\` + strings.TrimPrefix(p, `\\?\UNC\`)
	}
	return strings.TrimPrefix(p, `\\?\`)
}

// canonicalizeFinalPath resolves Windows subst virtual drives and final volume
// paths via GetFinalPathNameByHandleW so Stage 1 paths match verifyOpenedRoot.
func canonicalizeFinalPath(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return p
	}
	defer f.Close()
	finalPath, err := getFinalPathByHandle(syscall.Handle(f.Fd()))
	runtime.KeepAlive(f)
	if err != nil || finalPath == "" {
		return p
	}
	return finalPath
}

func openNoFollowSegments(_ string, root *os.Root, _ string, parts []string, _ bool) (*os.File, fs.FileInfo, error) {
	rootDir, err := root.Open(".")
	if err != nil {
		return nil, nil, ErrPolicyPathDenied
	}
	defer rootDir.Close()

	curHandle := syscall.Handle(rootDir.Fd())
	ownedCur := false
	defer func() {
		if ownedCur {
			_ = syscall.CloseHandle(curHandle)
		}
	}()

	for _, seg := range parts[:len(parts)-1] {
		h, err := ntOpenSegment(curHandle, seg, true)
		runtime.KeepAlive(rootDir)
		if err != nil {
			return nil, nil, err
		}
		var bhfi syscall.ByHandleFileInformation
		if err := syscall.GetFileInformationByHandle(h, &bhfi); err != nil ||
			bhfi.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
			bhfi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
			_ = syscall.CloseHandle(h)
			return nil, nil, ErrPolicyPathDenied
		}
		if ownedCur {
			_ = syscall.CloseHandle(curHandle)
		}
		curHandle = h
		ownedCur = true
	}

	leaf := parts[len(parts)-1]
	h, err := ntOpenSegment(curHandle, leaf, false)
	runtime.KeepAlive(rootDir)
	if err != nil {
		return nil, nil, err
	}

	f := os.NewFile(uintptr(h), leaf)
	if f == nil {
		_ = syscall.CloseHandle(h)
		return nil, nil, ErrPolicyPathDenied
	}
	fInfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, fInfo, nil
}

func ntOpenSegment(dirHandle syscall.Handle, seg string, dirOnly bool) (syscall.Handle, error) {
	s16, err := syscall.UTF16FromString(seg)
	if err != nil {
		return syscall.InvalidHandle, ErrPolicyPathDenied
	}
	byteLen := len(s16) * 2
	if byteLen < 2 || byteLen > 0xFFFF {
		return syscall.InvalidHandle, ErrPolicyPathDenied
	}

	uStr := ntUnicodeString{
		Length:        uint16(byteLen - 2),
		MaximumLength: uint16(byteLen),
		Buffer:        &s16[0],
	}
	objAttrs := ntObjectAttributes{
		Length:        uint32(unsafe.Sizeof(ntObjectAttributes{})),
		RootDirectory: dirHandle,
		ObjectName:    &uStr,
		Attributes:    ntObjCaseInsensitive,
	}

	var access uint32 = ntFileGenericRead
	var options uint32 = ntFileOpenReparsePoint | ntFileOpenForBackupIntent | ntFileSynchronousIONonAlert
	if dirOnly {
		access = ntFileDirReadAccess
		options |= ntFileDirectoryFile
	}

	var h syscall.Handle
	var ioStatus ntIOStatusBlock
	r1, _, _ := procNtCreateFile.Call(
		uintptr(unsafe.Pointer(&h)),
		uintptr(access),
		uintptr(unsafe.Pointer(&objAttrs)),
		uintptr(unsafe.Pointer(&ioStatus)),
		0,
		uintptr(syscall.FILE_ATTRIBUTE_NORMAL),
		uintptr(syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE),
		uintptr(ntFileOpen),
		uintptr(options),
		0,
		0,
	)
	runtime.KeepAlive(s16)
	runtime.KeepAlive(&uStr)
	runtime.KeepAlive(&objAttrs)
	runtime.KeepAlive(&ioStatus)

	status := uint32(r1)
	if status != 0 {
		return syscall.InvalidHandle, mapNTStatus(status)
	}
	return h, nil
}

func mapNTStatus(status uint32) error {
	switch status {
	case ntStatusObjectNameNotFound, ntStatusObjectPathNotFound:
		return fs.ErrNotExist
	case ntStatusReparsePointEncountered, ntStatusNotADirectory:
		return ErrPolicyPathDenied
	}
	r1, _, _ := procRtlNtStatusToDosErrorNoT.Call(uintptr(status))
	errno := syscall.Errno(r1)
	if errors.Is(errno, fs.ErrNotExist) {
		return fs.ErrNotExist
	}
	return ErrPolicyPathDenied
}
