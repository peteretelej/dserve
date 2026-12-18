//go:build windows

package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/peteretelej/dserve/v4/internal/security"
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
	errLockViolation        = syscall.Errno(33)
)

// AcquireDaemonLock acquires an exclusive non-blocking Windows LockFileEx lock on <stateDir>/daemon.lock.
func AcquireDaemonLock(stateDir string) (*DaemonLock, error) {
	if err := security.EnsurePrivateDir(stateDir); err != nil {
		return nil, err
	}

	lockPath := filepath.Join(stateDir, "daemon.lock")
	if info, err := os.Lstat(lockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, security.NewError(
				security.CodePolicyDenied,
				fmt.Sprintf("daemon lock path must be a regular file: %s", lockPath),
				"remove the conflicting symlink or directory at daemon.lock",
			)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat daemon lock %s: %w", lockPath, err)
	}

	// Rely on EnsurePrivateDir's inherited protected DACL before lock acquisition so losing contenders never mutate ACLs.
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open daemon lock %s: %w", lockPath, err)
	}

	var ol syscall.Overlapped
	r1, _, e1 := procLockFileEx.Call(
		f.Fd(),
		uintptr(lockfileExclusiveLock|lockfileFailImmediately),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		_ = f.Close()
		if e1 == errLockViolation {
			return nil, ErrLockHeld
		}
		return nil, fmt.Errorf("acquire daemon lock %s: %w", lockPath, e1)
	}

	if err := security.EnsurePrivateFile(lockPath); err != nil {
		var unlockOL syscall.Overlapped
		_, _, _ = procUnlockFileEx.Call(
			f.Fd(),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&unlockOL)),
		)
		_ = f.Close()
		return nil, err
	}

	return &DaemonLock{
		file: f,
		path: lockPath,
	}, nil
}

// Close releases the Windows byte-range lock and closes the lockfile handle.
func (l *DaemonLock) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil

	var ol syscall.Overlapped
	r1, _, e1 := procUnlockFileEx.Call(
		f.Fd(),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	closeErr := f.Close()
	if r1 == 0 {
		return fmt.Errorf("release daemon lock %s: %w", l.path, e1)
	}
	return closeErr
}
