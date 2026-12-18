//go:build !windows

package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/peteretelej/dserve/v4/internal/security"
)

// AcquireDaemonLock acquires an exclusive non-blocking OS lock on <stateDir>/daemon.lock.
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

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("open daemon lock %s: %w", lockPath, err)
	}

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrLockHeld
		}
		return nil, fmt.Errorf("acquire daemon lock %s: %w", lockPath, err)
	}

	if err := security.EnsurePrivateFile(lockPath); err != nil {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
		return nil, err
	}

	return &DaemonLock{
		file: f,
		path: lockPath,
	}, nil
}

// Close releases the OS lock and closes the lockfile handle.
func (l *DaemonLock) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil

	unlockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	closeErr := f.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
