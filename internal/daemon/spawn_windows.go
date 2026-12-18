//go:build windows

package daemon

import (
	"errors"
	"fmt"
	"syscall"
)

const (
	createNoWindow         = 0x08000000
	createNewProcessGroup  = 0x00000200
	createBreakawayFromJob = 0x01000000
	winErrAccessDenied     = syscall.Errno(5)
)

// SpawnDetached starts a detached background daemon process using os.Executable()
// with handle inheritance disabled and CREATE_BREAKAWAY_FROM_JOB.
// If the active Windows Job Object denies breakaway (ERROR_ACCESS_DENIED),
// it returns ErrBreakawayDenied and never retries without breakaway.
func SpawnDetached(stateDir string, flagPort int, flagPortSet bool) error {
	cmd, err := buildSpawnCommand(stateDir, flagPort, flagPortSet)
	if err != nil {
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		NoInheritHandles: true,
		CreationFlags:    createNoWindow | createNewProcessGroup | createBreakawayFromJob,
	}
	if err := cmd.Start(); err != nil {
		var errno syscall.Errno
		if errors.As(err, &errno) && errno == winErrAccessDenied {
			return fmt.Errorf("%w: %v", ErrBreakawayDenied, err)
		}
		return fmt.Errorf("%w: %v", ErrSpawnFailed, err)
	}
	_ = cmd.Process.Release()
	return nil
}
