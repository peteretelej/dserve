//go:build !windows

package daemon

import (
	"fmt"
	"syscall"
)

// SpawnDetached starts a detached background daemon process using os.Executable()
// with closed stdio handles so parent MCP/CLI pipes never hang.
func SpawnDetached(stateDir string, flagPort int, flagPortSet bool) error {
	cmd, err := buildSpawnCommand(stateDir, flagPort, flagPortSet)
	if err != nil {
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("%w: %v", ErrSpawnFailed, err)
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}
