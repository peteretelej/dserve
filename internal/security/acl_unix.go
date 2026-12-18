//go:build !windows

package security

import (
	"fmt"
	"os"
)

func applyPrivateDirACL(dir string) error {
	if err := os.Chmod(dir, 0700); err != nil {
		return fmt.Errorf("chmod private directory %s: %w", dir, err)
	}
	return nil
}

func applyPrivateFileACL(path string) error {
	if err := os.Chmod(path, 0600); err != nil {
		return fmt.Errorf("chmod private file %s: %w", path, err)
	}
	return nil
}
