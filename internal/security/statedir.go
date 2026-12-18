package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func StateDir() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("DSERVE_HOME")); custom != "" {
		return filepath.Abs(filepath.Clean(custom))
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".dserve"), nil
}

func EnsurePrivateDir(dir string) error {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return NewError(CodePolicyDenied, fmt.Sprintf("private directory cannot be a symlink: %s", dir), "use a real directory path")
		}
		if !info.IsDir() {
			return NewError(CodePolicyDenied, fmt.Sprintf("private directory path is not a directory: %s", dir), "remove the conflicting file or choose another directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat private directory %s: %w", dir, err)
	}

	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create private directory %s: %w", dir, err)
	}

	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("verify private directory %s: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return NewError(CodePolicyDenied, fmt.Sprintf("private directory cannot be a symlink: %s", dir), "use a real directory path")
	}

	return applyPrivateDirACL(dir)
}

func EnsurePrivateFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("stat private file %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return NewError(CodePolicyDenied, fmt.Sprintf("private file cannot be a symlink: %s", path), "use a regular file path")
	}
	if !info.Mode().IsRegular() {
		return NewError(CodePolicyDenied, fmt.Sprintf("private file path is not a regular file: %s", path), "use a regular file path")
	}

	return applyPrivateFileACL(path)
}
