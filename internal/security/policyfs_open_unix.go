//go:build !windows && !linux

package security

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func canonicalizeFinalPath(p string) string {
	return p
}

func verifyOpenedRoot(canonicalDir string, root *os.Root) error {
	dot, err := root.Open(".")
	if err != nil {
		return ErrPolicyPathDenied
	}
	defer dot.Close()

	dotInfo, err := dot.Stat()
	if err != nil || !dotInfo.IsDir() {
		return ErrPolicyPathDenied
	}

	fsRoot, err := os.OpenRoot("/")
	if err != nil {
		return ErrPolicyPathDenied
	}
	defer fsRoot.Close()

	rel := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(canonicalDir)), "/")
	if rel == "" {
		rel = "."
	}
	walked, walkedInfo, err := openNoFollowInRoot("/", fsRoot, rel, false)
	if err != nil {
		return ErrPolicyPathDenied
	}
	_ = walked.Close()
	if !walkedInfo.IsDir() || !os.SameFile(walkedInfo, dotInfo) {
		return ErrPolicyPathDenied
	}
	return nil
}

func openNoFollowSegments(canonicalDir string, root *os.Root, resolvedRel string, parts []string, requireRegular bool) (*os.File, fs.FileInfo, error) {
	curRoot := root
	defer func() {
		if curRoot != root {
			_ = curRoot.Close()
		}
	}()

	for _, seg := range parts[:len(parts)-1] {
		linfo, err := curRoot.Lstat(seg)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil, err
			}
			return nil, nil, ErrPolicyPathDenied
		}
		if linfo.Mode()&fs.ModeSymlink != 0 || !linfo.IsDir() {
			return nil, nil, ErrPolicyPathDenied
		}
		nextRoot, err := curRoot.OpenRoot(seg)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil, err
			}
			return nil, nil, ErrPolicyPathDenied
		}
		d, err := nextRoot.Open(".")
		if err != nil {
			_ = nextRoot.Close()
			return nil, nil, ErrPolicyPathDenied
		}
		dInfo, statErr := d.Stat()
		_ = d.Close()
		if statErr != nil || !dInfo.IsDir() || !os.SameFile(linfo, dInfo) {
			_ = nextRoot.Close()
			return nil, nil, ErrPolicyPathDenied
		}
		if curRoot != root {
			_ = curRoot.Close()
		}
		curRoot = nextRoot
	}

	leaf := parts[len(parts)-1]
	fullPath := filepath.Join(canonicalDir, filepath.FromSlash(resolvedRel))

	// Bounded retry handles a concurrent atomic regular-file replacement while
	// still rejecting any symlink swap immediately via O_NOFOLLOW + SameFile.
	for attempt := 0; attempt < 2; attempt++ {
		linfo, err := curRoot.Lstat(leaf)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil, err
			}
			return nil, nil, ErrPolicyPathDenied
		}
		if !validOpenedFileMode(linfo.Mode(), requireRegular) {
			return nil, nil, ErrPolicyPathDenied
		}

		f, err := os.OpenFile(fullPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil, err
			}
			return nil, nil, ErrPolicyPathDenied
		}

		fInfo, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, nil, err
		}
		if !validOpenedFileMode(fInfo.Mode(), requireRegular) {
			_ = f.Close()
			return nil, nil, ErrPolicyPathDenied
		}
		if os.SameFile(linfo, fInfo) {
			return f, fInfo, nil
		}
		_ = f.Close()
	}

	return nil, nil, ErrPolicyPathDenied
}
