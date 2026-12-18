//go:build linux

package security

import (
	"fmt"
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

	rawConn, err := dot.SyscallConn()
	if err != nil {
		return ErrPolicyPathDenied
	}

	var procLink string
	var procErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		procLink, procErr = os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	}); ctrlErr != nil {
		return ErrPolicyPathDenied
	}
	if procErr == nil {
		if strings.HasSuffix(procLink, " (deleted)") || !sameCanonicalPath(procLink, canonicalDir) {
			return ErrPolicyPathDenied
		}
		return nil
	}

	// Fallback when /proc is unavailable: walk canonicalDir without following symlinks from "/".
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

func openNoFollowSegments(_ string, root *os.Root, _ string, parts []string, _ bool) (*os.File, fs.FileInfo, error) {
	rootDir, err := root.Open(".")
	if err != nil {
		return nil, nil, ErrPolicyPathDenied
	}
	defer rootDir.Close()

	rawConn, err := rootDir.SyscallConn()
	if err != nil {
		return nil, nil, ErrPolicyPathDenied
	}

	leaf := parts[len(parts)-1]
	leafFD := -1
	var openErr error
	ctrlErr := rawConn.Control(func(rootFD uintptr) {
		curFD := int(rootFD)
		ownedCur := false
		defer func() {
			if ownedCur {
				_ = syscall.Close(curFD)
			}
		}()

		for _, seg := range parts[:len(parts)-1] {
			nextFD, err := openatNoINTR(curFD, seg, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC)
			if err != nil {
				openErr = mapOpenatErr(err)
				return
			}
			if ownedCur {
				_ = syscall.Close(curFD)
			}
			curFD = nextFD
			ownedCur = true
		}

		fd, err := openatNoINTR(curFD, leaf, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK)
		if err != nil {
			openErr = mapOpenatErr(err)
			return
		}
		leafFD = fd
	})
	if ctrlErr != nil {
		if leafFD >= 0 {
			_ = syscall.Close(leafFD)
		}
		return nil, nil, ErrPolicyPathDenied
	}
	if openErr != nil {
		return nil, nil, openErr
	}

	f := os.NewFile(uintptr(leafFD), leaf)
	if f == nil {
		_ = syscall.Close(leafFD)
		return nil, nil, ErrPolicyPathDenied
	}
	fInfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, fInfo, nil
}

func openatNoINTR(dirfd int, name string, flags int) (int, error) {
	for {
		fd, err := syscall.Openat(dirfd, name, flags, 0)
		if err == syscall.EINTR {
			continue
		}
		return fd, err
	}
}

func mapOpenatErr(err error) error {
	if err == syscall.ENOENT {
		return fs.ErrNotExist
	}
	return ErrPolicyPathDenied
}
