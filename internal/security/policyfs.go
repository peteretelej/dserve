package security

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

const maxSymlinkHops = 40

type PolicyFS struct {
	CanonicalDir          string
	Scope                 Scope
	FileBase              string
	AllowDotfiles         bool
	HomeDir               string
	StateDir              string
	DefaultStateDir       string
	EnforceProtectedPaths bool
}

func NewPolicyFS(target MountTarget, allowDotfiles bool) PolicyFS {
	homeDir := target.HomeDir
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = canonicalizeBestEffort(h)
		}
	}
	stateDir := target.StateDir
	if stateDir == "" {
		if s, err := StateDir(); err == nil {
			stateDir = canonicalizeBestEffort(s)
		}
	}
	return PolicyFS{
		CanonicalDir:          target.CanonicalDir,
		Scope:                 target.Scope,
		FileBase:              target.FileBase,
		AllowDotfiles:         allowDotfiles,
		HomeDir:               homeDir,
		StateDir:              stateDir,
		DefaultStateDir:       defaultStateDirForOS(homeDir, runtime.GOOS),
		EnforceProtectedPaths: true,
	}
}

// MatchesFileBase reports whether rel matches a single-file mount's FileBase,
// folding case on case-insensitive filesystems (Windows and macOS).
func (p PolicyFS) MatchesFileBase(rel string) bool {
	if p.FileBase == "" {
		return false
	}
	if isCaseInsensitiveOS(runtime.GOOS) {
		return strings.EqualFold(rel, p.FileBase)
	}
	return rel == p.FileBase
}

func NewLegacyPolicyFS(dir string, allowDotfiles bool) (PolicyFS, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return PolicyFS{}, fmt.Errorf("resolve legacy directory %q: %w", dir, err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return PolicyFS{}, fmt.Errorf("canonicalize legacy directory %q: %w", dir, err)
	}
	resolved = filepath.Clean(canonicalizeFinalPath(resolved))
	info, err := os.Stat(resolved)
	if err != nil {
		return PolicyFS{}, fmt.Errorf("stat legacy directory %q: %w", dir, err)
	}
	if !info.IsDir() {
		return PolicyFS{}, NewError(CodeInvalidPath, fmt.Sprintf("legacy target is not a directory: %s", dir), "pass a directory path")
	}
	return PolicyFS{
		CanonicalDir:  resolved,
		Scope:         ScopeDir,
		AllowDotfiles: allowDotfiles,
	}, nil
}

func (p PolicyFS) openVerifiedRoot() (*os.Root, error) {
	if p.CanonicalDir == "" {
		return nil, ErrPolicyPathDenied
	}
	root, err := os.OpenRoot(p.CanonicalDir)
	if err != nil {
		return nil, ErrPolicyPathDenied
	}
	if err := verifyOpenedRoot(p.CanonicalDir, root); err != nil {
		_ = root.Close()
		return nil, ErrPolicyPathDenied
	}
	return root, nil
}

func (p PolicyFS) resolvedDefaultStateDir() string {
	if p.DefaultStateDir != "" || p.HomeDir == "" {
		return p.DefaultStateDir
	}
	return defaultStateDirForOS(p.HomeDir, runtime.GOOS)
}

func (p PolicyFS) isProtectedRelPathWithDefault(rel, defaultState string) bool {
	if !p.EnforceProtectedPaths {
		return false
	}
	fullPath := p.CanonicalDir
	if rel != "" && rel != "." {
		fullPath = filepath.Join(p.CanonicalDir, filepath.FromSlash(rel))
	}
	return isProtectedCanonicalPathForOS(fullPath, p.HomeDir, p.StateDir, defaultState, runtime.GOOS, p.Scope)
}

func (p PolicyFS) isProtectedRelPath(rel string) bool {
	return p.isProtectedRelPathWithDefault(rel, p.resolvedDefaultStateDir())
}

func (p PolicyFS) validateInTreeSymlinks(root *os.Root, norm string, allowDotfiles bool) (string, error) {
	if p.Scope == ScopeFile {
		if !p.MatchesFileBase(norm) {
			return "", ErrPolicyPathDenied
		}
		info, err := root.Lstat(p.FileBase)
		if err != nil || info.Mode()&fs.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return "", ErrPolicyPathDenied
		}
		return p.FileBase, nil
	}

	if norm == "." {
		return ".", nil
	}

	remaining := strings.Split(norm, "/")
	resolved := make([]string, 0, len(remaining))
	hops := 0

	for len(remaining) > 0 {
		seg := remaining[0]
		remaining = remaining[1:]

		candidate := seg
		if len(resolved) > 0 {
			candidate = strings.Join(resolved, "/") + "/" + seg
		}

		info, err := root.Lstat(candidate)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return "", err
			}
			return "", ErrPolicyPathDenied
		}

		if info.Mode()&fs.ModeSymlink == 0 {
			resolved = append(resolved, seg)
			continue
		}

		hops++
		if hops > maxSymlinkHops {
			return "", ErrPolicyPathDenied
		}

		target, err := root.Readlink(candidate)
		if err != nil {
			return "", ErrPolicyPathDenied
		}
		if target == "" || filepath.IsAbs(target) || strings.HasPrefix(target, "/") || strings.HasPrefix(target, `\`) || filepath.VolumeName(target) != "" || strings.ContainsAny(target, "\x00:") {
			return "", ErrPolicyPathDenied
		}
		if runtime.GOOS == "windows" {
			target = filepath.ToSlash(target)
		} else if strings.ContainsRune(target, '\\') {
			return "", ErrPolicyPathDenied
		}

		nextParts := append([]string(nil), resolved...)
		for _, part := range strings.Split(target, "/") {
			switch part {
			case "", ".":
				continue
			case "..":
				if len(nextParts) == 0 {
					return "", ErrPolicyPathDenied
				}
				nextParts = nextParts[:len(nextParts)-1]
			default:
				nextParts = append(nextParts, part)
			}
		}

		combined := append(nextParts, remaining...)
		if len(combined) == 0 {
			resolved = nil
			remaining = nil
			break
		}

		nextRel := strings.Join(combined, "/")
		if err := ValidateRequestRelPath(nextRel, allowDotfiles); err != nil {
			return "", ErrPolicyPathDenied
		}
		resolved = nil
		remaining = combined
	}

	if len(resolved) == 0 {
		return ".", nil
	}
	resolvedRel := strings.Join(resolved, "/")
	if runtime.GOOS == "windows" && p.Scope == ScopeDir && resolvedRel != "." {
		canonical, err := filepath.EvalSymlinks(filepath.Join(p.CanonicalDir, filepath.FromSlash(resolvedRel)))
		if err != nil {
			return "", ErrPolicyPathDenied
		}
		canonRel, err := filepath.Rel(p.CanonicalDir, canonical)
		if err != nil || canonRel == "" || canonRel == ".." || strings.HasPrefix(canonRel, ".."+string(filepath.Separator)) || filepath.IsAbs(canonRel) {
			return "", ErrPolicyPathDenied
		}
		canonSlash := filepath.ToSlash(canonRel)
		if err := ValidateRequestRelPath(canonSlash, allowDotfiles); err != nil {
			return "", ErrPolicyPathDenied
		}
		return canonSlash, nil
	}
	return resolvedRel, nil
}

func (p PolicyFS) Open(rel string) (*os.File, fs.FileInfo, func(), error) {
	norm, err := normalizeRelPath(rel)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := ValidateRequestRelPath(norm, p.AllowDotfiles); err != nil {
		return nil, nil, nil, err
	}
	defaultState := p.resolvedDefaultStateDir()
	if p.isProtectedRelPathWithDefault(norm, defaultState) {
		return nil, nil, nil, ErrPolicyPathDenied
	}

	root, err := p.openVerifiedRoot()
	if err != nil {
		return nil, nil, nil, err
	}

	resolvedRel, err := p.validateInTreeSymlinks(root, norm, p.AllowDotfiles)
	if err != nil {
		_ = root.Close()
		return nil, nil, nil, err
	}
	if resolvedRel != norm && p.isProtectedRelPathWithDefault(resolvedRel, defaultState) {
		_ = root.Close()
		return nil, nil, nil, ErrPolicyPathDenied
	}

	f, fInfo, err := openNoFollowInRoot(p.CanonicalDir, root, resolvedRel, p.Scope == ScopeFile)
	if err != nil {
		_ = root.Close()
		return nil, nil, nil, err
	}
	fInfo = preserveRequestedName(fInfo, norm)

	cleanup := func() {
		_ = f.Close()
		_ = root.Close()
	}
	return f, fInfo, cleanup, nil
}

func (p PolicyFS) Stat(rel string) (fs.FileInfo, error) {
	norm, err := normalizeRelPath(rel)
	if err != nil {
		return nil, err
	}
	if err := ValidateRequestRelPath(norm, p.AllowDotfiles); err != nil {
		return nil, err
	}
	defaultState := p.resolvedDefaultStateDir()
	if p.isProtectedRelPathWithDefault(norm, defaultState) {
		return nil, ErrPolicyPathDenied
	}

	root, err := p.openVerifiedRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()

	resolvedRel, err := p.validateInTreeSymlinks(root, norm, p.AllowDotfiles)
	if err != nil {
		return nil, err
	}
	if resolvedRel != norm && p.isProtectedRelPathWithDefault(resolvedRel, defaultState) {
		return nil, ErrPolicyPathDenied
	}

	info, err := root.Lstat(resolvedRel)
	if err != nil {
		return nil, err
	}
	if info.Mode()&fs.ModeSymlink != 0 || (!info.Mode().IsRegular() && !info.Mode().IsDir()) {
		return nil, ErrPolicyPathDenied
	}
	return preserveRequestedName(info, norm), nil
}

func (p PolicyFS) ReadDir(rel string) ([]fs.FileInfo, error) {
	if p.Scope == ScopeFile {
		return nil, ErrPolicyPathDenied
	}
	norm, err := normalizeRelPath(rel)
	if err != nil {
		return nil, err
	}
	if err := ValidateRequestRelPath(norm, p.AllowDotfiles); err != nil {
		return nil, err
	}
	defaultState := p.resolvedDefaultStateDir()
	if p.isProtectedRelPathWithDefault(norm, defaultState) {
		return nil, ErrPolicyPathDenied
	}

	root, err := p.openVerifiedRoot()
	if err != nil {
		return nil, err
	}
	defer root.Close()

	resolvedRel, err := p.validateInTreeSymlinks(root, norm, p.AllowDotfiles)
	if err != nil {
		return nil, err
	}
	if resolvedRel != norm && p.isProtectedRelPathWithDefault(resolvedRel, defaultState) {
		return nil, ErrPolicyPathDenied
	}

	dirInfo, err := root.Lstat(resolvedRel)
	if err != nil {
		return nil, err
	}
	if !dirInfo.IsDir() {
		return nil, fmt.Errorf("path %q is not a directory", norm)
	}

	entries, err := p.readRootDirEntries(root, resolvedRel)
	if err != nil {
		return nil, err
	}

	result := make([]fs.FileInfo, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		entryRel := name
		if resolvedRel != "." {
			entryRel = resolvedRel + "/" + name
		}
		if IsHiddenEntry(entryRel, p.AllowDotfiles) || p.isProtectedRelPathWithDefault(entryRel, defaultState) {
			continue
		}
		targetRel, err := p.validateInTreeSymlinks(root, entryRel, p.AllowDotfiles)
		if err != nil || (targetRel != entryRel && p.isProtectedRelPathWithDefault(targetRel, defaultState)) {
			continue
		}
		targetInfo, err := root.Lstat(targetRel)
		if err != nil {
			continue
		}
		if targetInfo.Mode()&fs.ModeSymlink != 0 || (!targetInfo.Mode().IsRegular() && !targetInfo.Mode().IsDir()) {
			continue
		}
		if targetInfo.Name() != name {
			targetInfo = namedFileInfo{FileInfo: targetInfo, name: name}
		}
		result = append(result, targetInfo)
	}
	return result, nil
}

func (p PolicyFS) Walk(rel string, fn func(relPath string, info fs.FileInfo, open func() (*os.File, error)) error) error {
	if p.Scope == ScopeFile {
		return ErrPolicyPathDenied
	}
	norm, err := normalizeRelPath(rel)
	if err != nil {
		return err
	}
	if err := ValidateRequestRelPath(norm, p.AllowDotfiles); err != nil {
		return err
	}
	defaultState := p.resolvedDefaultStateDir()
	if p.isProtectedRelPathWithDefault(norm, defaultState) {
		return ErrPolicyPathDenied
	}

	root, err := p.openVerifiedRoot()
	if err != nil {
		return err
	}
	defer root.Close()

	startRel, err := p.validateInTreeSymlinks(root, norm, p.AllowDotfiles)
	if err != nil {
		return err
	}
	if startRel != norm && p.isProtectedRelPathWithDefault(startRel, defaultState) {
		return ErrPolicyPathDenied
	}
	startInfo, err := root.Lstat(startRel)
	if err != nil {
		return err
	}
	if !startInfo.IsDir() {
		return fmt.Errorf("path %q is not a directory", norm)
	}

	return p.walkDir(root, startRel, "", defaultState, fn)
}

func (p PolicyFS) walkDir(root *os.Root, curRootRel, curSubRel, defaultState string, fn func(relPath string, info fs.FileInfo, open func() (*os.File, error)) error) error {
	entries, err := p.readRootDirEntries(root, curRootRel)
	if err != nil {
		return err
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})

	for _, entry := range entries {
		name := entry.Name()
		entryRootRel := name
		if curRootRel != "." {
			entryRootRel = curRootRel + "/" + name
		}
		entrySubRel := name
		if curSubRel != "" {
			entrySubRel = curSubRel + "/" + name
		}

		if IsHiddenEntry(entryRootRel, p.AllowDotfiles) || p.isProtectedRelPathWithDefault(entryRootRel, defaultState) {
			continue
		}

		linfo, err := root.Lstat(entryRootRel)
		if err != nil {
			continue
		}

		if linfo.Mode()&fs.ModeSymlink != 0 {
			resolvedTarget, err := p.validateInTreeSymlinks(root, entryRootRel, p.AllowDotfiles)
			if err != nil || (resolvedTarget != entryRootRel && p.isProtectedRelPathWithDefault(resolvedTarget, defaultState)) {
				continue
			}
			tinfo, err := root.Lstat(resolvedTarget)
			if err != nil || !tinfo.Mode().IsRegular() {
				// Never recurse into symlinked directories and skip non-regular targets.
				continue
			}
			info := tinfo
			if info.Name() != name {
				info = namedFileInfo{FileInfo: info, name: name}
			}
			target := resolvedTarget
			if err := fn(entrySubRel, info, func() (*os.File, error) {
				f, _, err := openNoFollowInRoot(p.CanonicalDir, root, target, true)
				return f, err
			}); err != nil {
				return err
			}
			continue
		}

		if linfo.IsDir() {
			if err := p.walkDir(root, entryRootRel, entrySubRel, defaultState, fn); err != nil {
				return err
			}
			continue
		}

		if linfo.Mode().IsRegular() {
			target := entryRootRel
			if err := fn(entrySubRel, linfo, func() (*os.File, error) {
				f, _, err := openNoFollowInRoot(p.CanonicalDir, root, target, true)
				return f, err
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p PolicyFS) readRootDirEntries(root *os.Root, dirRel string) ([]fs.DirEntry, error) {
	f, info, err := openNoFollowInRoot(p.CanonicalDir, root, dirRel, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if !info.IsDir() {
		return nil, ErrPolicyPathDenied
	}
	return f.ReadDir(-1)
}

func openNoFollowInRoot(canonicalDir string, root *os.Root, resolvedRel string, requireRegular bool) (*os.File, fs.FileInfo, error) {
	if resolvedRel == "." {
		if requireRegular {
			return nil, nil, ErrPolicyPathDenied
		}
		f, err := root.Open(".")
		if err != nil {
			return nil, nil, err
		}
		fInfo, err := f.Stat()
		if err != nil || !fInfo.IsDir() {
			_ = f.Close()
			if err != nil {
				return nil, nil, err
			}
			return nil, nil, ErrPolicyPathDenied
		}
		return f, fInfo, nil
	}

	parts := strings.Split(resolvedRel, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, `/\:`) {
			return nil, nil, ErrPolicyPathDenied
		}
	}

	f, fInfo, err := openNoFollowSegments(canonicalDir, root, resolvedRel, parts, requireRegular)
	if err != nil {
		return nil, nil, err
	}
	if !validOpenedFileMode(fInfo.Mode(), requireRegular) {
		_ = f.Close()
		return nil, nil, ErrPolicyPathDenied
	}
	return f, fInfo, nil
}

func validOpenedFileMode(mode fs.FileMode, requireRegular bool) bool {
	if mode&fs.ModeSymlink != 0 {
		return false
	}
	if requireRegular {
		return mode.IsRegular()
	}
	return mode.IsRegular() || mode.IsDir()
}

func preserveRequestedName(info fs.FileInfo, norm string) fs.FileInfo {
	if norm == "." {
		return info
	}
	reqName := path.Base(norm)
	if reqName != "" && reqName != "." && info.Name() != reqName {
		return namedFileInfo{FileInfo: info, name: reqName}
	}
	return info
}

type namedFileInfo struct {
	fs.FileInfo
	name string
}

func (n namedFileInfo) Name() string {
	return n.name
}
