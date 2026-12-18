package security

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type Scope string

const (
	ScopeDir  Scope = "dir"
	ScopeFile Scope = "file"
)

type MountTarget struct {
	CanonicalDir  string
	CanonicalPath string
	Scope         Scope
	FileBase      string
}

type PolicyOptions struct {
	AllowRoots []string
	HomeDir    string
	TempDir    string
	StateDir   string
}

var (
	ErrInvalidRequestPath = errors.New("invalid request path")
	ErrPolicyPathDenied   = fmt.Errorf("path denied by security policy: %w", fs.ErrNotExist)
)

var windowsReservedNames = map[string]struct{}{
	"CON":    {},
	"PRN":    {},
	"AUX":    {},
	"NUL":    {},
	"CONIN$": {},
	"CONOUT$": {},
	"COM1":   {},
	"COM2":   {},
	"COM3":   {},
	"COM4":   {},
	"COM5":   {},
	"COM6":   {},
	"COM7":   {},
	"COM8":   {},
	"COM9":   {},
	"LPT1":   {},
	"LPT2":   {},
	"LPT3":   {},
	"LPT4":   {},
	"LPT5":   {},
	"LPT6":   {},
	"LPT7":   {},
	"LPT8":   {},
	"LPT9":   {},
}

var blockedSingleSegments = map[string]struct{}{
	".git":     {},
	".ssh":     {},
	".aws":     {},
	".kube":    {},
	".gnupg":   {},
	".npmrc":   {},
	".netrc":   {},
	".docker":  {},
	".claude":  {},
	".copilot": {},
	".codex":   {},
	".cursor":  {},
}

var blockedSegmentSequences = [][]string{
	{"Library", "Keychains"},
	{"Library", "Application Support", "Google", "Chrome"},
	{"AppData", "Local", "Microsoft", "Credentials"},
	{"AppData", "Roaming", "Microsoft", "Protect"},
	{"AppData", "Local", "Google", "Chrome", "User Data"},
	{"AppData", "Local", "Microsoft", "Edge", "User Data"},
	{"AppData", "Roaming", "Mozilla", "Firefox", "Profiles"},
	{".config", "google-chrome"},
	{".mozilla", "firefox"},
}

// ValidatePreStatPath performs Stage 0 syntactic validation before any os.Stat or EvalSymlinks call.
func ValidatePreStatPath(raw string) error {
	if raw == "" {
		return NewError(CodeInvalidPath, "path cannot be empty", "provide a valid file or directory path")
	}
	if strings.ContainsRune(raw, '\x00') {
		return NewError(CodeInvalidPath, "path contains NUL byte", "remove NUL characters from the path")
	}
	if len(raw) >= 5 && strings.EqualFold(raw[:5], "file:") {
		return NewError(CodeInvalidPath, "file:// URIs are not accepted", "pass a local filesystem path instead of a file:// URI")
	}
	if len(raw) >= 2 && isPathSep(raw[0]) && isPathSep(raw[1]) {
		return NewError(CodeInvalidPath, "UNC and Win32 device paths are not allowed", "pass a local drive or POSIX filesystem path")
	}

	rest := raw
	if hasWindowsDrivePrefix(raw) {
		rest = raw[2:]
	}
	if strings.ContainsRune(rest, ':') {
		return NewError(CodeInvalidPath, "path contains an invalid colon or NTFS alternate data stream", "remove ':' from path segments")
	}

	for _, seg := range splitAnyPathSep(rest) {
		if seg == "" {
			continue
		}
		if isWindowsReservedName(seg) {
			return NewError(CodeInvalidPath, fmt.Sprintf("path contains Windows reserved device name %q", seg), "rename or choose a different path")
		}
	}
	return nil
}

// CanonicalizeAllowRoots validates and canonicalizes configured allow_roots fail-closed.
func CanonicalizeAllowRoots(roots []string) ([]string, error) {
	canonical := make([]string, 0, len(roots))
	for _, r := range roots {
		if err := ValidatePreStatPath(r); err != nil {
			return nil, WrapError(CodeConfigInvalid, fmt.Sprintf("invalid allow_root %q", r), "specify an existing absolute directory path in allow_roots", err)
		}
		if !filepath.IsAbs(r) {
			return nil, NewError(CodeConfigInvalid, fmt.Sprintf("allow_root %q must be an absolute path", r), "use an absolute directory path in allow_roots")
		}
		abs, err := filepath.Abs(r)
		if err != nil {
			return nil, WrapError(CodeConfigInvalid, fmt.Sprintf("cannot resolve allow_root %q", r), "use a valid absolute directory path in allow_roots", err)
		}
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, WrapError(CodeConfigInvalid, fmt.Sprintf("allow_root %q does not exist or cannot be resolved", r), "ensure every allow_roots directory exists", err)
		}
		resolved = filepath.Clean(resolved)
		info, err := os.Stat(resolved)
		if err != nil || !info.IsDir() {
			return nil, NewError(CodeConfigInvalid, fmt.Sprintf("allow_root %q is not a directory", r), "specify only directories in allow_roots")
		}
		canonical = append(canonical, resolved)
	}
	return canonical, nil
}

// ResolveAndValidateMount executes Stage 0 + Stage 1 canonicalization and mount registration policy.
func ResolveAndValidateMount(raw string, opts PolicyOptions) (MountTarget, error) {
	if err := ValidatePreStatPath(raw); err != nil {
		return MountTarget{}, err
	}

	abs, err := filepath.Abs(raw)
	if err != nil {
		return MountTarget{}, WrapError(CodeInvalidPath, fmt.Sprintf("cannot resolve path %q", raw), "provide a valid filesystem path", err)
	}

	canonical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return MountTarget{}, WrapError(CodeNotFound, fmt.Sprintf("path not found: %s", raw), "verify the file or directory exists", err)
		}
		if errors.Is(err, os.ErrPermission) {
			return MountTarget{}, WrapError(CodePolicyDenied, fmt.Sprintf("permission denied accessing %s", raw), "check filesystem permissions", err)
		}
		return MountTarget{}, WrapError(CodeInvalidPath, fmt.Sprintf("cannot resolve path %s", raw), "verify the path and any symlinks are valid", err)
	}
	canonical = filepath.Clean(canonical)

	info, err := os.Lstat(canonical)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return MountTarget{}, WrapError(CodeNotFound, fmt.Sprintf("path not found: %s", raw), "verify the file or directory exists", err)
		}
		return MountTarget{}, WrapError(CodePolicyDenied, fmt.Sprintf("cannot stat path %s", raw), "check filesystem permissions", err)
	}

	var target MountTarget
	switch {
	case info.IsDir():
		target = MountTarget{
			CanonicalDir:  canonical,
			CanonicalPath: canonical,
			Scope:         ScopeDir,
		}
	case info.Mode().IsRegular():
		target = MountTarget{
			CanonicalDir:  filepath.Dir(canonical),
			CanonicalPath: canonical,
			Scope:         ScopeFile,
			FileBase:      filepath.Base(canonical),
		}
	default:
		return MountTarget{}, NewError(CodePolicyDenied, "only regular files and directories can be served", "select a regular file or directory")
	}

	homeDir := opts.HomeDir
	if homeDir == "" {
		homeDir, _ = os.UserHomeDir()
	}
	homeDir = canonicalizeBestEffort(homeDir)

	tempDir := opts.TempDir
	if tempDir == "" {
		tempDir = os.TempDir()
	}
	tempDir = canonicalizeBestEffort(tempDir)

	stateDir := opts.StateDir
	if stateDir == "" {
		stateDir, _ = StateDir()
	}
	stateDir = canonicalizeBestEffort(stateDir)

	if err := checkStage1Policy(target, homeDir, tempDir, stateDir); err != nil {
		return MountTarget{}, err
	}

	if len(opts.AllowRoots) > 0 {
		allowed, err := CanonicalizeAllowRoots(opts.AllowRoots)
		if err != nil {
			return MountTarget{}, err
		}
		matched := false
		for _, root := range allowed {
			if isPathWithin(target.CanonicalPath, root) {
				matched = true
				break
			}
		}
		if !matched {
			return MountTarget{}, NewError(CodePolicyDenied, "path is outside configured allow_roots", "serve a path inside an allowed root or update config.json")
		}
	}

	return target, nil
}

func checkStage1Policy(target MountTarget, homeDir, tempDir, stateDir string) error {
	p := target.CanonicalPath

	if target.Scope == ScopeFile {
		if err := ValidateRequestRelPath(target.FileBase, false); err != nil {
			return NewError(CodePolicyDenied, fmt.Sprintf("serving %q is denied by file security policy", target.FileBase), "choose a non-hidden, non-secret file")
		}
	}

	if isFilesystemRoot(p) {
		return NewError(CodePolicyDenied, "serving a filesystem or drive root is denied", "serve a specific project subdirectory instead")
	}
	if homeDir != "" && sameCanonicalPath(p, homeDir) {
		return NewError(CodePolicyDenied, "serving the home directory root is denied", "serve a specific subdirectory instead")
	}
	if target.Scope == ScopeDir && tempDir != "" && sameCanonicalPath(p, tempDir) {
		return NewError(CodePolicyDenied, "serving the OS temp directory root is denied", "serve a specific subdirectory or file inside temp")
	}

	for _, sysDir := range osSystemDirs() {
		if isPathWithin(p, sysDir) {
			return NewError(CodePolicyDenied, "serving OS system directories is denied", "choose a workspace or user project directory")
		}
	}

	if stateDir != "" && isPathWithin(p, stateDir) {
		return NewError(CodePolicyDenied, "serving the dserve state directory is denied", "choose a directory outside the dserve state directory")
	}
	if homeDir != "" {
		defaultState := canonicalizeBestEffort(filepath.Join(homeDir, ".dserve"))
		if defaultState != "" && isPathWithin(p, defaultState) {
			return NewError(CodePolicyDenied, "serving ~/.dserve is denied", "choose a directory outside ~/.dserve")
		}
	}

	segs := pathSegments(p)
	for _, seg := range segs {
		lower := strings.ToLower(seg)
		if _, blocked := blockedSingleSegments[lower]; blocked {
			return NewError(CodePolicyDenied, fmt.Sprintf("serving paths containing %q is denied", seg), "choose a directory outside sensitive configuration or repository internals")
		}
	}

	if hasBlockedSegmentSequence(segs) {
		return NewError(CodePolicyDenied, "serving OS keychain or browser profile directories is denied", "choose a workspace or project directory")
	}

	if containsSegment(segs, ".gemini") && !isAllowedGeminiPath(p, homeDir, target.Scope) {
		return NewError(CodePolicyDenied, "serving ~/.gemini configuration or internal directories is denied", "only ~/.gemini/antigravity/brain/<conv-id> and ~/.gemini/antigravity/scratch are permitted")
	}

	return nil
}

// ValidateRequestRelPath performs Stage 2 validation on a slash-separated relative request path.
func ValidateRequestRelPath(rel string, allowDotfiles bool) error {
	norm, err := normalizeRelPath(rel)
	if err != nil {
		return err
	}
	if norm == "." {
		return nil
	}
	if !allowDotfiles && isDeniedRelPath(norm) {
		return ErrPolicyPathDenied
	}
	return nil
}

// IsHiddenEntry reports whether a relative path is hidden or denied under Stage 2 policy.
func IsHiddenEntry(rel string, allowDotfiles bool) bool {
	norm, err := normalizeRelPath(rel)
	if err != nil {
		return true
	}
	if norm == "." {
		return false
	}
	if allowDotfiles {
		return false
	}
	return isDeniedRelPath(norm)
}

func normalizeRelPath(rel string) (string, error) {
	if strings.ContainsAny(rel, "\\\x00:") {
		return "", ErrInvalidRequestPath
	}

	s := strings.TrimPrefix(rel, "/")
	if s != "" {
		s = strings.TrimSuffix(s, "/")
	}
	if s == "" || s == "." {
		return ".", nil
	}

	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", ErrInvalidRequestPath
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return "", ErrInvalidRequestPath
		}
		if isWindowsReservedName(seg) {
			return "", ErrInvalidRequestPath
		}
	}

	if _, err := filepath.Localize(s); err != nil {
		return "", ErrInvalidRequestPath
	}
	return s, nil
}

func isDeniedRelPath(norm string) bool {
	for _, seg := range strings.Split(norm, "/") {
		if strings.HasPrefix(seg, ".") {
			return true
		}
		lower := strings.ToLower(seg)
		if isAlwaysDeniedSecretName(lower) {
			return true
		}
	}
	return false
}

func isAlwaysDeniedSecretName(lower string) bool {
	lower = strings.TrimRight(lower, ". ")
	if lower == ".env" || strings.HasPrefix(lower, ".env.") {
		return true
	}
	if strings.HasSuffix(lower, ".pem") || strings.HasSuffix(lower, ".key") {
		return true
	}
	if lower == "id_rsa" || strings.HasPrefix(lower, "id_rsa.") {
		return true
	}
	if lower == "id_ed25519" || strings.HasPrefix(lower, "id_ed25519.") {
		return true
	}
	if lower == "credentials.json" {
		return true
	}
	if strings.HasSuffix(lower, ".tfstate") || strings.Contains(lower, ".tfstate.") {
		return true
	}
	return false
}

func isAllowedGeminiPath(canonical, homeDir string, scope Scope) bool {
	if homeDir == "" {
		return false
	}
	rel, err := filepath.Rel(homeDir, canonical)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	segs := strings.Split(filepath.ToSlash(rel), "/")
	if len(segs) < 3 || !strings.EqualFold(segs[0], ".gemini") || !strings.EqualFold(segs[1], "antigravity") {
		return false
	}
	// Disallow any nested .gemini segment deeper inside the carve-out.
	for _, seg := range segs[1:] {
		if strings.EqualFold(seg, ".gemini") {
			return false
		}
	}
	if strings.EqualFold(segs[2], "scratch") {
		return true
	}
	if strings.EqualFold(segs[2], "brain") {
		if len(segs) < 4 || segs[3] == "" || strings.HasPrefix(segs[3], ".") {
			return false
		}
		return len(segs) >= 5 || scope == ScopeDir
	}
	return false
}

func osSystemDirs() []string {
	var raw []string
	if runtime.GOOS == "windows" {
		raw = []string{
			`C:\Windows`,
			`C:\ProgramData`,
			`C:\Program Files`,
			`C:\Program Files (x86)`,
		}
		for _, env := range []string{"SystemRoot", "WINDIR", "ProgramData", "ProgramFiles", "ProgramFiles(x86)"} {
			if val := strings.TrimSpace(os.Getenv(env)); val != "" {
				raw = append(raw, val)
			}
		}
	} else {
		raw = []string{
			"/etc",
			"/proc",
			"/sys",
			"/dev",
			"/run",
			"/var/run",
			"/private/etc",
			"/private/var/run",
			"/private/tmp",
			"/System",
			"/Library",
		}
	}
	dirs := make([]string, 0, len(raw))
	for _, d := range raw {
		if c := canonicalizeBestEffort(d); c != "" {
			dirs = append(dirs, c)
		}
	}
	return dirs
}

func canonicalizeBestEffort(p string) string {
	if p == "" {
		return ""
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved)
	}

	// Resolve the deepest existing ancestor so non-existent leaf paths (e.g. ~/.dserve
	// before first launch) still inherit macOS /private or Windows 8.3 normalization.
	cur := filepath.Clean(abs)
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

func isFilesystemRoot(p string) bool {
	cleaned := filepath.Clean(p)
	return filepath.Dir(cleaned) == cleaned
}

func sameCanonicalPath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func isPathWithin(target, root string) bool {
	if target == "" || root == "" {
		return false
	}
	ct := filepath.Clean(target)
	cr := filepath.Clean(root)
	if sameCanonicalPath(ct, cr) {
		return true
	}
	rel, err := filepath.Rel(cr, ct)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

func hasWindowsDrivePrefix(p string) bool {
	return len(p) >= 3 && isASCIIAlpha(p[0]) && p[1] == ':' && isPathSep(p[2])
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isPathSep(b byte) bool {
	return b == '/' || b == '\\'
}

func splitAnyPathSep(p string) []string {
	return strings.FieldsFunc(p, func(r rune) bool {
		return r == '/' || r == '\\'
	})
}

func pathSegments(p string) []string {
	vol := filepath.VolumeName(p)
	rest := strings.TrimPrefix(p, vol)
	return splitAnyPathSep(rest)
}

func containsSegment(segs []string, name string) bool {
	for _, s := range segs {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

func hasBlockedSegmentSequence(segs []string) bool {
	for _, seq := range blockedSegmentSequences {
		if len(seq) > len(segs) {
			continue
		}
		for i := 0; i <= len(segs)-len(seq); i++ {
			match := true
			for j := range seq {
				if !strings.EqualFold(segs[i+j], seq[j]) {
					match = false
					break
				}
			}
			if match {
				return true
			}
		}
	}
	return false
}

func isWindowsReservedName(seg string) bool {
	stem := seg
	if idx := strings.IndexByte(stem, '.'); idx >= 0 {
		stem = stem[:idx]
	}
	stem = strings.TrimRight(stem, " ")
	if stem == "" {
		return false
	}
	_, reserved := windowsReservedNames[strings.ToUpper(stem)]
	return reserved
}
