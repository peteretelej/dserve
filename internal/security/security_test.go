package security

import (
	"crypto/tls"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func createTestSymlink(t *testing.T, target, link string) bool {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on this Windows environment: %v", err)
			return false
		}
		t.Fatalf("os.Symlink(%q, %q) failed: %v", target, link, err)
	}
	return true
}

func TestCodedError(t *testing.T) {
	t.Parallel()

	e1 := NewError(CodePolicyDenied, "blocked", "choose another path")
	if got, want := e1.Error(), "[POLICY_DENIED] blocked (hint: choose another path)"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if CodeOf(e1) != CodePolicyDenied {
		t.Errorf("CodeOf(e1) = %q, want %q", CodeOf(e1), CodePolicyDenied)
	}

	e2 := NewError(CodeNotFound, "missing", "")
	if got, want := e2.Error(), "[NOT_FOUND] missing"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}

	base := errors.New("root cause")
	e3 := WrapError(CodeConfigInvalid, "bad config", "fix json", base)
	if !errors.Is(e3, base) {
		t.Error("WrapError did not unwrap to base error")
	}
	if CodeOf(e3) != CodeConfigInvalid {
		t.Errorf("CodeOf(e3) = %q, want %q", CodeOf(e3), CodeConfigInvalid)
	}
	if CodeOf(base) != "" {
		t.Errorf("CodeOf(plain) = %q, want empty", CodeOf(base))
	}
}

func TestStateDirAndPrivateACLs(t *testing.T) {
	customHome := filepath.Join(t.TempDir(), "custom-dserve")
	t.Setenv("DSERVE_HOME", customHome)

	got, err := StateDir()
	if err != nil {
		t.Fatalf("StateDir() failed: %v", err)
	}
	want, _ := filepath.Abs(customHome)
	if got != want {
		t.Errorf("StateDir() = %q, want %q", got, want)
	}

	privDir := filepath.Join(customHome, "certs")
	if err := EnsurePrivateDir(privDir); err != nil {
		t.Fatalf("EnsurePrivateDir failed: %v", err)
	}
	info, err := os.Stat(privDir)
	if err != nil || !info.IsDir() {
		t.Fatalf("private dir not created: %v", err)
	}

	privFile := filepath.Join(privDir, "secret.key")
	if err := os.WriteFile(privFile, []byte("secret"), 0644); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	if err := EnsurePrivateFile(privFile); err != nil {
		t.Fatalf("EnsurePrivateFile failed: %v", err)
	}

	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0700 {
			t.Errorf("dir perm = %o, want 0700", perm)
		}
		finfo, err := os.Stat(privFile)
		if err != nil {
			t.Fatal(err)
		}
		if perm := finfo.Mode().Perm(); perm != 0600 {
			t.Errorf("file perm = %o, want 0600", perm)
		}
	} else {
		out, err := exec.Command("icacls", privDir).CombinedOutput()
		if err != nil {
			t.Fatalf("icacls failed: %v (%s)", err, string(out))
		}
		text := string(out)
		if strings.Contains(text, "(I)") {
			t.Errorf("expected protected DACL without inherited ACEs, got:\n%s", text)
		}
		if !strings.Contains(text, "(OI)(CI)(F)") {
			t.Errorf("expected full control OI/CI ACE for current user, got:\n%s", text)
		}
	}

	t.Run("rejects symlink target in EnsurePrivateDir and EnsurePrivateFile", func(t *testing.T) {
		tmp := t.TempDir()
		realDir := filepath.Join(tmp, "realdir")
		if err := os.Mkdir(realDir, 0755); err != nil {
			t.Fatal(err)
		}
		realFile := filepath.Join(realDir, "real.txt")
		if err := os.WriteFile(realFile, []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(tmp, "linkdir")
		linkFile := filepath.Join(tmp, "linkfile")
		if !createTestSymlink(t, realDir, linkDir) {
			return
		}
		if !createTestSymlink(t, realFile, linkFile) {
			return
		}
		if err := EnsurePrivateDir(linkDir); CodeOf(err) != CodePolicyDenied {
			t.Errorf("EnsurePrivateDir(symlink) = %v, want POLICY_DENIED", err)
		}
		if err := EnsurePrivateFile(linkFile); CodeOf(err) != CodePolicyDenied {
			t.Errorf("EnsurePrivateFile(symlink) = %v, want POLICY_DENIED", err)
		}
	})
}

func TestStage0ValidatePreStatPath(t *testing.T) {
	t.Parallel()

	invalid := []struct {
		name string
		path string
	}{
		{"empty", ""},
		{"nul byte", "foo/bar\x00baz"},
		{"file URI lower", "file:///etc/passwd"},
		{"file URI upper", "FILE://C:/Users/test"},
		{"UNC backslash", `\\server\share\dir`},
		{"UNC forward slash", "//server/share/dir"},
		{"Win32 device prefix", `\\?\C:\example`}, // hygiene: allow
		{"Win32 dot device", `\\.\PhysicalDrive0`},
		{"NTFS ADS relative", "index.html:Zone.Identifier"},
		{"NTFS ADS absolute", `C:\work\index.html:Zone.Identifier`},
		{"drive-relative ambiguous colon", "C:foo"},
		{"reserved CON", "dir/CON"},
		{"reserved NUL ext", "dir/nul.txt"},
		{"reserved AUX", `dir\AUX.log`},
		{"reserved PRN", "PRN"},
		{"reserved CONIN$", "sub/CONIN$"},
		{"reserved CONOUT$", "sub/conout$"},
		{"reserved COM1", "sub/COM1.json"},
		{"reserved LPT9", "sub/lpt9"},
	}

	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePreStatPath(tc.path)
			if CodeOf(err) != CodeInvalidPath {
				t.Errorf("ValidatePreStatPath(%q) = %v (code %q), want INVALID_PATH", tc.path, err, CodeOf(err))
			}
		})
	}

	valid := []string{
		".",
		"./dist",
		"../site",
		"/tmp/work/site",
		`C:\work\site`,
		`D:/code/repo/.worktrees/feat-1/dist`,
		"dir/console.txt",
		"dir/com10.txt",
	}
	for _, p := range valid {
		if err := ValidatePreStatPath(p); err != nil {
			t.Errorf("ValidatePreStatPath(%q) unexpected error: %v", p, err)
		}
	}
}

func TestStage1ResolveAndValidateMount(t *testing.T) {
	t.Parallel()

	sandbox := t.TempDir()
	fakeHome := filepath.Join(sandbox, "home")
	fakeTemp := filepath.Join(sandbox, "tmp")
	fakeState := filepath.Join(fakeHome, ".dserve")
	for _, d := range []string{
		fakeHome,
		fakeTemp,
		fakeState,
		filepath.Join(fakeState, "certs"),
		filepath.Join(fakeHome, "projects", "app"),
		filepath.Join(fakeHome, "projects", "app", ".git", "objects"),
		filepath.Join(fakeHome, ".ssh"),
		filepath.Join(fakeHome, ".aws"),
		filepath.Join(fakeHome, ".kube"),
		filepath.Join(fakeHome, ".gnupg"),
		filepath.Join(fakeHome, ".docker"),
		filepath.Join(fakeHome, "Library", "Keychains"),
		filepath.Join(fakeHome, "AppData", "Local", "Microsoft", "Credentials"),
		filepath.Join(fakeHome, "AppData", "Local", "Google", "Chrome", "User Data", "Default"),
		filepath.Join(fakeHome, ".config", "google-chrome"),
		filepath.Join(fakeHome, ".mozilla", "firefox"),
		filepath.Join(fakeHome, ".claude"),
		filepath.Join(fakeHome, ".copilot"),
		filepath.Join(fakeHome, ".codex"),
		filepath.Join(fakeHome, ".cursor"),
		filepath.Join(fakeHome, ".gemini", "config"),
		filepath.Join(fakeHome, ".gemini", "antigravity", "conversations"),
		filepath.Join(fakeHome, ".gemini", "antigravity", "daemon"),
		filepath.Join(fakeHome, ".gemini", "antigravity", "annotations"),
		filepath.Join(fakeHome, ".gemini", "antigravity", "mcp"),
		filepath.Join(fakeHome, ".gemini", "antigravity", "sidecar_data"),
		filepath.Join(fakeHome, ".gemini", "antigravity", "brain", "conv-123"),
		filepath.Join(fakeHome, ".gemini", "antigravity", "brain", "conv-123", ".git"),
		filepath.Join(fakeHome, ".gemini", "antigravity", "scratch", "sub"),
		filepath.Join(fakeHome, "repo", ".worktrees", "feat-1", "dist"),
	} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}

	tempReport := filepath.Join(fakeTemp, "report.html")
	tempEnv := filepath.Join(fakeTemp, ".env")
	tempPem := filepath.Join(fakeTemp, "server.pem")
	brainArtifact := filepath.Join(fakeHome, ".gemini", "antigravity", "brain", "conv-123", "walkthrough.html")
	brainStray := filepath.Join(fakeHome, ".gemini", "antigravity", "brain", "stray.html")
	scratchFile := filepath.Join(fakeHome, ".gemini", "antigravity", "scratch", "demo.html")
	npmrcFile := filepath.Join(fakeHome, ".npmrc")
	for _, f := range []string{tempReport, tempEnv, tempPem, brainArtifact, brainStray, scratchFile, npmrcFile} {
		if err := os.WriteFile(f, []byte("ok"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	opts := PolicyOptions{
		HomeDir:  fakeHome,
		TempDir:  fakeTemp,
		StateDir: fakeState,
	}

	denied := []struct {
		name string
		path string
	}{
		{"exact home", fakeHome},
		{"exact temp root dir", fakeTemp},
		{"temp .env file", tempEnv},
		{"temp .pem file", tempPem},
		{"state dir", fakeState},
		{"state dir child", filepath.Join(fakeState, "certs")},
		{"git dir", filepath.Join(fakeHome, "projects", "app", ".git")},
		{"git subdir", filepath.Join(fakeHome, "projects", "app", ".git", "objects")},
		{".ssh", filepath.Join(fakeHome, ".ssh")},
		{".aws", filepath.Join(fakeHome, ".aws")},
		{".kube", filepath.Join(fakeHome, ".kube")},
		{".gnupg", filepath.Join(fakeHome, ".gnupg")},
		{".npmrc", npmrcFile},
		{".docker", filepath.Join(fakeHome, ".docker")},
		{"macOS Keychains", filepath.Join(fakeHome, "Library", "Keychains")},
		{"Windows Credentials", filepath.Join(fakeHome, "AppData", "Local", "Microsoft", "Credentials")},
		{"Chrome User Data", filepath.Join(fakeHome, "AppData", "Local", "Google", "Chrome", "User Data", "Default")},
		{"Linux Chrome", filepath.Join(fakeHome, ".config", "google-chrome")},
		{"Firefox", filepath.Join(fakeHome, ".mozilla", "firefox")},
		{".claude", filepath.Join(fakeHome, ".claude")},
		{".copilot", filepath.Join(fakeHome, ".copilot")},
		{".codex", filepath.Join(fakeHome, ".codex")},
		{".cursor", filepath.Join(fakeHome, ".cursor")},
		{".gemini root", filepath.Join(fakeHome, ".gemini")},
		{".gemini/config", filepath.Join(fakeHome, ".gemini", "config")},
		{".gemini/antigravity/brain root", filepath.Join(fakeHome, ".gemini", "antigravity", "brain")},
		{".gemini/antigravity/brain stray file", brainStray},
		{".gemini/antigravity/conversations", filepath.Join(fakeHome, ".gemini", "antigravity", "conversations")},
		{".gemini/antigravity/daemon", filepath.Join(fakeHome, ".gemini", "antigravity", "daemon")},
		{".gemini/antigravity/annotations", filepath.Join(fakeHome, ".gemini", "antigravity", "annotations")},
		{".gemini/antigravity/mcp", filepath.Join(fakeHome, ".gemini", "antigravity", "mcp")},
		{".gemini/antigravity/sidecar_data", filepath.Join(fakeHome, ".gemini", "antigravity", "sidecar_data")},
		{".git inside brain conv", filepath.Join(fakeHome, ".gemini", "antigravity", "brain", "conv-123", ".git")},
	}

	if runtime.GOOS == "windows" {
		denied = append(denied,
			struct{ name, path string }{"drive root", `C:\`},
			struct{ name, path string }{"Windows system dir", `C:\Windows`},
		)
	} else {
		denied = append(denied,
			struct{ name, path string }{"root fs", "/"},
			struct{ name, path string }{"/etc", "/etc"},
		)
	}

	for _, tc := range denied {
		t.Run("deny_"+tc.name, func(t *testing.T) {
			_, err := ResolveAndValidateMount(tc.path, opts)
			if CodeOf(err) != CodePolicyDenied {
				t.Errorf("ResolveAndValidateMount(%q) = %v (code %q), want POLICY_DENIED", tc.path, err, CodeOf(err))
			}
		})
	}

	allowed := []struct {
		name      string
		path      string
		wantScope Scope
		wantBase  string
	}{
		{"project dir", filepath.Join(fakeHome, "projects", "app"), ScopeDir, ""},
		{"worktrees dist", filepath.Join(fakeHome, "repo", ".worktrees", "feat-1", "dist"), ScopeDir, ""},
		{"temp single file", tempReport, ScopeFile, "report.html"},
		{"gemini brain conv dir", filepath.Join(fakeHome, ".gemini", "antigravity", "brain", "conv-123"), ScopeDir, ""},
		{"gemini brain conv file", brainArtifact, ScopeFile, "walkthrough.html"},
		{"gemini scratch dir", filepath.Join(fakeHome, ".gemini", "antigravity", "scratch"), ScopeDir, ""},
		{"gemini scratch file", scratchFile, ScopeFile, "demo.html"},
	}

	for _, tc := range allowed {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			target, err := ResolveAndValidateMount(tc.path, opts)
			if err != nil {
				t.Fatalf("ResolveAndValidateMount(%q) failed: %v", tc.path, err)
			}
			if target.Scope != tc.wantScope {
				t.Errorf("Scope = %q, want %q", target.Scope, tc.wantScope)
			}
			if target.FileBase != tc.wantBase {
				t.Errorf("FileBase = %q, want %q", target.FileBase, tc.wantBase)
			}
		})
	}

	t.Run("missing path returns NOT_FOUND", func(t *testing.T) {
		_, err := ResolveAndValidateMount(filepath.Join(fakeHome, "does-not-exist"), opts)
		if CodeOf(err) != CodeNotFound {
			t.Errorf("got code %q (%v), want NOT_FOUND", CodeOf(err), err)
		}
	})

	t.Run("AllowRoots narrowing and prefix collision defense", func(t *testing.T) {
		workRoot := filepath.Join(sandbox, "work", "repo")
		siblingSecret := filepath.Join(sandbox, "work", "repo-secret")
		insideApp := filepath.Join(workRoot, "site")
		for _, d := range []string{insideApp, siblingSecret} {
			if err := os.MkdirAll(d, 0755); err != nil {
				t.Fatal(err)
			}
		}

		restricted := opts
		restricted.AllowRoots = []string{workRoot}

		if _, err := ResolveAndValidateMount(insideApp, restricted); err != nil {
			t.Errorf("inside AllowRoots should pass: %v", err)
		}
		if _, err := ResolveAndValidateMount(siblingSecret, restricted); CodeOf(err) != CodePolicyDenied {
			t.Errorf("prefix-collision sibling = %v, want POLICY_DENIED", err)
		}

		// AllowRoots never overrides Stage 1 denylist.
		homeAllowed := opts
		homeAllowed.AllowRoots = []string{fakeHome}
		if _, err := ResolveAndValidateMount(filepath.Join(fakeHome, ".ssh"), homeAllowed); CodeOf(err) != CodePolicyDenied {
			t.Errorf("AllowRoots(home) must still deny .ssh: got %v", err)
		}
		if _, err := ResolveAndValidateMount(filepath.Join(fakeHome, "projects", "app", ".git"), homeAllowed); CodeOf(err) != CodePolicyDenied {
			t.Errorf("AllowRoots(home) must still deny .git: got %v", err)
		}

		// Invalid AllowRoots fail closed with CONFIG_INVALID.
		for _, bad := range [][]string{
			{"relative/dir"},
			{filepath.Join(sandbox, "missing-root")},
			{tempReport},
		} {
			badOpts := opts
			badOpts.AllowRoots = bad
			if _, err := ResolveAndValidateMount(insideApp, badOpts); CodeOf(err) != CodeConfigInvalid {
				t.Errorf("bad AllowRoots %v: got %v (code %q), want CONFIG_INVALID", bad, err, CodeOf(err))
			}
		}
	})
}

func TestStage2ValidateRequestRelPath(t *testing.T) {
	t.Parallel()

	invalidSyntax := []string{
		`\..\secret`,
		`sub\file.txt`,
		"a\x00b",
		"../secret",
		"sub/../secret",
		"index.html:Zone.Identifier",
		"CONIN$",
		"NUL",
		"sub/COM1.txt",
		"sub//file.txt",
		"credentials.json.",
		"credentials.json ",
		"sub/app.pem.",
		"sub/tls.key ",
		"id_rsa ",
		"id_ed25519 ",
		"infra/prod.tfstate ",
	}
	for _, p := range invalidSyntax {
		for _, allowDot := range []bool{false, true} {
			err := ValidateRequestRelPath(p, allowDot)
			if !errors.Is(err, ErrInvalidRequestPath) {
				t.Errorf("ValidateRequestRelPath(%q, %v) = %v, want ErrInvalidRequestPath", p, allowDot, err)
			}
		}
	}

	// Defense-in-depth: secret name matcher also strips trailing dots and spaces.
	for _, name := range []string{
		"credentials.json.",
		"credentials.json ",
		"app.pem.",
		"tls.key ",
		"id_rsa ",
		"id_ed25519 ",
		"prod.tfstate ",
	} {
		if !isAlwaysDeniedSecretName(name) {
			t.Errorf("isAlwaysDeniedSecretName(%q) = false, want true", name)
		}
	}

	policyDenied := []string{
		".env",
		".env.local",
		"sub/.env",
		"sub/.git/config",
		"sub/.hidden",
		"server.pem",
		"sub/tls.KEY",
		"id_rsa",
		"sub/id_rsa.pub",
		"id_ed25519",
		"id_ed25519.pub",
		"sub/credentials.json",
		"terraform.tfstate",
		"infra/prod.tfstate.backup",
	}
	for _, p := range policyDenied {
		err := ValidateRequestRelPath(p, false)
		if !errors.Is(err, ErrPolicyPathDenied) || !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("ValidateRequestRelPath(%q, false) = %v, want ErrPolicyPathDenied wrapping fs.ErrNotExist", p, err)
		}
		if !IsHiddenEntry(p, false) {
			t.Errorf("IsHiddenEntry(%q, false) = false, want true", p)
		}
		if err := ValidateRequestRelPath(p, true); err != nil {
			t.Errorf("ValidateRequestRelPath(%q, true) unexpected error: %v", p, err)
		}
	}

	for _, okPath := range []string{"", "/", ".", "index.html", "/sub/app.js", "sub/"} {
		if err := ValidateRequestRelPath(okPath, false); err != nil {
			t.Errorf("ValidateRequestRelPath(%q, false) unexpected error: %v", okPath, err)
		}
	}
}

func TestPolicyFSAndSymlinkHardening(t *testing.T) {
	t.Parallel()

	sandbox := t.TempDir()
	rootDir := filepath.Join(sandbox, "site")
	outsideDir := filepath.Join(sandbox, "outside")
	for _, d := range []string{
		filepath.Join(rootDir, "public"),
		filepath.Join(rootDir, "sub", ".git"),
		outsideDir,
	} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}

	write := func(p, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(rootDir, "hello.txt"), "hello")
	write(filepath.Join(rootDir, "public", "page.html"), "<h1>ok</h1>")
	write(filepath.Join(rootDir, ".env"), "SECRET=1")
	write(filepath.Join(rootDir, "sub", ".git", "config"), "[core]")
	write(filepath.Join(rootDir, "sub", "credentials.json"), "{}")
	write(filepath.Join(rootDir, "sub", "app.pem"), "PEM")
	write(filepath.Join(outsideDir, "secret.txt"), "OUTSIDE")

	pfs, err := NewLegacyPolicyFS(rootDir, false)
	if err != nil {
		t.Fatalf("NewLegacyPolicyFS failed: %v", err)
	}

	// Open valid file.
	f, info, cleanup, err := pfs.Open("public/page.html")
	if err != nil {
		t.Fatalf("Open valid file failed: %v", err)
	}
	data, err := io.ReadAll(f)
	cleanup()
	if err != nil || string(data) != "<h1>ok</h1>" || info.IsDir() {
		t.Fatalf("unexpected open result: data=%q err=%v isDir=%v", string(data), err, info.IsDir())
	}

	// Missing file returns plain fs.ErrNotExist, not ErrPolicyPathDenied.
	if _, _, _, err := pfs.Open("missing.txt"); !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrPolicyPathDenied) {
		t.Errorf("Open missing file = %v, want plain fs.ErrNotExist", err)
	}

	// Dotfiles and secrets denied.
	for _, denied := range []string{".env", "sub/.git/config", "sub/credentials.json", "sub/app.pem"} {
		if _, _, _, err := pfs.Open(denied); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("Open(%q) = %v, want ErrPolicyPathDenied", denied, err)
		}
		if _, err := pfs.Stat(denied); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("Stat(%q) = %v, want ErrPolicyPathDenied", denied, err)
		}
	}

	// ReadDir excludes dotfiles and secret files.
	entries, err := pfs.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir(.) failed: %v", err)
	}
	for _, e := range entries {
		if e.Name() == ".env" {
			t.Error("ReadDir(.) leaked .env")
		}
	}
	subEntries, err := pfs.ReadDir("sub")
	if err != nil {
		t.Fatalf("ReadDir(sub) failed: %v", err)
	}
	if len(subEntries) != 0 {
		t.Errorf("ReadDir(sub) leaked hidden/secret entries: %d", len(subEntries))
	}

	// Walk returns only regular allowed files.
	var walked []string
	if err := pfs.Walk(".", func(relPath string, info fs.FileInfo, open func() (*os.File, error)) error {
		if info.IsDir() {
			t.Errorf("Walk invoked callback for directory %q", relPath)
		}
		rf, err := open()
		if err != nil {
			return err
		}
		_ = rf.Close()
		walked = append(walked, relPath)
		return nil
	}); err != nil {
		t.Fatalf("Walk failed: %v", err)
	}
	if len(walked) != 2 || walked[0] != "hello.txt" || walked[1] != "public/page.html" {
		t.Errorf("Walk files = %v, want [hello.txt public/page.html]", walked)
	}

	t.Run("ScopeFile strict single-file confinement", func(t *testing.T) {
		fileDir := t.TempDir()
		targetFile := filepath.Join(fileDir, "report.html")
		siblingFile := filepath.Join(fileDir, "sibling.txt")
		write(targetFile, "v1")
		write(siblingFile, "sibling")

		realTarget, err := filepath.EvalSymlinks(targetFile)
		if err != nil {
			t.Fatal(err)
		}
		sf := NewPolicyFS(MountTarget{
			CanonicalDir:  filepath.Dir(realTarget),
			CanonicalPath: realTarget,
			Scope:         ScopeFile,
			FileBase:      "report.html",
		}, false)

		f, _, closeFn, err := sf.Open("report.html")
		if err != nil {
			t.Fatalf("ScopeFile Open(FileBase) failed: %v", err)
		}
		b, _ := io.ReadAll(f)
		closeFn()
		if string(b) != "v1" {
			t.Errorf("got %q, want v1", string(b))
		}

		// Atomic temp+rename save remains readable.
		tmpSwap := filepath.Join(fileDir, "report.tmp")
		write(tmpSwap, "v2")
		if err := os.Rename(tmpSwap, targetFile); err != nil {
			t.Fatal(err)
		}
		f2, _, closeFn2, err := sf.Open("report.html")
		if err != nil {
			t.Fatalf("ScopeFile Open after atomic rename failed: %v", err)
		}
		b2, _ := io.ReadAll(f2)
		closeFn2()
		if string(b2) != "v2" {
			t.Errorf("got %q, want v2", string(b2))
		}

		if _, _, _, err := sf.Open("sibling.txt"); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("ScopeFile sibling read = %v, want ErrPolicyPathDenied", err)
		}
		if _, _, _, err := sf.Open(""); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("ScopeFile root open = %v, want ErrPolicyPathDenied", err)
		}
		if _, err := sf.ReadDir("."); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("ScopeFile ReadDir = %v, want ErrPolicyPathDenied", err)
		}
		if err := sf.Walk(".", func(string, fs.FileInfo, func() (*os.File, error)) error { return nil }); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("ScopeFile Walk = %v, want ErrPolicyPathDenied", err)
		}

		// Replacing FileBase with a symlink to sibling must be denied.
		if err := os.Remove(targetFile); err != nil {
			t.Fatal(err)
		}
		if !createTestSymlink(t, siblingFile, targetFile) {
			return
		}
		if _, _, _, err := sf.Open("report.html"); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("ScopeFile symlink swap = %v, want ErrPolicyPathDenied", err)
		}
	})

	t.Run("in-tree symlink escapes, secret aliases, and loops", func(t *testing.T) {
		escapeLink := filepath.Join(rootDir, "public", "escape.txt")
		secretAlias := filepath.Join(rootDir, "public", "x.txt")
		validLink := filepath.Join(rootDir, "public", "ok.txt")
		dirLoop := filepath.Join(rootDir, "public", "loop")

		if !createTestSymlink(t, filepath.Join(outsideDir, "secret.txt"), escapeLink) {
			return
		}
		createTestSymlink(t, filepath.Join("..", ".env"), secretAlias)
		createTestSymlink(t, filepath.Join("..", "hello.txt"), validLink)
		createTestSymlink(t, "..", dirLoop)

		if _, _, _, err := pfs.Open("public/escape.txt"); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("external symlink Open = %v, want ErrPolicyPathDenied", err)
		}
		if _, _, _, err := pfs.Open("public/x.txt"); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("symlink-to-secret Open = %v, want ErrPolicyPathDenied", err)
		}

		// Valid in-tree regular symlink still opens cleanly.
		vf, _, closeFn, err := pfs.Open("public/ok.txt")
		if err != nil {
			t.Fatalf("valid in-tree symlink Open failed: %v", err)
		}
		vb, _ := io.ReadAll(vf)
		closeFn()
		if string(vb) != "hello" {
			t.Errorf("valid in-tree symlink body = %q, want hello", string(vb))
		}

		// ReadDir excludes escape.txt and x.txt while keeping ok.txt with its entry name.
		pubEntries, err := pfs.ReadDir("public")
		if err != nil {
			t.Fatalf("ReadDir(public) failed: %v", err)
		}
		names := map[string]bool{}
		for _, e := range pubEntries {
			names[e.Name()] = true
		}
		if names["escape.txt"] || names["x.txt"] {
			t.Errorf("ReadDir(public) leaked unsafe symlinks: %v", names)
		}
		if !names["ok.txt"] || !names["page.html"] {
			t.Errorf("ReadDir(public) missing safe entries: %v", names)
		}

		// Walk must not recurse into directory symlink loop and must skip unsafe symlinks.
		var walkList []string
		if err := pfs.Walk(".", func(relPath string, info fs.FileInfo, open func() (*os.File, error)) error {
			walkList = append(walkList, relPath)
			return nil
		}); err != nil {
			t.Fatalf("Walk with symlink loop failed: %v", err)
		}
		for _, w := range walkList {
			if strings.Contains(w, "escape.txt") || strings.Contains(w, "x.txt") || strings.Contains(w, "loop") {
				t.Errorf("Walk leaked unsafe symlink path: %q", w)
			}
		}
	})

	t.Run("post-registration root-swap symlink blocked", func(t *testing.T) {
		swapBase := t.TempDir()
		realMount := filepath.Join(swapBase, "mounted")
		attacker := filepath.Join(swapBase, "attacker")
		if err := os.MkdirAll(realMount, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(attacker, 0755); err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(realMount, "a.txt"), "legit")
		write(filepath.Join(attacker, "a.txt"), "stolen")

		fsSwap, err := NewLegacyPolicyFS(realMount, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(realMount); err != nil {
			t.Fatal(err)
		}
		if !createTestSymlink(t, attacker, realMount) {
			return
		}

		if _, _, _, err := fsSwap.Open("a.txt"); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("root-swap Open = %v, want ErrPolicyPathDenied", err)
		}
		if _, err := fsSwap.ReadDir("."); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("root-swap ReadDir = %v, want ErrPolicyPathDenied", err)
		}
	})

	t.Run("NewLegacyPolicyFS canonicalizes symlinked and relative roots", func(t *testing.T) {
		base := t.TempDir()
		realDir := filepath.Join(base, "real")
		if err := os.MkdirAll(realDir, 0755); err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(realDir, "ok.txt"), "ok")
		linkDir := filepath.Join(base, "link")
		if !createTestSymlink(t, realDir, linkDir) {
			return
		}
		legacyFS, err := NewLegacyPolicyFS(linkDir, false)
		if err != nil {
			t.Fatalf("NewLegacyPolicyFS(symlink) failed: %v", err)
		}
		f, _, closeFn, err := legacyFS.Open("ok.txt")
		if err != nil {
			t.Fatalf("Open via canonicalized legacyFS failed: %v", err)
		}
		closeFn()
		_ = f
	})

	t.Run("trailing dot and space secret bypass blocked", func(t *testing.T) {
		dir := t.TempDir()
		for _, sub := range []string{"sub", "infra"} {
			if err := os.MkdirAll(filepath.Join(dir, sub), 0755); err != nil {
				t.Fatal(err)
			}
		}
		write(filepath.Join(dir, "credentials.json"), `{"secret":true}`)
		write(filepath.Join(dir, "sub", "app.pem"), "PEM")
		write(filepath.Join(dir, "sub", "tls.key"), "KEY")
		write(filepath.Join(dir, "id_rsa"), "RSA")
		write(filepath.Join(dir, "id_ed25519"), "ED25519")
		write(filepath.Join(dir, "infra", "prod.tfstate"), "{}")

		localFS, err := NewLegacyPolicyFS(dir, false)
		if err != nil {
			t.Fatalf("NewLegacyPolicyFS failed: %v", err)
		}

		for _, reqPath := range []string{
			"credentials.json.",
			"credentials.json ",
			"sub/app.pem.",
			"sub/tls.key ",
			"id_rsa ",
			"id_ed25519 ",
			"infra/prod.tfstate ",
		} {
			if _, _, _, err := localFS.Open(reqPath); !errors.Is(err, ErrInvalidRequestPath) {
				t.Errorf("Open(%q) = %v, want ErrInvalidRequestPath", reqPath, err)
			}
			if _, err := localFS.Stat(reqPath); !errors.Is(err, ErrInvalidRequestPath) {
				t.Errorf("Stat(%q) = %v, want ErrInvalidRequestPath", reqPath, err)
			}
		}
	})

	t.Run("windows 8.3 short-name alias denial", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("Windows-only NTFS 8.3 short-name regression test")
		}

		dir := t.TempDir()
		for _, sub := range []string{
			filepath.Join("sub", ".git"),
			"infra",
		} {
			if err := os.MkdirAll(filepath.Join(dir, sub), 0755); err != nil {
				t.Fatal(err)
			}
		}
		write(filepath.Join(dir, ".env"), "SECRET=1")
		write(filepath.Join(dir, "credentials.json"), `{"secret":true}`)
		write(filepath.Join(dir, "sub", ".git", "config"), "[core]")
		write(filepath.Join(dir, "id_ed25519"), "ED25519")
		write(filepath.Join(dir, "infra", "terraform.tfstate"), "{}")
		write(filepath.Join(dir, "longpublicfile.txt"), "public-ok")

		helperBat := filepath.Join(t.TempDir(), "short.cmd")
		write(helperBat, "@for %%I in (\"%TARGET_PATH%\") do @echo %%~snxI\r\n")
		shortBaseName := func(fullPath string) string {
			t.Helper()
			cmd := exec.Command("cmd", "/c", helperBat)
			cmd.Env = append(os.Environ(), "TARGET_PATH="+fullPath)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("query 8.3 short name for %q failed: %v (%s)", fullPath, err, string(out))
			}
			return strings.TrimSpace(string(out))
		}

		envShort := shortBaseName(filepath.Join(dir, ".env"))
		credShort := shortBaseName(filepath.Join(dir, "credentials.json"))
		gitShort := shortBaseName(filepath.Join(dir, "sub", ".git"))
		keyShort := shortBaseName(filepath.Join(dir, "id_ed25519"))
		tfShort := shortBaseName(filepath.Join(dir, "infra", "terraform.tfstate"))
		pubShort := shortBaseName(filepath.Join(dir, "longpublicfile.txt"))

		if envShort == "" || strings.EqualFold(envShort, ".env") {
			t.Skipf("NTFS 8.3 short names are disabled on test volume (%s)", dir)
		}
		for _, tc := range []struct {
			longName  string
			shortName string
		}{
			{".env", envShort},
			{"credentials.json", credShort},
			{".git", gitShort},
			{"id_ed25519", keyShort},
			{"terraform.tfstate", tfShort},
			{"longpublicfile.txt", pubShort},
		} {
			if !strings.Contains(tc.shortName, "~") || strings.EqualFold(tc.shortName, tc.longName) {
				t.Fatalf("expected valid 8.3 short name for %q, got %q", tc.longName, tc.shortName)
			}
		}

		localFS, err := NewLegacyPolicyFS(dir, false)
		if err != nil {
			t.Fatalf("NewLegacyPolicyFS failed: %v", err)
		}

		deniedAliases := []string{
			envShort,
			credShort,
			"sub/" + gitShort,
			"sub/" + gitShort + "/config",
			keyShort,
			"infra/" + tfShort,
		}
		for _, alias := range deniedAliases {
			if _, _, _, err := localFS.Open(alias); !errors.Is(err, ErrPolicyPathDenied) {
				t.Errorf("Open(%q) = %v, want ErrPolicyPathDenied", alias, err)
			}
			if _, err := localFS.Stat(alias); !errors.Is(err, ErrPolicyPathDenied) {
				t.Errorf("Stat(%q) = %v, want ErrPolicyPathDenied", alias, err)
			}
		}
		if _, err := localFS.ReadDir("sub/" + gitShort); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("ReadDir(%q) = %v, want ErrPolicyPathDenied", "sub/"+gitShort, err)
		}
		if err := localFS.Walk("sub/"+gitShort, func(string, fs.FileInfo, func() (*os.File, error)) error { return nil }); !errors.Is(err, ErrPolicyPathDenied) {
			t.Errorf("Walk(%q) = %v, want ErrPolicyPathDenied", "sub/"+gitShort, err)
		}

		// Regular non-secret file remains accessible via its 8.3 alias.
		f, _, closeFn, err := localFS.Open(pubShort)
		if err != nil {
			t.Fatalf("Open(%q) for public file failed: %v", pubShort, err)
		}
		body, readErr := io.ReadAll(f)
		closeFn()
		if readErr != nil || string(body) != "public-ok" {
			t.Errorf("Open(%q) body = %q (err=%v), want public-ok", pubShort, string(body), readErr)
		}

		// With AllowDotfiles=true, 8.3 alias to .env is permitted.
		dotFS, err := NewLegacyPolicyFS(dir, true)
		if err != nil {
			t.Fatalf("NewLegacyPolicyFS(allowDotfiles=true) failed: %v", err)
		}
		ef, _, eClose, err := dotFS.Open(envShort)
		if err != nil {
			t.Fatalf("Open(%q) with AllowDotfiles=true failed: %v", envShort, err)
		}
		ebody, ereadErr := io.ReadAll(ef)
		eClose()
		if ereadErr != nil || string(ebody) != "SECRET=1" {
			t.Errorf("Open(%q) with AllowDotfiles=true body = %q (err=%v), want SECRET=1", envShort, string(ebody), ereadErr)
		}
	})
}

func TestHTTPGates(t *testing.T) {
	t.Parallel()

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	t.Run("HostGateMiddleware", func(t *testing.T) {
		h := HostGateMiddleware(9012, []string{"dev.local.", "app.test:8443"}, okHandler)
		cases := []struct {
			host string
			want int
		}{
			{"localhost:9012", http.StatusOK},
			{"LOCALHOST:9012", http.StatusOK},
			{"127.0.0.1:9012", http.StatusOK},
			{"[::1]:9012", http.StatusOK},
			{"dev.local", http.StatusOK},
			{"DEV.LOCAL:9012", http.StatusOK},
			{"dev.local.:7777", http.StatusOK},
			{"app.test:8443", http.StatusOK},
			{"app.test:9012", http.StatusMisdirectedRequest},
			{"app.test", http.StatusMisdirectedRequest},
			{"localhost", http.StatusMisdirectedRequest},
			{"localhost:9999", http.StatusMisdirectedRequest},
			{"evil.com:9012", http.StatusMisdirectedRequest},
			{"::1", http.StatusMisdirectedRequest},
			{"evil@localhost:9012", http.StatusMisdirectedRequest},
			{"localhost:9012 ", http.StatusMisdirectedRequest},
			{"", http.StatusMisdirectedRequest},
		}
		for _, tc := range cases {
			req := httptest.NewRequest(http.MethodGet, "http://example.invalid/", nil)
			req.Host = tc.host
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Errorf("Host %q: got %d, want %d", tc.host, rec.Code, tc.want)
			}
		}

		// Omitted port allowed strictly on default port matching TLS state.
		h80 := HostGateMiddleware(80, nil, okHandler)
		req80 := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
		req80.Host = "localhost"
		rec80 := httptest.NewRecorder()
		h80.ServeHTTP(rec80, req80)
		if rec80.Code != http.StatusOK {
			t.Errorf("port 80 HTTP omitted port: got %d, want 200", rec80.Code)
		}

		h443 := HostGateMiddleware(443, nil, okHandler)
		req443NoTLS := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
		req443NoTLS.Host = "localhost"
		rec443NoTLS := httptest.NewRecorder()
		h443.ServeHTTP(rec443NoTLS, req443NoTLS)
		if rec443NoTLS.Code != http.StatusMisdirectedRequest {
			t.Errorf("port 443 without TLS: got %d, want 421", rec443NoTLS.Code)
		}
		req443TLS := httptest.NewRequest(http.MethodGet, "https://localhost/", nil)
		req443TLS.Host = "localhost"
		req443TLS.TLS = &tls.ConnectionState{}
		rec443TLS := httptest.NewRecorder()
		h443.ServeHTTP(rec443TLS, req443TLS)
		if rec443TLS.Code != http.StatusOK {
			t.Errorf("port 443 with TLS: got %d, want 200", rec443TLS.Code)
		}
	})

	t.Run("DataPlaneHeadersMiddleware", func(t *testing.T) {
		h := DataPlaneHeadersMiddleware(okHandler)
		req := httptest.NewRequest(http.MethodGet, "http://localhost:9012/", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		wantHeaders := map[string]string{
			"Cross-Origin-Resource-Policy": "same-origin",
			"X-Content-Type-Options":       "nosniff",
			"Referrer-Policy":              "no-referrer",
			"Cache-Control":                "no-store",
		}
		for k, v := range wantHeaders {
			if got := rec.Header().Get(k); got != v {
				t.Errorf("header %s = %q, want %q", k, got, v)
			}
		}
		for _, absent := range []string{"Access-Control-Allow-Origin", "X-Frame-Options", "Content-Security-Policy"} {
			if got := rec.Header().Get(absent); got != "" {
				t.Errorf("header %s should not be set, got %q", absent, got)
			}
		}
	})

	t.Run("UploadCSRFMiddleware", func(t *testing.T) {
		h := UploadCSRFMiddleware(okHandler)
		cases := []struct {
			name   string
			host   string
			sfs    string
			origin string
			useTLS bool
			want   int
		}{
			{"headerless CLI POST", "localhost:9012", "", "", false, http.StatusOK},
			{"same-origin browser POST", "localhost:9012", "same-origin", "http://localhost:9012", false, http.StatusOK},
			{"same-origin IPv6", "[::1]:9012", "same-origin", "http://[::1]:9012", false, http.StatusOK},
			{"default HTTP port match", "localhost:80", "same-origin", "http://localhost", false, http.StatusOK},
			{"default HTTPS port match", "localhost:443", "same-origin", "https://localhost", true, http.StatusOK},
			{"cross-site Sec-Fetch-Site", "localhost:9012", "cross-site", "http://localhost:9012", false, http.StatusForbidden},
			{"same-site Sec-Fetch-Site", "localhost:9012", "same-site", "", false, http.StatusForbidden},
			{"null Origin", "localhost:9012", "", "null", false, http.StatusForbidden},
			{"mismatched Origin host", "localhost:9012", "", "http://evil.com:9012", false, http.StatusForbidden},
			{"mismatched Origin port", "localhost:9012", "", "http://localhost:9011", false, http.StatusForbidden},
			{"mismatched scheme", "localhost:9012", "", "https://localhost:9012", false, http.StatusForbidden},
			{"Origin with path", "localhost:9012", "", "http://localhost:9012/path", false, http.StatusForbidden},
			{"Origin with userinfo", "localhost:9012", "", "http://user@localhost:9012", false, http.StatusForbidden},
			{"Origin with query", "localhost:9012", "", "http://localhost:9012?x=1", false, http.StatusForbidden},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "http://localhost:9012/__upload", nil)
				req.Host = tc.host
				if tc.sfs != "" {
					req.Header.Set("Sec-Fetch-Site", tc.sfs)
				}
				if tc.origin != "" {
					req.Header.Set("Origin", tc.origin)
				}
				if tc.useTLS {
					req.TLS = &tls.ConnectionState{}
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Errorf("got %d, want %d", rec.Code, tc.want)
				}
			})
		}
	})

	t.Run("BasicAuthMiddleware", func(t *testing.T) {
		creds, err := ParseBasicAuth("admin:secret123")
		if err != nil {
			t.Fatalf("ParseBasicAuth failed: %v", err)
		}
		if _, err := ParseBasicAuth("ab:secret"); err == nil {
			t.Error("expected error for short username")
		}
		h := BasicAuthMiddleware(okHandler, creds)

		reqNoAuth := httptest.NewRequest(http.MethodGet, "http://localhost:9012/", nil)
		recNoAuth := httptest.NewRecorder()
		h.ServeHTTP(recNoAuth, reqNoAuth)
		if recNoAuth.Code != http.StatusUnauthorized {
			t.Errorf("missing auth: got %d, want 401", recNoAuth.Code)
		}

		reqOK := httptest.NewRequest(http.MethodGet, "http://localhost:9012/", nil)
		reqOK.SetBasicAuth("admin", "secret123")
		recOK := httptest.NewRecorder()
		h.ServeHTTP(recOK, reqOK)
		if recOK.Code != http.StatusOK {
			t.Errorf("valid auth: got %d, want 200", recOK.Code)
		}
	})
}
