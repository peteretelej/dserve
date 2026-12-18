package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/peteretelej/dserve/v4/internal/daemon"
	"github.com/peteretelej/dserve/v4/internal/mount"
	"github.com/peteretelej/dserve/v4/internal/security"
)

func runCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := Run(args, "test-v4", nil, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func reserveFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startIsolatedDaemon(t *testing.T, stateDir string, port int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- daemon.RunServer(ctx, daemon.ServerOptions{
			StateDir:    stateDir,
			Version:     "test-v4",
			FlagPort:    port,
			FlagPortSet: true,
		})
	}()

	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("daemon RunServer exited with error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("timed out waiting for test daemon shutdown")
		}
	})

	client := daemon.NewClient()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, err := client.Probe(context.Background(), stateDir); err == nil {
			return
		}
		select {
		case err := <-errCh:
			t.Fatalf("daemon exited prematurely before ready: %v", err)
		default:
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("test daemon did not become ready within 3s")
}

func TestHelpAndSubcommandDispatch(t *testing.T) {
	for _, helpArg := range []string{"-h", "-help", "--help", "help"} {
		t.Run("help_"+helpArg, func(t *testing.T) {
			code, stdout, stderr := runCLI(helpArg)
			if code != 0 {
				t.Fatalf("Run(%q) exit=%d, want 0 (stderr=%q)", helpArg, code, stderr)
			}
			for _, want := range []string{"up", "ls", "down", "reload", "daemon", "version", "-dir", "-port", "9011"} {
				if !strings.Contains(stdout, want) {
					t.Errorf("help output missing %q:\n%s", want, stdout)
				}
			}
		})
	}

	t.Run("unknown subcommand exits 2 instead of starting port 9011", func(t *testing.T) {
		code, stdout, stderr := runCLI("bogus")
		if code != 2 {
			t.Fatalf("exit=%d, want 2 (stdout=%q stderr=%q)", code, stdout, stderr)
		}
		if !strings.Contains(stderr, "[INVALID_ARGS]") || !strings.Contains(stderr, `unknown subcommand "bogus"`) {
			t.Errorf("unexpected stderr: %q", stderr)
		}
		if stdout != "" {
			t.Errorf("expected empty stdout, got %q", stdout)
		}
	})

	t.Run("legacy trailing positional arg exits 2", func(t *testing.T) {
		code, _, stderr := runCLI("-port", "9011", "stray-arg")
		if code != 2 {
			t.Fatalf("exit=%d, want 2 (stderr=%q)", code, stderr)
		}
		if !strings.Contains(stderr, "[INVALID_ARGS]") {
			t.Errorf("expected [INVALID_ARGS] in stderr, got %q", stderr)
		}
	})

	invalidArgCases := [][]string{
		{"up", "./a", "./b"},
		{"up", "--json", "-q"},
		{"up", "./dir", "--name"},
		{"ls", "extra"},
		{"ls", "--json", "-q"},
		{"down"},
		{"down", "--all", "target"},
		{"down", "a", "b"},
		{"reload"},
		{"reload", "--all", "target"},
		{"reload", "a", "b"},
		{"version", "extra"},
		{"daemon"},
		{"daemon", "bogus"},
		{"daemon", "status", "extra"},
		{"daemon", "stop", "extra"},
		{"daemon", "start", "extra"},
		{"daemon", "restart", "extra"},
		{"daemon", "logs", "extra"},
		{"daemon", "logs", "-n", "0"},
		{"daemon", "logs", "-n", "-5"},
	}

	for _, args := range invalidArgCases {
		t.Run("invalid_"+strings.Join(args, "_"), func(t *testing.T) {
			code, _, stderr := runCLI(args...)
			if code != 2 {
				t.Fatalf("Run(%v) exit=%d, want 2 (stderr=%q)", args, code, stderr)
			}
			if !strings.Contains(stderr, "[INVALID_ARGS]") {
				t.Errorf("Run(%v) expected [INVALID_ARGS] in stderr, got %q", args, stderr)
			}
		})
	}

	subHelpCases := [][]string{
		{"up", "--help"},
		{"ls", "-h"},
		{"down", "--help"},
		{"reload", "--help"},
		{"daemon", "--help"},
		{"daemon", "start", "--help"},
		{"daemon", "stop", "--help"},
		{"daemon", "status", "--help"},
		{"daemon", "restart", "--help"},
		{"daemon", "logs", "--help"},
		{"version", "--help"},
	}
	for _, args := range subHelpCases {
		t.Run("subhelp_"+strings.Join(args, "_"), func(t *testing.T) {
			code, stdout, stderr := runCLI(args...)
			if code != 0 {
				t.Fatalf("Run(%v) exit=%d, want 0 (stderr=%q)", args, code, stderr)
			}
			if !strings.Contains(stdout, "Usage:") {
				t.Errorf("Run(%v) expected Usage in stdout, got %q", args, stdout)
			}
		})
	}
}

func TestVersionAndOutputFormatSelection(t *testing.T) {
	t.Run("default non-TTY buffer emits text, never auto-switches to JSON", func(t *testing.T) {
		t.Setenv("DSERVE_OUTPUT", "")
		code, stdout, stderr := runCLI("version")
		if code != 0 {
			t.Fatalf("exit=%d, stderr=%q", code, stderr)
		}
		if strings.HasPrefix(strings.TrimSpace(stdout), "{") {
			t.Fatalf("expected human text on non-TTY buffer, got JSON: %q", stdout)
		}
		if !strings.Contains(stdout, "dserve test-v4") {
			t.Errorf("unexpected text version output: %q", stdout)
		}
	})

	t.Run("explicit --json emits JSON", func(t *testing.T) {
		t.Setenv("DSERVE_OUTPUT", "")
		code, stdout, stderr := runCLI("version", "--json")
		if code != 0 {
			t.Fatalf("exit=%d, stderr=%q", code, stderr)
		}
		var out versionOutput
		if err := json.Unmarshal([]byte(stdout), &out); err != nil {
			t.Fatalf("invalid JSON %q: %v", stdout, err)
		}
		if out.Version != "test-v4" || out.OS != runtime.GOOS || out.Arch != runtime.GOARCH {
			t.Errorf("unexpected version JSON: %+v", out)
		}
	})

	t.Run("DSERVE_OUTPUT=json switches output to JSON", func(t *testing.T) {
		t.Setenv("DSERVE_OUTPUT", "json")
		code, stdout, stderr := runCLI("version")
		if code != 0 {
			t.Fatalf("exit=%d, stderr=%q", code, stderr)
		}
		var out versionOutput
		if err := json.Unmarshal([]byte(stdout), &out); err != nil {
			t.Fatalf("expected JSON when DSERVE_OUTPUT=json, got %q: %v", stdout, err)
		}
		if out.Version != "test-v4" {
			t.Errorf("got version %q, want test-v4", out.Version)
		}
	})
}

func TestReadOnlyCommandsNeverSpawnDaemon(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("DSERVE_HOME", stateDir)
	t.Setenv("DSERVE_OUTPUT", "")

	t.Run("ls text when stopped", func(t *testing.T) {
		code, stdout, stderr := runCLI("ls")
		if code != 0 || stderr != "" {
			t.Fatalf("exit=%d stderr=%q", code, stderr)
		}
		if strings.TrimSpace(stdout) != "No active serves." {
			t.Errorf("got %q, want 'No active serves.'", stdout)
		}
	})

	t.Run("ls json when stopped returns empty array", func(t *testing.T) {
		code, stdout, stderr := runCLI("ls", "--json")
		if code != 0 || stderr != "" {
			t.Fatalf("exit=%d stderr=%q", code, stderr)
		}
		var mounts []mount.MountRecord
		if err := json.Unmarshal([]byte(stdout), &mounts); err != nil {
			t.Fatalf("expected JSON array, got %q: %v", stdout, err)
		}
		if len(mounts) != 0 {
			t.Errorf("expected empty array, got %d items", len(mounts))
		}
	})

	t.Run("down forgiving when stopped", func(t *testing.T) {
		code, stdout, stderr := runCLI("down", "nonexistent", "--json")
		if code != 0 || stderr != "" {
			t.Fatalf("exit=%d stderr=%q", code, stderr)
		}
		var resp daemon.StopResponse
		if err := json.Unmarshal([]byte(stdout), &resp); err != nil {
			t.Fatalf("invalid JSON %q: %v", stdout, err)
		}
		if resp.Stopped || len(resp.Removed) != 0 {
			t.Errorf("unexpected stop response: %+v", resp)
		}
	})

	t.Run("reload forgiving when stopped", func(t *testing.T) {
		code, stdout, stderr := runCLI("reload", "--all")
		if code != 0 || stderr != "" {
			t.Fatalf("exit=%d stderr=%q", code, stderr)
		}
		if strings.TrimSpace(stdout) != "clients_notified: 0" {
			t.Errorf("got %q, want 'clients_notified: 0'", stdout)
		}

		code, stdout, stderr = runCLI("reload", "anything", "--json")
		if code != 0 || stderr != "" {
			t.Fatalf("exit=%d stderr=%q", code, stderr)
		}
		var resp daemon.ReloadResponse
		if err := json.Unmarshal([]byte(stdout), &resp); err != nil {
			t.Fatalf("invalid JSON %q: %v", stdout, err)
		}
		if resp.ClientsNotified != 0 || resp.Matched != 0 {
			t.Errorf("unexpected reload response: %+v", resp)
		}
	})

	t.Run("daemon status and stop and logs when stopped", func(t *testing.T) {
		code, stdout, stderr := runCLI("daemon", "status", "--json")
		if code != 0 || stderr != "" {
			t.Fatalf("exit=%d stderr=%q", code, stderr)
		}
		var st daemonStatusOutput
		if err := json.Unmarshal([]byte(stdout), &st); err != nil {
			t.Fatalf("invalid JSON %q: %v", stdout, err)
		}
		if st.Running {
			t.Error("expected running=false")
		}

		code, stdout, stderr = runCLI("daemon", "stop", "--json")
		if code != 0 || stderr != "" {
			t.Fatalf("exit=%d stderr=%q", code, stderr)
		}
		var stopOut daemonStopOutput
		if err := json.Unmarshal([]byte(stdout), &stopOut); err != nil {
			t.Fatalf("invalid JSON %q: %v", stdout, err)
		}
		if stopOut.Stopped || stopOut.Running {
			t.Errorf("unexpected daemon stop output: %+v", stopOut)
		}

		code, stdout, stderr = runCLI("daemon", "logs")
		if code != 0 || stderr != "" {
			t.Fatalf("exit=%d stderr=%q", code, stderr)
		}
		if strings.TrimSpace(stdout) != "No daemon log yet." {
			t.Errorf("got %q, want 'No daemon log yet.'", stdout)
		}
	})

	if _, err := os.Stat(filepath.Join(stateDir, "daemon.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only commands must not spawn daemon, but daemon.json stat err=%v", err)
	}
}

func TestDaemonLogsTail(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("DSERVE_HOME", stateDir)

	var lines []string
	for i := 1; i <= 10; i++ {
		lines = append(lines, fmt.Sprintf("line-%02d", i))
	}
	if err := os.WriteFile(filepath.Join(stateDir, "daemon.log"), []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runCLI("daemon", "logs", "-n", "3")
	if code != 0 || stderr != "" {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
	want := "line-08\nline-09\nline-10\n"
	if stdout != want {
		t.Errorf("got %q, want %q", stdout, want)
	}
}

func TestCLIEndToEndLifecycleAndExitCodes(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("DSERVE_HOME", stateDir)
	t.Setenv("DSERVE_OUTPUT", "")

	workDir := t.TempDir()
	siteDir := filepath.Join(workDir, "dist")
	otherDir := filepath.Join(workDir, "docs")
	if err := os.MkdirAll(siteDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(otherDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("<h1>Dist</h1>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherDir, "readme.md"), []byte("# Docs"), 0644); err != nil {
		t.Fatal(err)
	}

	// Restrict allow_roots to workDir so we can also exercise POLICY_DENIED (exit 4) deterministically.
	deniedDir := t.TempDir()
	cfgBytes, err := json.Marshal(daemon.FileConfig{
		SchemaVersion: 1,
		AllowRoots:    []string{workDir},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), cfgBytes, 0600); err != nil {
		t.Fatal(err)
	}

	port := reserveFreePort(t)
	startIsolatedDaemon(t, stateDir, port)

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// 1. up default text output includes url, nolive_url, mount_id, scope
	code, stdout, stderr := runCLI("up", "./docs")
	if code != 0 {
		t.Fatalf("up text failed exit=%d stderr=%q", code, stderr)
	}
	for _, want := range []string{"http://localhost:", "nolive_url:", "mount_id:", "scope: dir"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("up text output missing %q:\n%s", want, stdout)
		}
	}
	// Stop ./docs before continuing with the main lifecycle assertions.
	code, _, stderr = runCLI("down", "./docs")
	if code != 0 {
		t.Fatalf("down ./docs failed exit=%d stderr=%q", code, stderr)
	}

	// 2. up with flags AFTER positional path (and relative path resolution against cwd)
	code, stdout, stderr = runCLI("up", "./dist", "--name", "mysite", "--json")
	if code != 0 {
		t.Fatalf("up failed exit=%d stderr=%q", code, stderr)
	}
	var upRes mount.ServeResult
	if err := json.Unmarshal([]byte(stdout), &upRes); err != nil {
		t.Fatalf("up invalid JSON %q: %v", stdout, err)
	}
	if upRes.MountID == "" || !strings.Contains(upRes.URL, fmt.Sprintf(":%d/m/%s/", port, upRes.MountID)) {
		t.Errorf("unexpected up result: %+v", upRes)
	}
	if !upRes.Live {
		t.Errorf("expected default live=true on create")
	}

	// Verify served HTTP response works end-to-end.
	httpResp, err := http.Get(upRes.URL)
	if err != nil {
		t.Fatalf("GET %s failed: %v", upRes.URL, err)
	}
	body, _ := io.ReadAll(httpResp.Body)
	_ = httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK || !strings.Contains(string(body), "<h1>Dist</h1>") {
		t.Fatalf("unexpected served content status=%d body=%q", httpResp.StatusCode, string(body))
	}

	// 2. up with flags BEFORE positional path + tri-state --live=false, then omit --live preserves false on reuse.
	code, stdout, stderr = runCLI("up", "--live=false", "--json", "./dist")
	if code != 0 {
		t.Fatalf("up --live=false failed exit=%d stderr=%q", code, stderr)
	}
	var reuseRes mount.ServeResult
	if err := json.Unmarshal([]byte(stdout), &reuseRes); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if !reuseRes.Reused || reuseRes.Live {
		t.Errorf("expected reused=true live=false, got %+v", reuseRes)
	}

	// Omitting --live preserves existing live=false on reuse; -q prints bare URL only.
	code, stdout, stderr = runCLI("up", "-q", "./dist")
	if code != 0 {
		t.Fatalf("up -q failed exit=%d stderr=%q", code, stderr)
	}
	if strings.TrimSpace(stdout) != upRes.URL {
		t.Errorf("up -q got %q, want %q", strings.TrimSpace(stdout), upRes.URL)
	}

	// 3. ls --json and -q
	code, stdout, stderr = runCLI("ls", "--json")
	if code != 0 {
		t.Fatalf("ls --json failed exit=%d stderr=%q", code, stderr)
	}
	var listed []mount.MountRecord
	if err := json.Unmarshal([]byte(stdout), &listed); err != nil {
		t.Fatalf("ls invalid JSON: %v", err)
	}
	if len(listed) != 1 || listed[0].ID != upRes.MountID || listed[0].Name != "mysite" || listed[0].Live {
		t.Errorf("unexpected ls result: %+v", listed)
	}

	code, stdout, stderr = runCLI("list", "-q")
	if code != 0 || strings.TrimSpace(stdout) != upRes.URL {
		t.Fatalf("list -q exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// 4. Exit code 2: --spa with --isolated=false contradiction
	code, _, stderr = runCLI("up", "./docs", "--spa", "--isolated=false")
	if code != 2 || !strings.Contains(stderr, "[INVALID_ARGS]") {
		t.Errorf("expected exit 2 INVALID_ARGS for --spa --isolated=false, got exit=%d stderr=%q", code, stderr)
	}

	// 5. Exit code 3: NOT_FOUND on missing path and missing reload target
	code, _, stderr = runCLI("up", "./does-not-exist")
	if code != 3 || !strings.Contains(stderr, "[NOT_FOUND]") {
		t.Errorf("expected exit 3 NOT_FOUND for missing dir, got exit=%d stderr=%q", code, stderr)
	}
	code, _, stderr = runCLI("reload", "no-such-mount")
	if code != 3 || !strings.Contains(stderr, "[NOT_FOUND]") {
		t.Errorf("expected exit 3 NOT_FOUND for reload miss, got exit=%d stderr=%q", code, stderr)
	}

	// 6. Exit code 4: POLICY_DENIED for path outside allow_roots
	code, _, stderr = runCLI("up", deniedDir)
	if code != 4 || !strings.Contains(stderr, "[POLICY_DENIED]") {
		t.Errorf("expected exit 4 POLICY_DENIED, got exit=%d stderr=%q", code, stderr)
	}

	// 7. Exit code 5: NAME_CONFLICT when reusing an existing name on a different path
	code, _, stderr = runCLI("up", "./docs", "--name", "mysite")
	if code != 5 || !strings.Contains(stderr, "[NAME_CONFLICT]") {
		t.Errorf("expected exit 5 NAME_CONFLICT, got exit=%d stderr=%q", code, stderr)
	}

	// 8. Exit code 5: AMBIGUOUS_TARGET when same directory has both shared and isolated mounts
	code, stdout, stderr = runCLI("up", "./dist", "--isolated", "--json")
	if code != 0 {
		t.Fatalf("up --isolated failed exit=%d stderr=%q", code, stderr)
	}
	var isoRes mount.ServeResult
	if err := json.Unmarshal([]byte(stdout), &isoRes); err != nil {
		t.Fatalf("invalid isolated JSON: %v", err)
	}
	code, _, stderr = runCLI("down", "./dist")
	if code != 5 || !strings.Contains(stderr, "[AMBIGUOUS_TARGET]") {
		t.Errorf("expected exit 5 AMBIGUOUS_TARGET, got exit=%d stderr=%q", code, stderr)
	}

	// Stop the isolated mount by URL verbatim.
	code, stdout, stderr = runCLI("down", isoRes.URL, "--json")
	if code != 0 {
		t.Fatalf("down by URL failed exit=%d stderr=%q", code, stderr)
	}
	var stopIso daemon.StopResponse
	if err := json.Unmarshal([]byte(stdout), &stopIso); err != nil || !stopIso.Stopped || len(stopIso.Removed) != 1 {
		t.Fatalf("unexpected stopIso: %q (%v)", stdout, err)
	}

	// 9. Reload by bare directory name falls back to filepath.Abs when not a name/ID.
	code, stdout, stderr = runCLI("reload", "dist", "--json")
	if code != 0 {
		t.Fatalf("reload by bare dir name failed exit=%d stderr=%q", code, stderr)
	}
	var relResp daemon.ReloadResponse
	if err := json.Unmarshal([]byte(stdout), &relResp); err != nil || relResp.Matched != 1 {
		t.Fatalf("unexpected reload response: %q (%v)", stdout, err)
	}

	// 10. Explicit relative path ./ephemeral resolves against cwd even AFTER directory is deleted from disk!
	ephDir := filepath.Join(workDir, "ephemeral")
	if err := os.MkdirAll(ephDir, 0755); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runCLI("up", "./ephemeral", "-q")
	if code != 0 {
		t.Fatalf("up ./ephemeral failed exit=%d stderr=%q", code, stderr)
	}
	if err := os.RemoveAll(ephDir); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCLI("down", "./ephemeral", "--json")
	if code != 0 {
		t.Fatalf("down deleted ./ephemeral failed exit=%d stderr=%q", code, stderr)
	}
	var stopEph daemon.StopResponse
	if err := json.Unmarshal([]byte(stdout), &stopEph); err != nil || !stopEph.Stopped || len(stopEph.Removed) != 1 {
		t.Fatalf("expected deleted relative path to still stop mount: %q (%v)", stdout, err)
	}

	// 11. Exit code 5: daemon start --port mismatch against running daemon
	otherPort := reserveFreePort(t)
	if otherPort == port {
		otherPort = reserveFreePort(t)
	}
	code, _, stderr = runCLI("daemon", "start", "--port", strconv.Itoa(otherPort))
	if code != 5 || !strings.Contains(stderr, "[PORT_IN_USE]") {
		t.Errorf("expected exit 5 PORT_IN_USE on port mismatch, got exit=%d stderr=%q", code, stderr)
	}

	// 12. daemon status reports running state
	code, stdout, stderr = runCLI("daemon", "status", "--json")
	if code != 0 {
		t.Fatalf("daemon status failed exit=%d stderr=%q", code, stderr)
	}
	var st daemonStatusOutput
	if err := json.Unmarshal([]byte(stdout), &st); err != nil || !st.Running || st.MountCount != 1 {
		t.Fatalf("unexpected daemon status: %q (%v)", stdout, err)
	}

	// 13. down --all removes remaining mounts
	code, stdout, stderr = runCLI("down", "--all", "--json")
	if code != 0 {
		t.Fatalf("down --all failed exit=%d stderr=%q", code, stderr)
	}
	var stopAll daemon.StopResponse
	if err := json.Unmarshal([]byte(stdout), &stopAll); err != nil || !stopAll.Stopped || len(stopAll.Removed) != 1 {
		t.Fatalf("unexpected down --all: %q (%v)", stdout, err)
	}
}

func TestCompiledBinaryDaemonLifecycleAndPortPinning(t *testing.T) {
	stateDir := t.TempDir()
	siteDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(siteDir, "hello.txt"), []byte("hello-binary"), 0644); err != nil {
		t.Fatal(err)
	}

	binName := "dserve"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build test binary: %v\n%s", err, string(out))
	}

	runBin := func(args ...string) (int, string, string) {
		cmd := exec.Command(binPath, args...)
		cmd.Env = append(os.Environ(), "DSERVE_HOME="+stateDir, "DSERVE_OUTPUT=")
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("exec %v failed: %v", args, err)
			}
		}
		return code, outBuf.String(), errBuf.String()
	}

	// Always stop any daemon started in stateDir during cleanup.
	t.Cleanup(func() {
		_, _, _ = runBin("daemon", "stop")
	})

	// Test pinned-port collision fails fast with exit 5 before spawning.
	blocker, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	blockedPort := blocker.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { _ = blocker.Close() })

	code, _, stderr := runBin("daemon", "start", "--port", strconv.Itoa(blockedPort))
	if code != 5 || !strings.Contains(stderr, "[PORT_IN_USE]") {
		t.Fatalf("expected exit 5 PORT_IN_USE for occupied pinned port, got exit=%d stderr=%q", code, stderr)
	}

	// Start daemon on a free pinned port. If running inside a restricted Windows Job Object
	// that denies CREATE_BREAKAWAY_FROM_JOB, assert the actionable DAEMON_UNAVAILABLE error
	// and fall back to starting the compiled binary's foreground daemon directly so the full
	// compiled-binary lifecycle is always verified without skipping.
	port1 := reserveFreePort(t)
	code, stdout, stderr := runBin("daemon", "start", "--port", strconv.Itoa(port1), "--json")
	detached := false
	if code == 0 {
		detached = true
		var st1 daemonStatusOutput
		if err := json.Unmarshal([]byte(stdout), &st1); err != nil || !st1.Running {
			t.Fatalf("unexpected daemon start output: %q (%v)", stdout, err)
		}
	} else {
		if !strings.Contains(stderr, "[DAEMON_UNAVAILABLE]") || !strings.Contains(stderr, "dserve daemon start") {
			t.Fatalf("daemon start failed exit=%d stderr=%q", code, stderr)
		}
		if code != 1 {
			t.Fatalf("expected exit 1 on breakaway denied, got %d (stderr=%q)", code, stderr)
		}

		fgCmd := exec.Command(binPath, "daemon", "start", "--foreground", "--port", strconv.Itoa(port1))
		fgCmd.Env = append(os.Environ(), "DSERVE_HOME="+stateDir, "DSERVE_OUTPUT=")
		if err := fgCmd.Start(); err != nil {
			t.Fatalf("start compiled foreground daemon: %v", err)
		}
		fgDone := make(chan error, 1)
		go func() { fgDone <- fgCmd.Wait() }()
		t.Cleanup(func() {
			_, _, _ = runBin("daemon", "stop")
			select {
			case <-fgDone:
			case <-time.After(5 * time.Second):
				_ = fgCmd.Process.Kill()
				<-fgDone
			}
		})

		deadline := time.Now().Add(3 * time.Second)
		ready := false
		for time.Now().Before(deadline) {
			sCode, sOut, _ := runBin("daemon", "status", "--json")
			var st daemonStatusOutput
			if sCode == 0 && json.Unmarshal([]byte(sOut), &st) == nil && st.Running {
				ready = true
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !ready {
			t.Fatal("compiled foreground daemon did not become ready within 3s")
		}
	}

	// Verify a second foreground daemon fails cleanly when daemon.lock is already held.
	code, _, stderr = runBin("daemon", "start", "--foreground", "--port", strconv.Itoa(port1))
	if code != 1 || !strings.Contains(stderr, "[DAEMON_UNAVAILABLE]") {
		t.Errorf("expected exit 1 DAEMON_UNAVAILABLE when lock held, got exit=%d stderr=%q", code, stderr)
	}

	// Serve via real compiled binary, list, reload, and stop cleanly.
	code, stdout, stderr = runBin("up", siteDir, "-q")
	if code != 0 {
		t.Fatalf("up failed exit=%d stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, fmt.Sprintf(":%d/m/", port1)) {
		t.Errorf("expected URL on port %d, got %q", port1, stdout)
	}

	if detached {
		port2 := reserveFreePort(t)
		code, stdout, stderr = runBin("daemon", "restart", "--port", strconv.Itoa(port2), "--json")
		if code != 0 {
			t.Fatalf("daemon restart failed exit=%d stderr=%q", code, stderr)
		}
		var st2 daemonStatusOutput
		if err := json.Unmarshal([]byte(stdout), &st2); err != nil || !st2.Running || st2.MountCount != 1 {
			t.Fatalf("unexpected daemon restart status: %q (%v)", stdout, err)
		}
		if !strings.Contains(st2.DataURL, fmt.Sprintf(":%d", port2)) {
			t.Errorf("expected restarted data_url on port %d, got %q", port2, st2.DataURL)
		}
	}

	code, stdout, stderr = runBin("daemon", "stop", "--json")
	if code != 0 {
		logBytes, _ := os.ReadFile(filepath.Join(stateDir, "daemon.log"))
		stateBytes, stateErr := os.ReadFile(filepath.Join(stateDir, "daemon.json"))
		t.Fatalf("daemon stop failed exit=%d stderr=%q\ndaemon.log:\n%s\ndaemon.json (err=%v):\n%s", code, stderr, string(logBytes), stateErr, string(stateBytes))
	}
	var stopOut daemonStopOutput
	if err := json.Unmarshal([]byte(stdout), &stopOut); err != nil || !stopOut.Stopped || stopOut.Running {
		t.Fatalf("unexpected daemon stop output: %q (%v)", stdout, err)
	}

	// Verify daemon status now reports stopped.
	code, stdout, stderr = runBin("daemon", "status", "--json")
	if code != 0 {
		t.Fatalf("daemon status failed exit=%d stderr=%q", code, stderr)
	}
	var st3 daemonStatusOutput
	if err := json.Unmarshal([]byte(stdout), &st3); err != nil || st3.Running {
		t.Fatalf("expected stopped after daemon stop, got %q (%v)", stdout, err)
	}
}

func TestUpPreStatPathValidationDoesNotSpawnDaemon(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("DSERVE_HOME", stateDir)
	t.Setenv("DSERVE_OUTPUT", "")

	cases := []struct {
		name string
		path string
	}{
		{name: "empty_path", path: ""},
		{name: "posix_unc_path", path: "//server/share"},
		{name: "windows_unc_path", path: `\\server\share`},
		{name: "file_uri", path: "file:///tmp/demo"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCLI("up", tc.path)
			if code != 2 {
				t.Fatalf("up %q exit=%d, want 2 (stdout=%q stderr=%q)", tc.path, code, stdout, stderr)
			}
			if !strings.Contains(stderr, "[INVALID_PATH]") {
				t.Errorf("up %q expected [INVALID_PATH] in stderr, got %q", tc.path, stderr)
			}
			if stdout != "" {
				t.Errorf("up %q expected empty stdout, got %q", tc.path, stdout)
			}
		})
	}

	if _, err := os.Stat(filepath.Join(stateDir, "daemon.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid pre-stat up paths must not spawn daemon, daemon.json stat err=%v", err)
	}
}

func TestDownAndReloadBareRelativeTargetUsesCallerCWD(t *testing.T) {
	stateDir := t.TempDir()
	projectA := t.TempDir()
	projectB := t.TempDir()
	distA := filepath.Join(projectA, "dist")
	distB := filepath.Join(projectB, "dist")
	if err := os.MkdirAll(distA, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(distB, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distA, "index.html"), []byte("<h1>A</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distB, "index.html"), []byte("<h1>B</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}

	binName := "dserve"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(t.TempDir(), binName)
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build test binary: %v\n%s", err, string(out))
	}

	runBinIn := func(dir string, args ...string) (int, string, string) {
		cmd := exec.Command(binPath, args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "DSERVE_HOME="+stateDir, "DSERVE_OUTPUT=")
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				t.Fatalf("exec %v in %s failed: %v", args, dir, err)
			}
		}
		return code, outBuf.String(), errBuf.String()
	}

	// Start the daemon with CWD set to projectA so its process CWD contains a "dist" directory.
	port := reserveFreePort(t)
	fgCmd := exec.Command(binPath, "daemon", "start", "--foreground", "--port", strconv.Itoa(port))
	fgCmd.Dir = projectA
	fgCmd.Env = append(os.Environ(), "DSERVE_HOME="+stateDir, "DSERVE_OUTPUT=")
	if err := fgCmd.Start(); err != nil {
		t.Fatalf("start foreground daemon: %v", err)
	}
	fgDone := make(chan error, 1)
	go func() { fgDone <- fgCmd.Wait() }()
	t.Cleanup(func() {
		_, _, _ = runBinIn(projectA, "daemon", "stop")
		select {
		case <-fgDone:
		case <-time.After(5 * time.Second):
			_ = fgCmd.Process.Kill()
			<-fgDone
		}
	})

	deadline := time.Now().Add(3 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		sCode, sOut, _ := runBinIn(projectA, "daemon", "status", "--json")
		var st daemonStatusOutput
		if sCode == 0 && json.Unmarshal([]byte(sOut), &st) == nil && st.Running {
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		t.Fatal("foreground daemon did not become ready within 3s")
	}

	// Mount projectA/dist from projectA.
	code, stdout, stderr := runBinIn(projectA, "up", "./dist", "--json")
	if code != 0 {
		t.Fatalf("up projectA/dist failed exit=%d stderr=%q", code, stderr)
	}
	var mountA mount.ServeResult
	if err := json.Unmarshal([]byte(stdout), &mountA); err != nil {
		t.Fatalf("decode mountA: %v (%q)", err, stdout)
	}

	// Before projectB/dist is mounted, bare "dist" from projectB must NOT hit daemon-CWD projectA/dist.
	code, _, stderr = runBinIn(projectB, "reload", "dist", "--json")
	if code != 3 || !strings.Contains(stderr, "[NOT_FOUND]") {
		t.Fatalf("reload dist from projectB without mountB: exit=%d stderr=%q, want exit 3 [NOT_FOUND]", code, stderr)
	}
	code, stdout, stderr = runBinIn(projectB, "down", "dist", "--json")
	if code != 0 {
		t.Fatalf("down dist from projectB without mountB failed exit=%d stderr=%q", code, stderr)
	}
	var noStop daemon.StopResponse
	if err := json.Unmarshal([]byte(stdout), &noStop); err != nil || noStop.Stopped || len(noStop.Removed) != 0 {
		t.Fatalf("down dist from projectB unexpectedly stopped daemon-CWD mount: %q (%v)", stdout, err)
	}

	// Now mount projectB/dist from projectB and verify reload/down target projectB/dist only.
	code, stdout, stderr = runBinIn(projectB, "up", "./dist", "--json")
	if code != 0 {
		t.Fatalf("up projectB/dist failed exit=%d stderr=%q", code, stderr)
	}
	var mountB mount.ServeResult
	if err := json.Unmarshal([]byte(stdout), &mountB); err != nil {
		t.Fatalf("decode mountB: %v (%q)", err, stdout)
	}

	code, stdout, stderr = runBinIn(projectB, "reload", "dist", "--json")
	if code != 0 {
		t.Fatalf("reload dist from projectB failed exit=%d stderr=%q", code, stderr)
	}
	var relResp daemon.ReloadResponse
	if err := json.Unmarshal([]byte(stdout), &relResp); err != nil || relResp.Matched != 1 {
		t.Fatalf("unexpected reload response from projectB: %q (%v)", stdout, err)
	}

	code, stdout, stderr = runBinIn(projectB, "down", "dist", "--json")
	if code != 0 {
		t.Fatalf("down dist from projectB failed exit=%d stderr=%q", code, stderr)
	}
	var stopResp daemon.StopResponse
	if err := json.Unmarshal([]byte(stdout), &stopResp); err != nil || !stopResp.Stopped || len(stopResp.Removed) != 1 {
		t.Fatalf("unexpected down response from projectB: %q (%v)", stdout, err)
	}
	if stopResp.Removed[0].ID != mountB.MountID {
		t.Fatalf("down dist from projectB stopped %q, want projectB mount %q (projectA mount is %q)", stopResp.Removed[0].ID, mountB.MountID, mountA.MountID)
	}

	// Verify projectA/dist is still active.
	code, stdout, stderr = runBinIn(projectB, "ls", "--json")
	if code != 0 {
		t.Fatalf("ls failed exit=%d stderr=%q", code, stderr)
	}
	var remaining []mount.MountRecord
	if err := json.Unmarshal([]byte(stdout), &remaining); err != nil {
		t.Fatalf("decode ls: %v (%q)", err, stdout)
	}
	if len(remaining) != 1 || remaining[0].ID != mountA.MountID {
		t.Fatalf("expected only projectA mount %q remaining, got %+v", mountA.MountID, remaining)
	}
}

func TestConfigInvalidExitCode2(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("DSERVE_HOME", stateDir)

	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), []byte(`{"unknown_field": true}`), 0600); err != nil {
		t.Fatal(err)
	}

	code, _, stderr := runCLI("up", t.TempDir())
	if code != 2 || !strings.Contains(stderr, "[CONFIG_INVALID]") {
		t.Errorf("expected exit 2 CONFIG_INVALID, got exit=%d stderr=%q", code, stderr)
	}
}

func TestExitCodeForErrorMapping(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, 0},
		{"runtime", errors.New("boom"), 1},
		{"daemon_unavailable", security.NewError(security.CodeDaemonUnavailable, "down", ""), 1},
		{"invalid_args", security.NewError(security.CodeInvalidArgs, "bad args", ""), 2},
		{"invalid_path", security.NewError(security.CodeInvalidPath, "bad path", ""), 2},
		{"config_invalid", security.NewError(security.CodeConfigInvalid, "bad cfg", ""), 2},
		{"not_found", security.NewError(security.CodeNotFound, "missing", ""), 3},
		{"policy_denied", security.NewError(security.CodePolicyDenied, "denied", ""), 4},
		{"name_conflict", security.NewError(security.CodeNameConflict, "conflict", ""), 5},
		{"port_in_use", security.NewError(security.CodePortInUse, "busy", ""), 5},
		{"ambiguous_target", security.NewError(security.CodeAmbiguousTarget, "ambig", ""), 5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ExitCodeForError(tt.err); got != tt.want {
				t.Errorf("ExitCodeForError(%v) = %d, want %d", tt.err, got, tt.want)
			}
		})
	}
}

func TestReorderSubcommandArgs(t *testing.T) {
	t.Parallel()

	valueFlags := map[string]bool{"name": true, "entry": true}

	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "bool flag before positional",
			in:   []string{"--live", "./dist"},
			want: []string{"--live", "./dist"},
		},
		{
			name: "flags after positional",
			in:   []string{"./dist", "--name", "myserve", "--json"},
			want: []string{"--name", "myserve", "--json", "./dist"},
		},
		{
			name: "double dash preserves dash-prefixed positional",
			in:   []string{"--json", "--", "--weird-dir"},
			want: []string{"--json", "--", "--weird-dir"},
		},
		{
			name: "equals value before and after positional",
			in:   []string{"./dist", "--live=false", "--entry=docs/index.html"},
			want: []string{"--live=false", "--entry=docs/index.html", "./dist"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := reorderSubcommandArgs(tt.in, valueFlags)
			if err != nil {
				t.Fatalf("reorderSubcommandArgs(%v) unexpected error: %v", tt.in, err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("got %v, want %v", got, tt.want)
				}
			}
		})
	}
}

func TestOpenBrowserURLValidation(t *testing.T) {
	t.Parallel()

	rejected := []string{
		"",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"ftp://example.com/file",
		"http://",
		"https://",
		`http://localhost:9012/a"b`,
		`http://localhost:9012/?q="quoted"`,
		"http://localhost:9012/with space",
		"http://localhost:9012/with\ttab",
		"http://localhost:9012/with\nnewline",
		"http://localhost:9012/with\x7fdel",
	}
	for _, raw := range rejected {
		t.Run("reject_"+raw, func(t *testing.T) {
			t.Parallel()
			if err := OpenBrowser(raw); err == nil {
				t.Errorf("OpenBrowser(%q) succeeded, expected error", raw)
			}
		})
	}

	accepted := []string{
		"http://localhost:9012/m/abc123/",
		"https://127.0.0.1:9012/m/abc123/index.html?nolive=1#top",
	}
	for _, raw := range accepted {
		t.Run("accept_"+raw, func(t *testing.T) {
			t.Parallel()
			clean, err := validateBrowserURL(raw)
			if err != nil {
				t.Errorf("validateBrowserURL(%q) unexpected error: %v", raw, err)
			}
			if clean != raw {
				t.Errorf("validateBrowserURL(%q) = %q, want %q", raw, clean, raw)
			}
		})
	}
}

func TestMCPSubcommandDispatch(t *testing.T) {
	t.Parallel()

	t.Run("root_help_lists_mcp", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := Run([]string{"-help"}, "4.0.0-test", nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr.String())
		}
		help := stdout.String()
		for _, cmd := range []string{"up", "ls", "down", "reload", "daemon", "mcp", "version"} {
			if !strings.Contains(help, cmd) {
				t.Errorf("-help missing subcommand %q", cmd)
			}
		}
	})

	t.Run("mcp_help", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := Run([]string{"mcp", "--help"}, "4.0.0-test", nil, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "stdio") || !strings.Contains(stdout.String(), "dserve://serves") {
			t.Errorf("unexpected mcp --help output: %q", stdout.String())
		}
	})

	t.Run("mcp_rejects_extra_args", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := Run([]string{"mcp", "unexpected"}, "4.0.0-test", nil, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("exit code = %d, want 2", code)
		}
		if stdout.Len() != 0 {
			t.Errorf("stdout must remain empty on mcp error, got %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), security.CodeInvalidArgs) {
			t.Errorf("stderr = %q, want [%s]", stderr.String(), security.CodeInvalidArgs)
		}
	})

	t.Run("mcp_stdio_clean_jsonrpc_handshake", func(t *testing.T) {
		t.Parallel()
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		var stderr bytes.Buffer

		doneCh := make(chan int, 1)
		go func() {
			defer outW.Close()
			doneCh <- Run([]string{"mcp"}, "4.0.0-test", inR, outW, &stderr)
		}()

		initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"cli-test","version":"1.0"}}}` + "\n"
		if _, err := io.WriteString(inW, initReq); err != nil {
			t.Fatalf("write initialize request: %v", err)
		}

		reader := bufio.NewReader(outR)
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read initialize response: %v (stderr=%q)", err, stderr.String())
		}
		_ = inW.Close()
		_ = outR.Close()

		select {
		case code := <-doneCh:
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for dserve mcp to exit on stdin EOF")
		}

		out := strings.TrimSpace(line)
		if !strings.HasPrefix(out, "{") {
			t.Fatalf("stdout must contain pure JSON-RPC with zero banner bytes, got %q", out)
		}
		var resp map[string]any
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("stdout is not valid JSON-RPC: %v (raw=%q)", err, out)
		}
		if resp["jsonrpc"] != "2.0" {
			t.Errorf("unexpected jsonrpc response: %+v", resp)
		}
	})
}

func TestStartAndReapHelperProcess(t *testing.T) {
	if os.Getenv("DSERVE_TEST_REAP_HELPER") != "1" {
		return
	}
	os.Exit(0)
}

func TestStartAndReapReapsChildProcess(t *testing.T) {
	t.Parallel()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command(exe, "-test.run=^TestStartAndReapHelperProcess$")
	cmd.Env = append(os.Environ(), "DSERVE_TEST_REAP_HELPER=1")

	done, err := startAndReap(cmd)
	if err != nil {
		t.Fatalf("startAndReap failed: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for startAndReap to reap child process")
	}
	if cmd.ProcessState == nil || !cmd.ProcessState.Exited() || !cmd.ProcessState.Success() {
		t.Fatalf("child ProcessState = %v, want exited with status 0", cmd.ProcessState)
	}

	missingCmd := exec.Command(filepath.Join(t.TempDir(), "does-not-exist-launcher"))
	if badDone, badErr := startAndReap(missingCmd); badErr == nil || badDone != nil {
		t.Errorf("startAndReap(missing) = (%v, %v), want (nil, error)", badDone, badErr)
	}
}

func TestDaemonRestartInvalidPortKeepsRunningDaemonAlive(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("DSERVE_HOME", stateDir)

	port := reserveFreePort(t)
	startIsolatedDaemon(t, stateDir, port)

	beforeHealth, _, err := daemon.NewClient().Probe(context.Background(), stateDir)
	if err != nil {
		t.Fatalf("initial Probe failed: %v", err)
	}

	code, _, stderr := runCLI("daemon", "restart", "--port", "70000")
	if code == 0 {
		t.Fatalf("expected non-zero exit for invalid restart port 70000")
	}
	if !strings.Contains(stderr, security.CodeConfigInvalid) {
		t.Errorf("stderr = %q, want %s", stderr, security.CodeConfigInvalid)
	}

	// Original healthy daemon must still be running with the same instance_id.
	afterHealth, _, err := daemon.NewClient().Probe(context.Background(), stateDir)
	if err != nil {
		t.Fatalf("original daemon died after invalid restart request: %v", err)
	}
	if afterHealth.InstanceID != beforeHealth.InstanceID {
		t.Fatalf("instance_id changed from %q to %q after invalid restart", beforeHealth.InstanceID, afterHealth.InstanceID)
	}
}
