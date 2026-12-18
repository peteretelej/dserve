package daemon

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/peteretelej/dserve/v4/internal/mount"
	"github.com/peteretelej/dserve/v4/internal/security"
)

func TestMain(m *testing.M) {
	if len(os.Args) >= 3 && os.Args[1] == "daemon" && os.Args[2] == "--internal-autospawn" {
		os.Exit(runTestAutoSpawnDaemon(os.Args[3:]))
	}
	os.Exit(m.Run())
}

func runTestAutoSpawnDaemon(args []string) int {
	var flagPort int
	var flagPortSet bool
	for i := 0; i < len(args); i++ {
		if args[i] == "--port" && i+1 < len(args) {
			if p, err := strconv.Atoi(args[i+1]); err == nil {
				flagPort = p
				flagPortSet = true
			}
			i++
		}
	}

	version := os.Getenv("DSERVE_TEST_VERSION")
	if version == "" {
		version = "test-v4"
	}

	// Bound spawned test daemons so a crashed test can never leave an orphan process.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	sigCtx, stopSig := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	err := RunServer(sigCtx, ServerOptions{
		StateDir:       os.Getenv("DSERVE_HOME"),
		Version:        version,
		FlagPort:       flagPort,
		FlagPortSet:    flagPortSet,
		ExitOnLockHeld: true,
	})
	if err != nil {
		return 1
	}
	return 0
}

// reserveFreePort finds an unused dual-stack loopback port for isolated tests (never real port 9012).
func reserveFreePort(t *testing.T) int {
	t.Helper()
	ln4, ln6, port, _, err := mount.BindDualStack(0, true)
	if err != nil {
		t.Fatalf("reserveFreePort BindDualStack(0, true): %v", err)
	}
	_ = ln4.Close()
	if ln6 != nil {
		_ = ln6.Close()
	}
	if port == mount.DefaultPort {
		return reserveFreePort(t)
	}
	return port
}

func writeTestConfig(t *testing.T, stateDir string, fc FileConfig) {
	t.Helper()
	data, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), data, 0600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
}

type inProcessDaemon struct {
	state  *DaemonState
	health *HealthResponse
	done   chan struct{}
	mu     sync.Mutex
	err    error
}

func (d *inProcessDaemon) wait(timeout time.Duration) (error, bool) {
	select {
	case <-d.done:
		d.mu.Lock()
		defer d.mu.Unlock()
		return d.err, true
	case <-time.After(timeout):
		return nil, false
	}
}

func startInProcessDaemon(t *testing.T, opts ServerOptions) *inProcessDaemon {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	d := &inProcessDaemon{
		done: make(chan struct{}),
	}
	go func() {
		err := RunServer(ctx, opts)
		d.mu.Lock()
		d.err = err
		d.mu.Unlock()
		close(d.done)
	}()

	client := NewClient()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-d.done:
			cancel()
			d.mu.Lock()
			err := d.err
			d.mu.Unlock()
			t.Fatalf("RunServer exited prematurely before ready: %v", err)
		default:
		}
		h, s, err := client.Probe(context.Background(), opts.StateDir)
		if err == nil {
			d.state = s
			d.health = h
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if d.state == nil || d.health == nil {
		cancel()
		<-d.done
		t.Fatalf("timed out waiting for in-process daemon in %s", opts.StateDir)
	}

	t.Cleanup(func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutdownCancel()
		if _, currentSt, err := client.Probe(shutdownCtx, opts.StateDir); err == nil {
			_ = client.Shutdown(shutdownCtx, currentSt, false)
		}
		cancel()
		if _, ok := d.wait(5 * time.Second); !ok {
			t.Errorf("in-process daemon did not exit cleanly within 5s")
		}
	})

	return d
}

func shutdownDetachedDaemonCleanup(t *testing.T, stateDir string) {
	t.Helper()
	t.Cleanup(func() {
		client := NewClient()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, st, err := client.Probe(ctx, stateDir); err == nil {
			_ = client.Shutdown(ctx, st, false)
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if _, _, probeErr := client.Probe(ctx, stateDir); probeErr != nil {
					if _, readErr := ReadDaemonState(stateDir); errors.Is(readErr, os.ErrNotExist) {
						break
					}
				}
				time.Sleep(25 * time.Millisecond)
			}
		}
	})
}

func TestDaemonLifecycleRestorePruneAndZeroGETWrites(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("DSERVE_HOME", stateDir)

	allowedRoot := t.TempDir()
	validDir := filepath.Join(allowedRoot, "valid")
	deletedDir := filepath.Join(allowedRoot, "deleted")
	deniedDir := t.TempDir() // outside allowedRoot

	if err := os.MkdirAll(validDir, 0755); err != nil {
		t.Fatalf("mkdir validDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(validDir, "hello.txt"), []byte("hello-from-daemon"), 0644); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(deniedDir, "secret.txt"), []byte("nope"), 0644); err != nil {
		t.Fatalf("write secret.txt: %v", err)
	}

	port := reserveFreePort(t)
	writeTestConfig(t, stateDir, FileConfig{
		Port:       &port,
		Host:       "127.0.0.1",
		AllowRoots: []string{allowedRoot},
	})

	// Pre-populate mounts.json with valid, deleted, and newly policy-denied paths.
	salt, err := generateHMACSalt()
	if err != nil {
		t.Fatalf("generateHMACSalt: %v", err)
	}
	validTarget, err := security.ResolveAndValidateMount(validDir, security.PolicyOptions{AllowRoots: []string{allowedRoot}})
	if err != nil {
		t.Fatalf("resolve validDir: %v", err)
	}
	deniedTarget, err := security.ResolveAndValidateMount(deniedDir, security.PolicyOptions{})
	if err != nil {
		t.Fatalf("resolve deniedDir: %v", err)
	}

	now := time.Now().UTC()
	initialMounts := []mount.PersistedMount{
		{
			ID:            mount.ComputeMountID(salt, validTarget.CanonicalPath),
			Name:          "valid",
			CanonicalPath: validTarget.CanonicalPath,
			Scope:         security.ScopeDir,
			Live:          true,
			CreatedAt:     now,
			UpdatedAt:     now,
			LastUsedAt:    now,
		},
		{
			ID:            mount.ComputeMountID(salt, deletedDir),
			Name:          "deleted",
			CanonicalPath: deletedDir,
			Scope:         security.ScopeDir,
			Live:          true,
			CreatedAt:     now,
			UpdatedAt:     now,
			LastUsedAt:    now,
		},
		{
			ID:            mount.ComputeMountID(salt, deniedTarget.CanonicalPath),
			Name:          "denied",
			CanonicalPath: deniedTarget.CanonicalPath,
			Scope:         security.ScopeDir,
			Live:          true,
			CreatedAt:     now,
			UpdatedAt:     now,
			LastUsedAt:    now,
		},
	}
	if err := SaveMountsFile(stateDir, salt, initialMounts); err != nil {
		t.Fatalf("SaveMountsFile: %v", err)
	}

	d := startInProcessDaemon(t, ServerOptions{
		StateDir: stateDir,
		Version:  "4.0.0",
	})
	st, health := d.state, d.health

	wantDataURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	if health.DataURL != wantDataURL {
		t.Fatalf("health.DataURL = %q, want %q", health.DataURL, wantDataURL)
	}
	if health.MountCount != 1 {
		t.Fatalf("health.MountCount = %d, want 1 (deleted and policy-denied should be pruned)", health.MountCount)
	}

	// Verify cleaned mounts.json has only the 1 valid restored mount.
	_, cleanedMounts, quarantined, err := LoadMountsFile(stateDir)
	if err != nil || quarantined != "" {
		t.Fatalf("LoadMountsFile after restore: err=%v quarantined=%q", err, quarantined)
	}
	if len(cleanedMounts) != 1 || cleanedMounts[0].Name != "valid" {
		t.Fatalf("unexpected cleaned mounts: %+v", cleanedMounts)
	}

	mountsPath := filepath.Join(stateDir, "mounts.json")
	beforeInfo, err := os.Stat(mountsPath)
	if err != nil {
		t.Fatalf("stat mounts.json: %v", err)
	}

	// Perform multiple HTTP GETs against the restored mount and verify zero mounts.json writes.
	httpClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	fileURL := fmt.Sprintf("%s/m/%s/hello.txt", health.DataURL, cleanedMounts[0].ID)
	for i := 0; i < 3; i++ {
		resp, err := httpClient.Get(fileURL)
		if err != nil {
			t.Fatalf("GET %s: %v", fileURL, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "hello-from-daemon" {
			t.Fatalf("GET %s: status=%d body=%q", fileURL, resp.StatusCode, string(body))
		}
	}

	afterInfo, err := os.Stat(mountsPath)
	if err != nil {
		t.Fatalf("stat mounts.json after GETs: %v", err)
	}
	if !afterInfo.ModTime().Equal(beforeInfo.ModTime()) {
		t.Fatalf("mounts.json was unexpectedly written during HTTP GET requests")
	}

	// Verify clean shutdown removes daemon.json when PID matches.
	client := NewClient()
	if err := client.Shutdown(context.Background(), st, false); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if runErr, ok := d.wait(5 * time.Second); !ok {
		t.Fatalf("RunServer did not exit after Shutdown")
	} else if runErr != nil {
		t.Fatalf("RunServer returned error on clean shutdown: %v", runErr)
	}

	if _, err := ReadDaemonState(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected daemon.json to be removed after clean shutdown, got err=%v", err)
	}

	// Verify daemon.log exists and never contains the bearer token.
	logBytes, err := os.ReadFile(filepath.Join(stateDir, "daemon.log"))
	if err != nil {
		t.Fatalf("read daemon.log: %v", err)
	}
	if strings.Contains(string(logBytes), st.Token) {
		t.Fatalf("daemon.log leaked bearer token")
	}

	// Verify PID-guarded removal does not delete another PID's daemon.json.
	foreignState := *st
	foreignState.PID = os.Getpid() + 99999
	if err := WriteDaemonState(stateDir, foreignState); err != nil {
		t.Fatalf("WriteDaemonState foreign: %v", err)
	}
	if err := RemoveDaemonStateIfOwned(stateDir, os.Getpid()); err != nil {
		t.Fatalf("RemoveDaemonStateIfOwned: %v", err)
	}
	kept, err := ReadDaemonState(stateDir)
	if err != nil || kept.PID != foreignState.PID {
		t.Fatalf("PID-guarded remove deleted foreign daemon.json: kept=%+v err=%v", kept, err)
	}
}

func TestDaemonTLSEnabledDataPlanePlainHTTPControl(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("DSERVE_HOME", stateDir)

	port := reserveFreePort(t)
	writeTestConfig(t, stateDir, FileConfig{
		Port: &port,
		Host: "127.0.0.1",
		TLS:  &TLSConfigFile{Enabled: true},
	})

	d := startInProcessDaemon(t, ServerOptions{
		StateDir: stateDir,
		Version:  "4.0.0-tls",
	})
	st, health := d.state, d.health

	if !strings.HasPrefix(health.DataURL, "https://127.0.0.1:") {
		t.Fatalf("health.DataURL = %q, want https://127.0.0.1:<port>", health.DataURL)
	}

	// Control plane must stay plain HTTP even when data-plane TLS is enabled.
	client := NewClient()
	serveDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(serveDir, "tls.txt"), []byte("over-https"), 0644); err != nil {
		t.Fatalf("write tls.txt: %v", err)
	}
	res, err := client.Serve(context.Background(), st, mount.ServeRequest{Path: serveDir})
	if err != nil {
		t.Fatalf("Serve over plain HTTP control plane: %v", err)
	}
	if !strings.HasPrefix(res.URL, "https://") {
		t.Fatalf("mount URL = %q, want https://", res.URL)
	}

	// Data plane serves over HTTPS.
	tlsClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := tlsClient.Get(res.URL + "tls.txt")
	if err != nil {
		t.Fatalf("HTTPS GET %stls.txt: %v", res.URL, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "over-https" {
		t.Fatalf("HTTPS GET status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestDaemonCorruptMountsQuarantine(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("DSERVE_HOME", stateDir)

	port := reserveFreePort(t)
	writeTestConfig(t, stateDir, FileConfig{Port: &port, Host: "127.0.0.1"})

	if err := os.WriteFile(filepath.Join(stateDir, "mounts.json"), []byte("{not valid json"), 0600); err != nil {
		t.Fatalf("write corrupt mounts.json: %v", err)
	}

	d := startInProcessDaemon(t, ServerOptions{
		StateDir: stateDir,
		Version:  "4.0.0",
	})
	health := d.health
	if health.MountCount != 0 {
		t.Fatalf("health.MountCount = %d, want 0", health.MountCount)
	}

	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	foundQuarantine := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "mounts.json.corrupt.") {
			foundQuarantine = true
			break
		}
	}
	if !foundQuarantine {
		t.Fatalf("expected quarantined mounts.json.corrupt.* file in %s", stateDir)
	}
}

func TestEnsureRunningFailFastChecks(t *testing.T) {
	client := NewClient()
	ctx := context.Background()

	// 1. Malformed config.json fails fast with CodeConfigInvalid (never stalls 3s).
	badCfgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badCfgDir, "config.json"), []byte(`{"port": "bad"}`), 0600); err != nil {
		t.Fatalf("write bad config: %v", err)
	}
	start := time.Now()
	_, _, _, err := client.EnsureRunning(ctx, EnsureOptions{StateDir: badCfgDir, Version: "4.0.0"})
	elapsed := time.Since(start)
	if security.CodeOf(err) != security.CodeConfigInvalid {
		t.Fatalf("malformed config error = %v, want %s", err, security.CodeConfigInvalid)
	}
	if elapsed >= time.Second {
		t.Fatalf("malformed config check stalled %s, expected fail-fast <1s", elapsed)
	}

	// 2. Occupied pinned port fails fast with CodePortInUse (never stalls 3s).
	occupiedDir := t.TempDir()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()
	occupiedPort := ln.Addr().(*net.TCPAddr).Port
	writeTestConfig(t, occupiedDir, FileConfig{Port: &occupiedPort, Host: "127.0.0.1"})

	start = time.Now()
	_, _, _, err = client.EnsureRunning(ctx, EnsureOptions{StateDir: occupiedDir, Version: "4.0.0"})
	elapsed = time.Since(start)
	if security.CodeOf(err) != security.CodePortInUse {
		t.Fatalf("occupied pinned port error = %v, want %s", err, security.CodePortInUse)
	}
	if elapsed >= time.Second {
		t.Fatalf("occupied pinned port check stalled %s, expected fail-fast <1s", elapsed)
	}

	// 3. Running daemon on port A rejects EnsureRunning with mismatched FlagPortSet port B.
	runningDir := t.TempDir()
	portA := reserveFreePort(t)
	portB := reserveFreePort(t)
	for portB == portA {
		portB = reserveFreePort(t)
	}
	writeTestConfig(t, runningDir, FileConfig{Port: &portA, Host: "127.0.0.1"})
	startInProcessDaemon(t, ServerOptions{StateDir: runningDir, Version: "4.0.0"})

	_, _, _, err = client.EnsureRunning(ctx, EnsureOptions{
		StateDir:    runningDir,
		Version:     "4.0.0",
		FlagPort:    portB,
		FlagPortSet: true,
	})
	if security.CodeOf(err) != security.CodePortInUse {
		t.Fatalf("running port mismatch error = %v, want %s", err, security.CodePortInUse)
	}
}

func TestListReadOnlyNeverSpawns(t *testing.T) {
	stateDir := t.TempDir()
	client := NewClient()

	resp, err := client.ListReadOnly(context.Background(), stateDir)
	if err != nil {
		t.Fatalf("ListReadOnly: %v", err)
	}
	if len(resp.Mounts) != 0 || resp.Mounts == nil {
		t.Fatalf("expected non-nil empty Mounts slice, got %#v", resp.Mounts)
	}
	if resp.Lifetime != mount.LifetimeDaemon {
		t.Fatalf("Lifetime = %q, want %q", resp.Lifetime, mount.LifetimeDaemon)
	}

	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("ListReadOnly unexpectedly created files in stateDir: %v", entries)
	}
}

func TestDaemonLockExitOnLockHeldSemantics(t *testing.T) {
	stateDir := t.TempDir()
	port := reserveFreePort(t)
	writeTestConfig(t, stateDir, FileConfig{Port: &port, Host: "127.0.0.1"})

	startInProcessDaemon(t, ServerOptions{StateDir: stateDir, Version: "4.0.0"})

	// ExitOnLockHeld: true (autospawn race loser) exits nil cleanly.
	if err := RunServer(context.Background(), ServerOptions{
		StateDir:       stateDir,
		Version:        "4.0.0",
		ExitOnLockHeld: true,
	}); err != nil {
		t.Fatalf("RunServer(ExitOnLockHeld=true) got %v, want nil", err)
	}

	// ExitOnLockHeld: false (explicit foreground start) returns ErrLockHeld.
	if err := RunServer(context.Background(), ServerOptions{
		StateDir:       stateDir,
		Version:        "4.0.0",
		ExitOnLockHeld: false,
	}); !errors.Is(err, ErrLockHeld) {
		t.Fatalf("RunServer(ExitOnLockHeld=false) got %v, want ErrLockHeld", err)
	}
}

func TestDaemonAutoSpawnAndConcurrentRace(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("DSERVE_HOME", stateDir)
	t.Setenv("DSERVE_TEST_VERSION", "4.0.0-spawn")

	port := reserveFreePort(t)
	writeTestConfig(t, stateDir, FileConfig{Port: &port, Host: "127.0.0.1"})
	shutdownDetachedDaemonCleanup(t, stateDir)

	client := NewClient()
	ctx := context.Background()

	// Race 4 concurrent EnsureRunning callers against a cold stateDir.
	const callers = 4
	type result struct {
		st     *DaemonState
		health *HealthResponse
		err    error
	}
	results := make([]result, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, h, _, err := client.EnsureRunning(ctx, EnsureOptions{
				StateDir: stateDir,
				Version:  "4.0.0-spawn",
			})
			results[idx] = result{st: st, health: h, err: err}
		}(i)
	}
	wg.Wait()

	// If the host OS Job Object blocks breakaway, verify ErrBreakawayDenied -> SessionRuntime fallback cleanly.
	allBreakawayDenied := true
	for _, r := range results {
		if !errors.Is(r.err, ErrBreakawayDenied) {
			allBreakawayDenied = false
			break
		}
	}
	if allBreakawayDenied {
		t.Logf("host OS Job Object denied CREATE_BREAKAWAY_FROM_JOB (%v); verifying SessionRuntime fallback and cross-process daemon.lock race", results[0].err)
		sr, err := NewSessionRuntime(stateDir)
		if err != nil {
			t.Fatalf("NewSessionRuntime fallback failed: %v", err)
		}
		if sr.List().Lifetime != mount.LifetimeSession {
			_ = sr.Close(context.Background())
			t.Fatalf("expected session lifetime on fallback")
		}
		_ = sr.Close(context.Background())

		// Also verify real cross-process daemon --internal-autospawn lock race on this host
		// without weakening production CREATE_BREAKAWAY_FROM_JOB flags.
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		const childProcs = 3
		cmds := make([]*exec.Cmd, childProcs)
		exitErrs := make([]error, childProcs)
		var procWG sync.WaitGroup
		for i := 0; i < childProcs; i++ {
			cmd := exec.Command(exe, "daemon", "--internal-autospawn")
			cmd.Env = withEnvVar(os.Environ(), "DSERVE_HOME", stateDir)
			if err := cmd.Start(); err != nil {
				t.Fatalf("start child %d: %v", i, err)
			}
			cmds[i] = cmd
			procWG.Add(1)
			go func(idx int, c *exec.Cmd) {
				defer procWG.Done()
				exitErrs[idx] = c.Wait()
			}(i, cmd)
		}

		var winnerSt *DaemonState
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, st, err := client.Probe(ctx, stateDir); err == nil {
				winnerSt = st
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if winnerSt == nil {
			for _, c := range cmds {
				if c != nil && c.Process != nil {
					_ = c.Process.Kill()
				}
			}
			procWG.Wait()
			t.Fatalf("cross-process daemon --internal-autospawn race did not produce a healthy daemon")
		}

		// Shut down the winning child cleanly via authenticated control API.
		if err := client.Shutdown(ctx, winnerSt, false); err != nil {
			t.Fatalf("shutdown winning child daemon: %v", err)
		}
		procWG.Wait()
		for i, waitErr := range exitErrs {
			if waitErr != nil {
				t.Fatalf("child daemon %d exited with error: %v", i, waitErr)
			}
		}
		return
	}

	var winnerID string
	var winnerPID int
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("caller %d EnsureRunning failed: %v", i, r.err)
		}
		if winnerID == "" {
			winnerID = r.st.InstanceID
			winnerPID = r.st.PID
		} else if r.st.InstanceID != winnerID || r.st.PID != winnerPID {
			t.Fatalf("concurrent spawn race produced multiple daemons: caller %d saw (%s, %d), want (%s, %d)",
				i, r.st.InstanceID, r.st.PID, winnerID, winnerPID)
		}
	}
	if winnerPID == os.Getpid() {
		t.Fatalf("expected detached child PID different from test runner PID %d", os.Getpid())
	}

	// Verify detached child serves a real mount over HTTP.
	serveDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(serveDir, "ok.txt"), []byte("detached-ok"), 0644); err != nil {
		t.Fatalf("write ok.txt: %v", err)
	}
	served, err := client.Serve(ctx, results[0].st, mount.ServeRequest{Path: serveDir})
	if err != nil {
		t.Fatalf("Serve on detached daemon: %v", err)
	}
	httpClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := httpClient.Get(served.URL + "ok.txt")
	if err != nil {
		t.Fatalf("GET %sok.txt: %v", served.URL, err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "detached-ok" {
		t.Fatalf("GET %sok.txt: status=%d body=%q", served.URL, resp.StatusCode, string(body))
	}
}

func TestVersionMismatchPolicy(t *testing.T) {
	stateDir := t.TempDir()
	t.Setenv("DSERVE_HOME", stateDir)

	port := reserveFreePort(t)
	writeTestConfig(t, stateDir, FileConfig{Port: &port, Host: "127.0.0.1"})
	shutdownDetachedDaemonCleanup(t, stateDir)

	dV1 := startInProcessDaemon(t, ServerOptions{
		StateDir: stateDir,
		Version:  "1.0.0",
	})
	stV1 := dV1.state

	client := NewClient()
	ctx := context.Background()

	// Mount a directory so daemon has 1 active mount.
	serveDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(serveDir, "keep.txt"), []byte("still-alive"), 0644); err != nil {
		t.Fatalf("write keep.txt: %v", err)
	}
	served, err := client.Serve(ctx, stV1, mount.ServeRequest{Path: serveDir})
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}

	// With active mounts, version mismatch must keep daemon untouched and return a warning.
	gotSt, gotHealth, warn, err := client.EnsureRunning(ctx, EnsureOptions{
		StateDir: stateDir,
		Version:  "2.0.0",
	})
	if err != nil {
		t.Fatalf("EnsureRunning with active mount mismatch: %v", err)
	}
	if gotSt.InstanceID != stV1.InstanceID || gotHealth.Version != "1.0.0" {
		t.Fatalf("active-mount daemon was unexpectedly replaced: got=%+v", gotHealth)
	}
	if !strings.Contains(warn, "1.0.0") || !strings.Contains(warn, "2.0.0") || !strings.Contains(warn, "1 active mounts") {
		t.Fatalf("unexpected version warning: %q", warn)
	}

	// Stop the active mount -> daemon is now idle (0 mounts).
	if _, err := client.Stop(ctx, stV1, served.MountID, false); err != nil {
		t.Fatalf("Stop mount: %v", err)
	}

	// With 0 active mounts, version mismatch sends only_if_idle shutdown and auto-restarts new version.
	t.Setenv("DSERVE_TEST_VERSION", "2.0.0")
	stV2, healthV2, warnV2, err := client.EnsureRunning(ctx, EnsureOptions{
		StateDir: stateDir,
		Version:  "2.0.0",
	})

	// Either way, the old idle v1 daemon must have shut down cleanly.
	if v1Err, ok := dV1.wait(5 * time.Second); !ok {
		t.Fatalf("old idle v1 daemon did not shut down on version mismatch")
	} else if v1Err != nil {
		t.Fatalf("old idle v1 daemon exited with error: %v", v1Err)
	}

	if errors.Is(err, ErrBreakawayDenied) {
		t.Logf("host OS Job Object denied breakaway after idle v1 shutdown (%v)", err)
		return
	}
	if err != nil {
		t.Fatalf("EnsureRunning idle upgrade failed: %v", err)
	}
	if stV2.InstanceID == stV1.InstanceID {
		t.Fatalf("expected new daemon InstanceID after idle upgrade")
	}
	if healthV2.Version != "2.0.0" {
		t.Fatalf("upgraded daemon version = %q, want 2.0.0", healthV2.Version)
	}
	if warnV2 != "" {
		t.Fatalf("expected no warning after clean idle upgrade, got %q", warnV2)
	}
}

func TestSessionRuntimeIsolationAndParity(t *testing.T) {
	// Malformed config.json fails closed with CodeConfigInvalid.
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "config.json"), []byte("{invalid"), 0600); err != nil {
		t.Fatalf("write bad config: %v", err)
	}
	if _, err := NewSessionRuntime(badDir); security.CodeOf(err) != security.CodeConfigInvalid {
		t.Fatalf("NewSessionRuntime malformed config: got %v, want %s", err, security.CodeConfigInvalid)
	}

	stateDir := t.TempDir()
	allowedRoot := t.TempDir()
	contentDir := filepath.Join(allowedRoot, "site")
	spaDir := filepath.Join(allowedRoot, "spa")
	deniedDir := t.TempDir()

	if err := os.MkdirAll(contentDir, 0755); err != nil {
		t.Fatalf("mkdir contentDir: %v", err)
	}
	if err := os.MkdirAll(spaDir, 0755); err != nil {
		t.Fatalf("mkdir spaDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(contentDir, "readme.md"), []byte("# Session Title\n\nhello markdown"), 0644); err != nil {
		t.Fatalf("write readme.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(contentDir, ".env"), []byte("SECRET=1"), 0644); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := os.WriteFile(filepath.Join(spaDir, "index.html"), []byte("<html><body>SPA_SHELL</body></html>"), 0644); err != nil {
		t.Fatalf("write spa index.html: %v", err)
	}

	// Config sets port/host/public_base_url (ignored by SessionRuntime) plus allow_roots/max_mounts (honored).
	ignoredPort := 9999
	maxMounts := 10
	writeTestConfig(t, stateDir, FileConfig{
		Port:          &ignoredPort,
		Host:          "localhost",
		PublicBaseURL: "https://preview.example.com",
		AllowedHosts:  []string{"preview.example.com"},
		AllowRoots:    []string{allowedRoot},
		MaxMounts:     &maxMounts,
	})

	sr, err := NewSessionRuntime(stateDir)
	if err != nil {
		t.Fatalf("NewSessionRuntime: %v", err)
	}
	t.Cleanup(func() {
		_ = sr.Close(context.Background())
	})

	if !strings.HasPrefix(sr.DataURL(), "http://127.0.0.1:") {
		t.Fatalf("SessionRuntime.DataURL() = %q, want http://127.0.0.1:<ephemeral>", sr.DataURL())
	}
	if strings.Contains(sr.DataURL(), ":9999") {
		t.Fatalf("SessionRuntime must ignore config.json port, got %q", sr.DataURL())
	}

	// allow_roots is enforced.
	if _, err := sr.Serve(mount.ServeRequest{Path: deniedDir}); security.CodeOf(err) != security.CodePolicyDenied {
		t.Fatalf("Serve outside allow_roots: got %v, want %s", err, security.CodePolicyDenied)
	}

	// Shared session mount uses http://127.0.0.1:<ephemeral> and lifetime="session".
	sharedRes, err := sr.Serve(mount.ServeRequest{Path: contentDir, Name: "docs"})
	if err != nil {
		t.Fatalf("SessionRuntime.Serve shared: %v", err)
	}
	if sharedRes.Lifetime != mount.LifetimeSession {
		t.Fatalf("shared Lifetime = %q, want session", sharedRes.Lifetime)
	}
	if !strings.HasPrefix(sharedRes.URL, sr.DataURL()+"/m/") {
		t.Fatalf("shared URL = %q, want prefix %q", sharedRes.URL, sr.DataURL()+"/m/")
	}

	httpClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}

	// Markdown rendering + defensive headers.
	resp, err := httpClient.Get(sharedRes.URL + "readme.md")
	if err != nil {
		t.Fatalf("GET readme.md: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Session Title") {
		t.Fatalf("GET readme.md: status=%d body=%q", resp.StatusCode, string(body))
	}
	if got := resp.Header.Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Fatalf("CORP header = %q, want same-origin", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", got)
	}

	// Host gate returns 421 on untrusted Host header.
	badHostReq, err := http.NewRequest(http.MethodGet, sharedRes.URL+"readme.md", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	badHostReq.Host = "evil.example:1234"
	badHostResp, err := httpClient.Do(badHostReq)
	if err != nil {
		t.Fatalf("Do bad host: %v", err)
	}
	_ = badHostResp.Body.Close()
	if badHostResp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("bad Host status = %d, want 421", badHostResp.StatusCode)
	}

	// PolicyFS denies hidden .env files.
	envResp, err := httpClient.Get(sharedRes.URL + ".env")
	if err != nil {
		t.Fatalf("GET .env: %v", err)
	}
	_ = envResp.Body.Close()
	if envResp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET .env status = %d, want 404", envResp.StatusCode)
	}

	// Isolated SPA mount works on its own ephemeral port.
	spaTrue := true
	spaRes, err := sr.Serve(mount.ServeRequest{Path: spaDir, SPA: &spaTrue})
	if err != nil {
		t.Fatalf("SessionRuntime.Serve SPA: %v", err)
	}
	if !spaRes.Isolated || !spaRes.SPA || spaRes.Lifetime != mount.LifetimeSession {
		t.Fatalf("unexpected SPA result: %+v", spaRes)
	}
	spaResp, err := httpClient.Get(spaRes.URL + "app/dashboard")
	if err != nil {
		t.Fatalf("GET SPA route: %v", err)
	}
	spaBody, _ := io.ReadAll(spaResp.Body)
	_ = spaResp.Body.Close()
	if spaResp.StatusCode != http.StatusOK || !strings.Contains(string(spaBody), "SPA_SHELL") {
		t.Fatalf("SPA fallback route status=%d body=%q", spaResp.StatusCode, string(spaBody))
	}
	missingAssetResp, err := httpClient.Get(spaRes.URL + "assets/missing.js")
	if err != nil {
		t.Fatalf("GET SPA missing asset: %v", err)
	}
	_ = missingAssetResp.Body.Close()
	if missingAssetResp.StatusCode != http.StatusNotFound {
		t.Fatalf("SPA missing .js status = %d, want 404", missingAssetResp.StatusCode)
	}

	// List, Reload, forgiving Stop, and real Stop.
	listed := sr.List()
	if listed.Lifetime != mount.LifetimeSession || len(listed.Mounts) != 2 {
		t.Fatalf("unexpected SessionRuntime.List(): %+v", listed)
	}
	reloaded, err := sr.Reload("", true)
	if err != nil || reloaded.Matched != 2 {
		t.Fatalf("SessionRuntime.Reload: resp=%+v err=%v", reloaded, err)
	}
	absentStop, err := sr.Stop("missing-target", false)
	if err != nil || absentStop.Stopped || len(absentStop.Removed) != 0 {
		t.Fatalf("SessionRuntime.Stop absent: resp=%+v err=%v", absentStop, err)
	}
	stopped, err := sr.Stop(sharedRes.MountID, false)
	if err != nil || !stopped.Stopped || len(stopped.Removed) != 1 {
		t.Fatalf("SessionRuntime.Stop shared: resp=%+v err=%v", stopped, err)
	}

	// Hard invariant: zero daemon.json, mounts.json, or daemon.lock files created in stateDir.
	for _, forbidden := range []string{"daemon.json", "mounts.json", "daemon.lock", "daemon.log"} {
		if _, err := os.Stat(filepath.Join(stateDir, forbidden)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("SessionRuntime created forbidden state file %s (err=%v)", forbidden, err)
		}
	}

	// Close shuts down both shared and isolated listeners cleanly.
	if err := sr.Close(context.Background()); err != nil {
		t.Fatalf("SessionRuntime.Close: %v", err)
	}
	if _, err := httpClient.Get(sharedRes.URL + "readme.md"); err == nil {
		t.Fatalf("expected shared SessionRuntime listener to refuse connections after Close")
	}
	if _, err := httpClient.Get(spaRes.URL); err == nil {
		t.Fatalf("expected isolated SessionRuntime listener to refuse connections after Close")
	}
}

func TestEnsureRunningEnforcesEnvAndConfigPortPinOnReuse(t *testing.T) {
	stateDir := t.TempDir()
	startInProcessDaemon(t, ServerOptions{StateDir: stateDir, Version: "4.0.0"})

	client := NewClient()
	ctx := context.Background()

	// 1. DSERVE_PORT mismatch against running daemon must return PORT_IN_USE instead of silently reusing.
	t.Setenv("DSERVE_PORT", "19455")
	_, _, _, err := client.EnsureRunning(ctx, EnsureOptions{StateDir: stateDir, Version: "4.0.0"})
	if err == nil || security.CodeOf(err) != security.CodePortInUse {
		t.Fatalf("EnsureRunning with mismatched DSERVE_PORT = %v, want PORT_IN_USE", err)
	}

	// 2. config.json port mismatch against running daemon must also return PORT_IN_USE.
	t.Setenv("DSERVE_PORT", "")
	if err := os.WriteFile(filepath.Join(stateDir, "config.json"), []byte(`{"port": 19456}`), 0600); err != nil {
		t.Fatal(err)
	}
	_, _, _, err = client.EnsureRunning(ctx, EnsureOptions{StateDir: stateDir, Version: "4.0.0"})
	if err == nil || security.CodeOf(err) != security.CodePortInUse {
		t.Fatalf("EnsureRunning with mismatched config.json port = %v, want PORT_IN_USE", err)
	}
}

func TestEnsureRunningCanceledContextDoesNotSpawn(t *testing.T) {
	t.Parallel()

	stateDir := t.TempDir()
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	client := NewClient()
	_, _, _, err := client.EnsureRunning(canceledCtx, EnsureOptions{StateDir: stateDir, Version: "4.0.0"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("EnsureRunning(canceled) = %v, want context.Canceled", err)
	}
	if _, statErr := os.Stat(filepath.Join(stateDir, "daemon.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("canceled EnsureRunning spawned daemon (daemon.json stat err=%v)", statErr)
	}
}
