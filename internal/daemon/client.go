package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/peteretelej/dserve/v4/internal/mount"
	"github.com/peteretelej/dserve/v4/internal/security"
)

const (
	// ControlDialTimeout bounds TCP dial latency for loopback control-plane calls.
	ControlDialTimeout = 250 * time.Millisecond
	// AutoSpawnDeadline bounds readiness polling after spawning a detached daemon.
	AutoSpawnDeadline = 3 * time.Second

	controlClientTimeout     = 5 * time.Second
	idleShutdownWaitDeadline = 5 * time.Second
	maxControlResponseBytes  = 4 << 20
)

var (
	// ErrBreakawayDenied is returned on Windows when the active Job Object rejects CREATE_BREAKAWAY_FROM_JOB.
	ErrBreakawayDenied = errors.New("windows job object denied breakaway")
	// ErrSpawnFailed is returned when detached daemon process creation fails.
	ErrSpawnFailed = errors.New("detached daemon spawn failed")
	// ErrDaemonBusy is returned when an only_if_idle shutdown is rejected because mounts are active.
	ErrDaemonBusy = errors.New("daemon has active mounts")
)

// EnsureOptions controls daemon auto-spawn, port validation, and version checks.
type EnsureOptions struct {
	StateDir    string
	Version     string
	FlagPort    int
	FlagPortSet bool
}

// Client communicates with the loopback daemon control plane over authenticated HTTP/JSON.
type Client struct {
	httpClient *http.Client
}

// NewClient constructs a control-plane Client with Proxy explicitly disabled so
// HTTP_PROXY/HTTPS_PROXY can never intercept loopback bearer tokens.
func NewClient() *Client {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout: ControlDialTimeout,
		}).DialContext,
		DisableKeepAlives: false,
	}
	return &Client{
		httpClient: &http.Client{
			Timeout:   controlClientTimeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *Client) client() *http.Client {
	if c != nil && c.httpClient != nil {
		return c.httpClient
	}
	return NewClient().httpClient
}

func (c *Client) closeIdleConnections() {
	if c != nil && c.httpClient != nil {
		c.httpClient.CloseIdleConnections()
	}
}

// Probe reads daemon.json read-only and verifies the daemon responds to authenticated GET /_control/health.
func (c *Client) Probe(ctx context.Context, stateDir string) (*HealthResponse, *DaemonState, error) {
	resolvedDir, err := resolveStateDir(stateDir)
	if err != nil {
		return nil, nil, err
	}

	st, err := ReadDaemonState(resolvedDir)
	if err != nil || st == nil || !isValidControlAddr(st.ControlAddr) || st.Token == "" || st.InstanceID == "" {
		return nil, nil, os.ErrNotExist
	}

	health, err := c.Health(ctx, st)
	if err != nil {
		return nil, st, err
	}
	if subtle.ConstantTimeCompare([]byte(health.InstanceID), []byte(st.InstanceID)) != 1 || health.ControlAddr != st.ControlAddr {
		return nil, st, fmt.Errorf("control health identity mismatch")
	}
	return &health, st, nil
}

// Health calls authenticated GET /_control/health.
func (c *Client) Health(ctx context.Context, st *DaemonState) (HealthResponse, error) {
	var resp HealthResponse
	_, err := c.doJSON(ctx, st, http.MethodGet, "/_control/health", nil, &resp)
	return resp, err
}

// List calls authenticated GET /_control/mounts.
func (c *Client) List(ctx context.Context, st *DaemonState) (ListResponse, error) {
	var resp ListResponse
	_, err := c.doJSON(ctx, st, http.MethodGet, "/_control/mounts", nil, &resp)
	if err == nil && resp.Mounts == nil {
		resp.Mounts = []mount.MountRecord{}
	}
	return resp, err
}

// IsProbeErrorIndeterminate reports whether a Probe error indicates the daemon
// responded with an error (such as 503 busy or 401 unauthorized) rather than
// being absent or unreachable.
func IsProbeErrorIndeterminate(err error) bool {
	if err == nil {
		return false
	}
	var ce *security.CodedError
	return errors.As(err, &ce)
}

// ListReadOnly queries active mounts without ever spawning a daemon.
// If daemon.json is absent or the daemon is unreachable, it returns an empty ListResponse with nil error.
func (c *Client) ListReadOnly(ctx context.Context, stateDir string) (ListResponse, error) {
	empty := ListResponse{
		Mounts:   []mount.MountRecord{},
		Lifetime: mount.LifetimeDaemon,
	}
	_, st, err := c.Probe(ctx, stateDir)
	if err != nil {
		if IsProbeErrorIndeterminate(err) {
			return ListResponse{}, err
		}
		return empty, nil
	}
	resp, err := c.List(ctx, st)
	if err != nil {
		var ce *security.CodedError
		if errors.As(err, &ce) {
			return ListResponse{}, err
		}
		return empty, nil
	}
	return resp, nil
}

// Serve calls authenticated POST /_control/mounts.
func (c *Client) Serve(ctx context.Context, st *DaemonState, req mount.ServeRequest) (mount.ServeResult, error) {
	var resp mount.ServeResult
	_, err := c.doJSON(ctx, st, http.MethodPost, "/_control/mounts", req, &resp)
	return resp, err
}

// Stop calls authenticated DELETE /_control/mounts.
func (c *Client) Stop(ctx context.Context, st *DaemonState, target string, all bool) (StopResponse, error) {
	var resp StopResponse
	_, err := c.doJSON(ctx, st, http.MethodDelete, "/_control/mounts", TargetRequest{
		Target: target,
		All:    all,
	}, &resp)
	if err == nil && resp.Removed == nil {
		resp.Removed = []mount.MountRecord{}
	}
	return resp, err
}

// Reload calls authenticated POST /_control/reload.
func (c *Client) Reload(ctx context.Context, st *DaemonState, target string, all bool) (ReloadResponse, error) {
	var resp ReloadResponse
	_, err := c.doJSON(ctx, st, http.MethodPost, "/_control/reload", TargetRequest{
		Target: target,
		All:    all,
	}, &resp)
	return resp, err
}

// Shutdown calls authenticated POST /_control/shutdown.
// When onlyIfIdle is true and mounts are active, the daemon returns 409 Conflict and Shutdown returns ErrDaemonBusy.
func (c *Client) Shutdown(ctx context.Context, st *DaemonState, onlyIfIdle bool) error {
	status, err := c.doJSON(ctx, st, http.MethodPost, "/_control/shutdown", ShutdownRequest{
		OnlyIfIdle: onlyIfIdle,
	}, nil)
	if err != nil {
		if onlyIfIdle && status == http.StatusConflict {
			return fmt.Errorf("%w: %v", ErrDaemonBusy, err)
		}
		return err
	}
	c.closeIdleConnections()
	return nil
}

// EnsureRunning validates config fail-fast, probes any existing daemon (handling port mismatch
// and idle version upgrades), pre-checks pinned-port availability, spawns a detached daemon if needed,
// and polls readiness within AutoSpawnDeadline.
func (c *Client) EnsureRunning(ctx context.Context, opts EnsureOptions) (*DaemonState, *HealthResponse, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, "", err
	}
	stateDir, err := resolveStateDir(opts.StateDir)
	if err != nil {
		return nil, nil, "", err
	}

	// Step 1: fail-fast config validation before probing/spawning.
	cfg, err := LoadConfig(stateDir, opts.FlagPort, opts.FlagPortSet)
	if err != nil {
		return nil, nil, "", err
	}

	// Step 2: probe existing daemon.
	if health, st, probeErr := c.Probe(ctx, stateDir); probeErr == nil {
		if cfg.PortPinned {
			if err := verifyRunningPort(health.DataURL, cfg.Port); err != nil {
				return nil, nil, "", err
			}
		}

		if opts.Version != "" && health.Version != "" && opts.Version != health.Version {
			if health.MountCount == 0 {
				shutErr := c.Shutdown(ctx, st, true)
				if errors.Is(shutErr, ErrDaemonBusy) {
					// Concurrent mount arrived before shutdown completed; keep daemon alive and warn.
					if freshHealth, freshSt, err := c.Probe(ctx, stateDir); err == nil {
						return freshSt, freshHealth, formatVersionWarning(freshHealth, opts.Version), nil
					}
					return st, health, formatVersionWarning(health, opts.Version), nil
				}
				if shutErr == nil {
					replacedSt, replacedHealth, waitErr := c.waitForShutdownExit(ctx, stateDir, st.InstanceID)
					if waitErr != nil {
						return nil, nil, "", waitErr
					}
					if replacedSt != nil && replacedHealth != nil {
						if cfg.PortPinned {
							if err := verifyRunningPort(replacedHealth.DataURL, cfg.Port); err != nil {
								return nil, nil, "", err
							}
						}
						return replacedSt, replacedHealth, formatVersionWarning(replacedHealth, opts.Version), nil
					}
					// Old idle daemon exited cleanly; fall through to spawn updated binary.
				}
				// If shutErr was a transient transport error (daemon already exited), wait briefly or fall through.
				if shutErr != nil {
					replacedSt, replacedHealth, waitErr := c.waitForShutdownExit(ctx, stateDir, st.InstanceID)
					if waitErr != nil && ctx.Err() != nil {
						return nil, nil, "", waitErr
					}
					if waitErr == nil && replacedSt != nil && replacedHealth != nil {
						if cfg.PortPinned {
							if err := verifyRunningPort(replacedHealth.DataURL, cfg.Port); err != nil {
								return nil, nil, "", err
							}
						}
						return replacedSt, replacedHealth, formatVersionWarning(replacedHealth, opts.Version), nil
					}
				}
			} else {
				return st, health, formatVersionWarning(health, opts.Version), nil
			}
		} else {
			return st, health, "", nil
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, "", err
	}

	// Step 3: fail-fast pinned-port bindability check before detached spawn.
	if cfg.PortPinned {
		var bindErr error
		const maxPrecheckRetries = 5
		for attempt := 0; ; attempt++ {
			if err := ctx.Err(); err != nil {
				return nil, nil, "", err
			}
			ln4, ln6, _, _, err := mount.BindDualStack(cfg.Port, true)
			if ln4 != nil {
				_ = ln4.Close()
			}
			if ln6 != nil {
				_ = ln6.Close()
			}
			if err == nil {
				bindErr = nil
				break
			}
			bindErr = err

			// Re-probe in case a racing daemon just bound the port and wrote daemon.json.
			if health, st, probeErr := c.Probe(ctx, stateDir); probeErr == nil {
				if cfg.PortPinned {
					if err := verifyRunningPort(health.DataURL, cfg.Port); err != nil {
						return nil, nil, "", err
					}
				}
				return st, health, formatVersionWarning(health, opts.Version), nil
			}

			if attempt >= maxPrecheckRetries {
				break
			}
			// Jittered short retry prevents lockstep collisions among concurrent EnsureRunning
			// pre-checks while keeping genuine port conflicts fail-fast (~100ms vs 3s deadline).
			if err := sleepWithContext(ctx, jitteredPrecheckDelay()); err != nil {
				return nil, nil, "", err
			}
		}
		if bindErr != nil {
			return nil, nil, "", bindErr
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, "", err
	}

	// Step 4: spawn detached daemon.
	if err := SpawnDetached(stateDir, opts.FlagPort, opts.FlagPortSet); err != nil {
		return nil, nil, "", err
	}

	// Step 5: poll readiness under bounded AutoSpawnDeadline.
	return c.pollUntilReady(ctx, stateDir, opts, cfg.Port, cfg.PortPinned)
}

func (c *Client) waitForShutdownExit(ctx context.Context, stateDir, oldInstanceID string) (*DaemonState, *HealthResponse, error) {
	deadline := time.Now().Add(idleShutdownWaitDeadline)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	backoffs := []time.Duration{
		25 * time.Millisecond,
		50 * time.Millisecond,
		100 * time.Millisecond,
		200 * time.Millisecond,
	}

	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, nil, security.NewError(
				security.CodeDaemonUnavailable,
				"timed out waiting for previous daemon to shut down",
				"run 'dserve daemon restart' or check daemon.log",
			)
		}

		attemptCtx, cancel := context.WithTimeout(ctx, minDuration(remaining, 500*time.Millisecond))
		health, st, probeErr := c.Probe(attemptCtx, stateDir)
		cancel()
		c.closeIdleConnections()

		if probeErr == nil && st != nil && st.InstanceID != oldInstanceID {
			// A newer daemon instance already started and took over.
			return st, health, nil
		}

		if probeErr != nil {
			_, readErr := ReadDaemonState(stateDir)
			if errors.Is(readErr, os.ErrNotExist) {
				return nil, nil, nil
			}
		}

		wait := backoffs[min(attempt, len(backoffs)-1)]
		wait = minDuration(wait, time.Until(deadline))
		if wait <= 0 {
			continue
		}
		if err := sleepWithContext(ctx, wait); err != nil {
			return nil, nil, err
		}
	}
}

func (c *Client) pollUntilReady(ctx context.Context, stateDir string, opts EnsureOptions, pinnedPort int, portPinned bool) (*DaemonState, *HealthResponse, string, error) {
	deadline := time.Now().Add(AutoSpawnDeadline)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	backoffs := []time.Duration{
		25 * time.Millisecond,
		50 * time.Millisecond,
		100 * time.Millisecond,
		200 * time.Millisecond,
	}

	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, "", err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, nil, "", security.NewError(
				security.CodeDaemonUnavailable,
				fmt.Sprintf("daemon did not become ready within %s", AutoSpawnDeadline),
				"check daemon.log in the state directory or run 'dserve daemon start --foreground'",
			)
		}

		attemptCtx, cancel := context.WithTimeout(ctx, minDuration(remaining, 500*time.Millisecond))
		health, st, probeErr := c.Probe(attemptCtx, stateDir)
		cancel()

		if probeErr == nil {
			if portPinned {
				if err := verifyRunningPort(health.DataURL, pinnedPort); err != nil {
					return nil, nil, "", err
				}
			}
			return st, health, formatVersionWarning(health, opts.Version), nil
		}

		wait := backoffs[min(attempt, len(backoffs)-1)]
		wait = minDuration(wait, time.Until(deadline))
		if wait <= 0 {
			continue
		}
		if err := sleepWithContext(ctx, wait); err != nil {
			return nil, nil, "", err
		}
	}
}

func (c *Client) doJSON(ctx context.Context, st *DaemonState, method, path string, reqBody any, respOut any) (int, error) {
	if st == nil || !isValidControlAddr(st.ControlAddr) || st.Token == "" {
		return 0, os.ErrNotExist
	}

	var bodyReader io.Reader
	isMutating := method == http.MethodPost || method == http.MethodDelete
	if isMutating {
		var payload []byte
		if reqBody == nil {
			payload = []byte("{}")
		} else {
			var err error
			payload, err = json.Marshal(reqBody)
			if err != nil {
				return 0, fmt.Errorf("marshal control request: %w", err)
			}
		}
		bodyReader = bytes.NewReader(payload)
	}

	reqCtx, cancel := context.WithTimeout(ctx, controlClientTimeout)
	defer cancel() // LIFO: runs after resp.Body.Close()

	endpoint := "http://" + st.ControlAddr + path
	req, err := http.NewRequestWithContext(reqCtx, method, endpoint, bodyReader)
	if err != nil {
		return 0, fmt.Errorf("build control request %s %s: %w", method, path, err)
	}
	req.Host = st.ControlAddr
	req.Header.Set("Authorization", "Bearer "+st.Token)
	if isMutating {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.client().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close() // runs before cancel()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxControlResponseBytes+1))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("read control response %s %s: %w", method, path, err)
	}
	if int64(len(raw)) > maxControlResponseBytes {
		return resp.StatusCode, fmt.Errorf("control response %s %s exceeded size limit", method, path)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errResp ErrorResponse
		if json.Unmarshal(raw, &errResp) == nil && errResp.Code != "" {
			return resp.StatusCode, security.NewError(errResp.Code, errResp.Message, errResp.Hint)
		}
		return resp.StatusCode, fmt.Errorf("control API %s %s failed with HTTP %d", method, path, resp.StatusCode)
	}

	if respOut != nil {
		if len(bytes.TrimSpace(raw)) == 0 {
			return resp.StatusCode, fmt.Errorf("empty control response %s %s", method, path)
		}
		if err := json.Unmarshal(raw, respOut); err != nil {
			return resp.StatusCode, fmt.Errorf("decode control response %s %s: %w", method, path, err)
		}
	}
	return resp.StatusCode, nil
}

func buildSpawnCommand(stateDir string, flagPort int, flagPortSet bool) (*exec.Cmd, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("%w: resolve executable: %v", ErrSpawnFailed, err)
	}
	args := []string{"daemon", "--internal-autospawn"}
	if flagPortSet {
		args = append(args, "--port", strconv.Itoa(flagPort))
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	if stateDir != "" {
		cmd.Env = withEnvVar(os.Environ(), "DSERVE_HOME", stateDir)
	}
	return cmd, nil
}

func withEnvVar(env []string, key, value string) []string {
	out := make([]string, 0, len(env)+1)
	prefix := key + "="
	for _, entry := range env {
		if runtime.GOOS == "windows" {
			if len(entry) >= len(prefix) && strings.EqualFold(entry[:len(prefix)], prefix) {
				continue
			}
		} else {
			if strings.HasPrefix(entry, prefix) {
				continue
			}
		}
		out = append(out, entry)
	}
	return append(out, prefix+value)
}

func verifyRunningPort(dataURL string, expectedPort int) error {
	u, err := url.Parse(dataURL)
	if err == nil {
		if p, pErr := strconv.Atoi(u.Port()); pErr == nil && p == expectedPort {
			return nil
		}
	}
	return security.NewError(
		security.CodePortInUse,
		fmt.Sprintf("daemon is already running on %s", dataURL),
		fmt.Sprintf("run 'dserve daemon restart --port %d' to change ports", expectedPort),
	)
}

func formatVersionWarning(health *HealthResponse, expectedVersion string) string {
	if health == nil || expectedVersion == "" || health.Version == "" || health.Version == expectedVersion {
		return ""
	}
	return fmt.Sprintf(
		"running daemon version %s differs from CLI version %s with %d active mounts; run 'dserve daemon restart' when ready",
		health.Version,
		expectedVersion,
		health.MountCount,
	)
}

func isValidControlAddr(addr string) bool {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		return false
	}
	port, err := strconv.Atoi(portStr)
	return err == nil && port >= 1 && port <= 65535
}

func jitteredPrecheckDelay() time.Duration {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return 10*time.Millisecond + time.Duration(b[0]%26)*time.Millisecond
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
