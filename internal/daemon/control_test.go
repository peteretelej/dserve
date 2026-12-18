package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peteretelej/dserve/v4/internal/mount"
	"github.com/peteretelej/dserve/v4/internal/security"
	"github.com/peteretelej/dserve/v4/internal/watch"
)

type testControlFixture struct {
	stateDir   string
	addr       string
	token      string
	salt       []byte
	reg        *mount.Registry
	logger     *AuditLogger
	shutdownCh chan struct{}
	srv        *http.Server
	state      *DaemonState
}

func startTestControlServer(t *testing.T) *testControlFixture {
	t.Helper()

	stateDir := t.TempDir()
	logger, err := NewAuditLogger(stateDir)
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}

	salt, err := generateHMACSalt()
	if err != nil {
		t.Fatalf("generateHMACSalt: %v", err)
	}
	token, err := randomHex(32)
	if err != nil {
		t.Fatalf("randomHex: %v", err)
	}
	logger.RegisterSecret(token)

	hub := watch.NewWatchHub()
	reg := mount.NewRegistry(mount.RegistryConfig{
		HMACSalt: salt,
		URLCfg: mount.URLConfig{
			Scheme: "http",
			Host:   "127.0.0.1",
			Port:   19012,
		},
		Lifetime: mount.LifetimeDaemon,
		WatchHub: hub,
	})

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	addr := ln.Addr().String()
	shutdownCh := make(chan struct{}, 1)

	handler := newControlHandler(controlHandlerConfig{
		registry:     reg,
		stateDir:     stateDir,
		hmacSalt:     salt,
		persistMu:    &sync.Mutex{},
		logger:       logger,
		expectedHost: addr,
		token:        token,
		pid:          os.Getpid(),
		instanceID:   "test-instance",
		version:      "4.0.0-test",
		dataURL:      "http://127.0.0.1:19012",
		portFallback: false,
		startedAt:    time.Now().UTC(),
		shutdownCh:   shutdownCh,
	})

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = srv.Serve(ln)
	}()

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		wg.Wait()
		_ = reg.Close(ctx)
		_ = logger.Close()
	})

	return &testControlFixture{
		stateDir:   stateDir,
		addr:       addr,
		token:      token,
		salt:       salt,
		reg:        reg,
		logger:     logger,
		shutdownCh: shutdownCh,
		srv:        srv,
		state: &DaemonState{
			PID:         os.Getpid(),
			InstanceID:  "test-instance",
			Version:     "4.0.0-test",
			ControlAddr: addr,
			DataURL:     "http://127.0.0.1:19012",
			Token:       token,
		},
	}
}

func TestControlPlane4Gates(t *testing.T) {
	fx := startTestControlServer(t)
	rawClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	baseURL := "http://" + fx.addr

	doRaw := func(method, path, host, auth, contentType string, headers map[string]string, body []byte) *http.Response {
		t.Helper()
		var r io.Reader
		if body != nil {
			r = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, baseURL+path, r)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if host != "" {
			req.Host = host
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := rawClient.Do(req)
		if err != nil {
			t.Fatalf("rawClient.Do(%s %s): %v", method, path, err)
		}
		return resp
	}

	// Gate 2: strict exact Host check (421).
	_, portStr, _ := net.SplitHostPort(fx.addr)
	for _, badHost := range []string{
		"localhost:" + portStr,
		"[::1]:" + portStr,
		"evil.example:" + portStr,
		"127.0.0.1:9999",
	} {
		resp := doRaw(http.MethodGet, "/_control/health", badHost, "Bearer "+fx.token, "", nil, nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Fatalf("host %q: got status %d, want 421", badHost, resp.StatusCode)
		}
	}

	// Gate 3: browser-header rejection (403) with zero CORS headers.
	for _, hdr := range forbiddenBrowserHeaders {
		resp := doRaw(http.MethodGet, "/_control/health", fx.addr, "Bearer "+fx.token, "", map[string]string{
			hdr: "http://evil.example",
		}, nil)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("header %s: got status %d, want 403", hdr, resp.StatusCode)
		}
		for k := range resp.Header {
			if strings.HasPrefix(strings.ToLower(k), "access-control-") {
				t.Fatalf("header %s response emitted unexpected CORS header %s", hdr, k)
			}
		}
	}

	// Gate 4: Bearer token required on EVERY route including /_control/health.
	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/_control/health"},
		{http.MethodGet, "/_control/mounts"},
		{http.MethodPost, "/_control/mounts"},
		{http.MethodDelete, "/_control/mounts"},
		{http.MethodPost, "/_control/reload"},
		{http.MethodPost, "/_control/shutdown"},
	}
	for _, rt := range routes {
		for _, badAuth := range []string{"", "Basic dXNlcjpwYXNz", "Bearer invalid-token", fx.token} {
			resp := doRaw(rt.method, rt.path, fx.addr, badAuth, "application/json", nil, []byte("{}"))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s %s with auth %q: got status %d, want 401", rt.method, rt.path, badAuth, resp.StatusCode)
			}
		}
	}

	// Gate 5a: Content-Type application/json required on all POST and DELETE routes.
	mutating := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/_control/mounts"},
		{http.MethodDelete, "/_control/mounts"},
		{http.MethodPost, "/_control/reload"},
		{http.MethodPost, "/_control/shutdown"},
	}
	for _, rt := range mutating {
		for _, badCT := range []string{"", "text/plain", "application/x-www-form-urlencoded"} {
			resp := doRaw(rt.method, rt.path, fx.addr, "Bearer "+fx.token, badCT, nil, []byte("{}"))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnsupportedMediaType {
				t.Fatalf("%s %s with Content-Type %q: got status %d, want 415", rt.method, rt.path, badCT, resp.StatusCode)
			}
		}
	}

	// Gate 5b: body exceeding MaxControlBodyBytes (64KiB) rejected with 413.
	oversized := append([]byte(`{"path":"`), bytes.Repeat([]byte("a"), int(MaxControlBodyBytes)+128)...)
	oversized = append(oversized, []byte(`"}`)...)
	for _, path := range []string{"/_control/mounts", "/_control/shutdown"} {
		resp := doRaw(http.MethodPost, path, fx.addr, "Bearer "+fx.token, "application/json", nil, oversized)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("POST %s oversized body: got status %d, want 413", path, resp.StatusCode)
		}
	}

	// Invalid JSON / literal null / trailing tokens return 400.
	for _, badBody := range []string{"null", "{", `{"all":true} {"extra":1}`} {
		resp := doRaw(http.MethodPost, "/_control/mounts", fx.addr, "Bearer "+fx.token, "application/json; charset=utf-8", nil, []byte(badBody))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("POST /_control/mounts body %q: got status %d, want 400", badBody, resp.StatusCode)
		}
	}
}

func TestControlPlaneConcurrencyCap(t *testing.T) {
	sem := make(chan struct{}, MaxControlConcurrentConns)
	entered := make(chan struct{}, MaxControlConcurrentConns)
	release := make(chan struct{})

	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	})

	const token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const expectedHost = "127.0.0.1:42424"
	handler := controlAuthMiddleware(expectedHost, token, sem, inner)

	var wg sync.WaitGroup
	for i := 0; i < MaxControlConcurrentConns; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "http://"+expectedHost+"/_control/health", nil)
			req.Host = expectedHost
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("in-flight slot got status %d, want 200", rec.Code)
			}
		}()
	}

	for i := 0; i < MaxControlConcurrentConns; i++ {
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			close(release)
			t.Fatalf("timed out waiting for %d concurrent requests to enter handler", MaxControlConcurrentConns)
		}
	}

	// The 33rd authenticated request must fail immediately with 503.
	overflowReq := httptest.NewRequest(http.MethodGet, "http://"+expectedHost+"/_control/health", nil)
	overflowReq.Host = expectedHost
	overflowReq.Header.Set("Authorization", "Bearer "+token)
	overflowRec := httptest.NewRecorder()
	handler.ServeHTTP(overflowRec, overflowReq)
	if overflowRec.Code != http.StatusServiceUnavailable {
		close(release)
		t.Fatalf("33rd concurrent request got status %d, want 503", overflowRec.Code)
	}

	// Unauthenticated requests must be rejected before semaphore acquisition (401, not 503).
	unauthReq := httptest.NewRequest(http.MethodGet, "http://"+expectedHost+"/_control/health", nil)
	unauthReq.Host = expectedHost
	unauthRec := httptest.NewRecorder()
	handler.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		close(release)
		t.Fatalf("unauthenticated request under full concurrency got status %d, want 401", unauthRec.Code)
	}

	close(release)
	wg.Wait()

	// After release, requests succeed again.
	afterReq := httptest.NewRequest(http.MethodGet, "http://"+expectedHost+"/_control/health", nil)
	afterReq.Host = expectedHost
	afterReq.Header.Set("Authorization", "Bearer "+token)
	afterRec := httptest.NewRecorder()
	handler.ServeHTTP(afterRec, afterReq)
	if afterRec.Code != http.StatusOK {
		t.Fatalf("post-release request got status %d, want 200", afterRec.Code)
	}
}

func TestControlClientIgnoresHTTPProxy(t *testing.T) {
	fx := startTestControlServer(t)

	var proxyHits atomic.Int32
	trapProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		http.Error(w, "proxy must never be contacted", http.StatusBadGateway)
	}))
	defer trapProxy.Close()

	t.Setenv("HTTP_PROXY", trapProxy.URL)
	t.Setenv("HTTPS_PROXY", trapProxy.URL)
	t.Setenv("http_proxy", trapProxy.URL)
	t.Setenv("https_proxy", trapProxy.URL)

	client := NewClient()
	tr, ok := client.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", client.httpClient.Transport)
	}
	if tr.Proxy != nil {
		t.Fatalf("expected Transport.Proxy == nil, got non-nil")
	}

	health, err := client.Health(context.Background(), fx.state)
	if err != nil {
		t.Fatalf("Client.Health failed with HTTP_PROXY set: %v", err)
	}
	if health.InstanceID != fx.state.InstanceID {
		t.Fatalf("health.InstanceID = %q, want %q", health.InstanceID, fx.state.InstanceID)
	}
	if hits := proxyHits.Load(); hits != 0 {
		t.Fatalf("trap proxy received %d requests, want 0", hits)
	}
}

func TestControlPlaneCRUDPersistenceAndShutdown(t *testing.T) {
	fx := startTestControlServer(t)
	client := NewClient()
	ctx := context.Background()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>hello</h1>"), 0644); err != nil {
		t.Fatalf("write index.html: %v", err)
	}

	// Serve shared mount -> writes mounts.json.
	sharedRes, err := client.Serve(ctx, fx.state, mount.ServeRequest{Path: dir, Name: "docs"})
	if err != nil {
		t.Fatalf("Serve shared: %v", err)
	}
	if sharedRes.Isolated || sharedRes.Lifetime != mount.LifetimeDaemon {
		t.Fatalf("unexpected shared result: %+v", sharedRes)
	}

	mountsPath := filepath.Join(fx.stateDir, "mounts.json")
	infoBeforeIso, err := os.Stat(mountsPath)
	if err != nil {
		t.Fatalf("expected mounts.json after shared Serve: %v", err)
	}
	rawBeforeIso, err := os.ReadFile(mountsPath)
	if err != nil {
		t.Fatalf("read mounts.json: %v", err)
	}

	// Serve isolated mount for same dir -> zero mounts.json writes.
	isoTrue := true
	isoRes, err := client.Serve(ctx, fx.state, mount.ServeRequest{Path: dir, Isolated: &isoTrue})
	if err != nil {
		t.Fatalf("Serve isolated: %v", err)
	}
	if !isoRes.Isolated || isoRes.Lifetime != mount.LifetimeSession {
		t.Fatalf("unexpected isolated result: %+v", isoRes)
	}
	infoAfterIso, err := os.Stat(mountsPath)
	if err != nil {
		t.Fatalf("stat mounts.json after isolated serve: %v", err)
	}
	rawAfterIso, err := os.ReadFile(mountsPath)
	if err != nil {
		t.Fatalf("read mounts.json after isolated serve: %v", err)
	}
	if !infoAfterIso.ModTime().Equal(infoBeforeIso.ModTime()) || !bytes.Equal(rawAfterIso, rawBeforeIso) {
		t.Fatalf("isolated mount mutated mounts.json")
	}

	// List returns both mounts.
	listed, err := client.List(ctx, fx.state)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(listed.Mounts) != 2 || listed.Lifetime != mount.LifetimeDaemon {
		t.Fatalf("unexpected ListResponse: %+v", listed)
	}

	// Reload by mount ID.
	reloaded, err := client.Reload(ctx, fx.state, sharedRes.MountID, false)
	if err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if reloaded.Matched != 1 {
		t.Fatalf("Reload matched = %d, want 1", reloaded.Matched)
	}

	// Forgiving stop on absent target returns Stopped: false without error.
	absentStop, err := client.Stop(ctx, fx.state, "does-not-exist", false)
	if err != nil {
		t.Fatalf("Stop absent target returned error: %v", err)
	}
	if absentStop.Stopped || len(absentStop.Removed) != 0 {
		t.Fatalf("unexpected absent StopResponse: %+v", absentStop)
	}

	// Ambiguous path stop returns CodeAmbiguousTarget (HTTP 409).
	_, err = client.Stop(ctx, fx.state, dir, false)
	if security.CodeOf(err) != security.CodeAmbiguousTarget {
		t.Fatalf("ambiguous stop error = %v, want code %s", err, security.CodeAmbiguousTarget)
	}

	// Shutdown with only_if_idle=true must be rejected with ErrDaemonBusy (HTTP 409).
	if err := client.Shutdown(ctx, fx.state, true); !errors.Is(err, ErrDaemonBusy) {
		t.Fatalf("Shutdown(onlyIfIdle=true) with active mounts: got %v, want ErrDaemonBusy", err)
	}
	select {
	case <-fx.shutdownCh:
		t.Fatalf("shutdownCh signaled while daemon had active mounts")
	default:
	}

	// Stop all mounts -> updates mounts.json to empty array.
	stopAll, err := client.Stop(ctx, fx.state, "", true)
	if err != nil {
		t.Fatalf("Stop all: %v", err)
	}
	if !stopAll.Stopped || len(stopAll.Removed) != 2 {
		t.Fatalf("unexpected Stop all response: %+v", stopAll)
	}

	_, persistedAfterStop, quarantined, err := LoadMountsFile(fx.stateDir)
	if err != nil || quarantined != "" {
		t.Fatalf("LoadMountsFile after stop: err=%v quarantined=%q", err, quarantined)
	}
	if len(persistedAfterStop) != 0 {
		t.Fatalf("expected 0 persisted mounts after stop all, got %d", len(persistedAfterStop))
	}

	// Shutdown with only_if_idle=true now succeeds and signals shutdownCh.
	if err := client.Shutdown(ctx, fx.state, true); err != nil {
		t.Fatalf("Shutdown(onlyIfIdle=true) when idle failed: %v", err)
	}
	select {
	case <-fx.shutdownCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected shutdownCh to be signaled")
	}

	// Verify audit log never leaked the bearer token.
	_ = fx.logger.Close()
	logData, err := os.ReadFile(filepath.Join(fx.stateDir, "daemon.log"))
	if err != nil {
		t.Fatalf("read daemon.log: %v", err)
	}
	if strings.Contains(string(logData), fx.token) {
		t.Fatalf("daemon.log leaked control plane bearer token")
	}
}

func TestControlPlaneConcurrentSharedMountPersistence(t *testing.T) {
	fx := startTestControlServer(t)
	client := NewClient()
	ctx := context.Background()

	const workers = 12
	dirs := make([]string, workers)
	for i := 0; i < workers; i++ {
		dirs[i] = t.TempDir()
		if err := os.WriteFile(filepath.Join(dirs[i], "page.txt"), []byte(fmt.Sprintf("dir-%d", i)), 0644); err != nil {
			t.Fatalf("write page.txt: %v", err)
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(dir string) {
			defer wg.Done()
			_, err := client.Serve(ctx, fx.state, mount.ServeRequest{Path: dir})
			if err != nil {
				errCh <- err
			}
		}(dirs[i])
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent Serve failed: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(fx.stateDir, "mounts.json"))
	if err != nil {
		t.Fatalf("read mounts.json: %v", err)
	}
	var mf MountsFile
	if err := json.Unmarshal(raw, &mf); err != nil {
		t.Fatalf("unmarshal mounts.json: %v", err)
	}
	if len(mf.Mounts) != workers {
		t.Fatalf("persisted mounts = %d, want %d (stale snapshot race detected)", len(mf.Mounts), workers)
	}
}

func TestClientProbeRejectsImpostorResponses(t *testing.T) {
	const (
		wantInstanceID = "0123456789abcdef0123456789abcdef"
		wantToken      = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	)

	var body atomic.Value
	body.Store("")

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body.Load().(string))
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	addr := ln.Addr().String()
	client := NewClient()
	ctx := context.Background()

	writeState := func(st DaemonState) string {
		t.Helper()
		dir := t.TempDir()
		if err := WriteDaemonState(dir, st); err != nil {
			t.Fatalf("WriteDaemonState: %v", err)
		}
		return dir
	}

	validState := DaemonState{
		PID:         os.Getpid(),
		InstanceID:  wantInstanceID,
		Version:     "4.0.0-test",
		ControlAddr: addr,
		DataURL:     "http://127.0.0.1:19012",
		Token:       wantToken,
	}

	cases := []struct {
		name  string
		state DaemonState
		resp  string
	}{
		{
			name:  "empty body 200 OK",
			state: validState,
			resp:  "",
		},
		{
			name:  "whitespace-only body 200 OK",
			state: validState,
			resp:  "   \n\t ",
		},
		{
			name:  "empty JSON object 200 OK",
			state: validState,
			resp:  "{}",
		},
		{
			name:  "wrong instance_id",
			state: validState,
			resp:  fmt.Sprintf(`{"instance_id":"wrong-instance","control_addr":%q}`, addr),
		},
		{
			name:  "wrong control_addr",
			state: validState,
			resp:  fmt.Sprintf(`{"instance_id":%q,"control_addr":"127.0.0.1:1"}`, wantInstanceID),
		},
		{
			name: "missing state instance_id",
			state: DaemonState{
				PID:         os.Getpid(),
				InstanceID:  "",
				Version:     "4.0.0-test",
				ControlAddr: addr,
				DataURL:     "http://127.0.0.1:19012",
				Token:       wantToken,
			},
			resp: fmt.Sprintf(`{"instance_id":"","control_addr":%q}`, addr),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body.Store(tc.resp)
			stateDir := writeState(tc.state)
			health, _, err := client.Probe(ctx, stateDir)
			if err == nil {
				t.Fatalf("Probe accepted impostor response %q: got health=%+v", tc.resp, health)
			}
		})
	}

	// Verify doJSON fails closed directly on empty 200 OK when decoding a response.
	body.Store("")
	if _, err := client.Health(ctx, &validState); err == nil {
		t.Fatalf("Health accepted empty 200 OK body, expected error")
	}

	// Verify matching instance_id and control_addr succeeds.
	body.Store(fmt.Sprintf(`{"instance_id":%q,"control_addr":%q,"version":"4.0.0-test"}`, wantInstanceID, addr))
	stateDir := writeState(validState)
	health, st, err := client.Probe(ctx, stateDir)
	if err != nil {
		t.Fatalf("Probe rejected matching health response: %v", err)
	}
	if health.InstanceID != wantInstanceID || health.ControlAddr != addr || st.InstanceID != wantInstanceID {
		t.Fatalf("unexpected Probe result: health=%+v state=%+v", health, st)
	}
}

func TestControlPlaneRollsBackRegistryOnSaveMountsFailure(t *testing.T) {
	fix := startTestControlServer(t)
	client := NewClient()

	workDir1 := filepath.Join(t.TempDir(), "site1")
	workDir2 := filepath.Join(t.TempDir(), "site2")
	if err := os.MkdirAll(workDir1, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workDir2, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir1, "index.html"), []byte("1"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir2, "index.html"), []byte("2"), 0644); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	res1, err := client.Serve(ctx, fix.state, mount.ServeRequest{Path: workDir1})
	if err != nil {
		t.Fatalf("initial Serve(site1): %v", err)
	}

	// Sabotage mounts.json by replacing it with a non-empty directory so atomic rename fails.
	mountsPath := filepath.Join(fix.stateDir, "mounts.json")
	if err := os.Remove(mountsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(mountsPath, "blocker"), 0755); err != nil {
		t.Fatal(err)
	}

	// Serve failure must roll back site2 from live registry.
	if _, err := client.Serve(ctx, fix.state, mount.ServeRequest{Path: workDir2}); err == nil {
		t.Fatalf("expected Serve(site2) to fail when mounts.json cannot be saved")
	}
	listAfterServeFail, err := client.List(ctx, fix.state)
	if err != nil {
		t.Fatalf("List after failed serve: %v", err)
	}
	if len(listAfterServeFail.Mounts) != 1 || listAfterServeFail.Mounts[0].ID != res1.MountID {
		t.Fatalf("registry did not roll back failed serve: mounts=%+v", listAfterServeFail.Mounts)
	}

	// Stop failure must roll back site1 removal in live registry.
	if _, err := client.Stop(ctx, fix.state, res1.MountID, false); err == nil {
		t.Fatalf("expected Stop(site1) to fail when mounts.json cannot be saved")
	}
	listAfterStopFail, err := client.List(ctx, fix.state)
	if err != nil {
		t.Fatalf("List after failed stop: %v", err)
	}
	if len(listAfterStopFail.Mounts) != 1 || listAfterStopFail.Mounts[0].ID != res1.MountID {
		t.Fatalf("registry did not roll back failed stop: mounts=%+v", listAfterStopFail.Mounts)
	}

	// Restore mounts.json writability and verify retry succeeds cleanly.
	if err := os.RemoveAll(mountsPath); err != nil {
		t.Fatal(err)
	}
	stopResp, err := client.Stop(ctx, fix.state, res1.MountID, false)
	if err != nil || !stopResp.Stopped {
		t.Fatalf("Stop retry after restoring mounts.json: resp=%+v err=%v", stopResp, err)
	}
}
