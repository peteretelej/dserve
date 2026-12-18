package watch

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type sseClient struct {
	resp    *http.Response
	cancel  context.CancelFunc
	reloads chan struct{}
	done    chan struct{}
	readErr error
}

func connectSSE(t *testing.T, url string) *sseClient {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		cancel()
		t.Fatalf("new SSE request: %v", err)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatalf("SSE connect failed: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("SSE status = %d, want 200", resp.StatusCode)
	}

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, ": connected") {
		_ = resp.Body.Close()
		cancel()
		t.Fatalf("expected initial connected comment, got (%q, %v)", line, err)
	}

	c := &sseClient{
		resp:    resp,
		cancel:  cancel,
		reloads: make(chan struct{}, 16),
		done:    make(chan struct{}),
	}
	go func() {
		defer close(c.done)
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				if readErr != io.EOF {
					c.readErr = readErr
				}
				return
			}
			if strings.TrimSpace(line) == "data: reload" {
				select {
				case c.reloads <- struct{}{}:
				default:
				}
			}
		}
	}()
	return c
}

func (c *sseClient) close() {
	c.cancel()
	_ = c.resp.Body.Close()
	<-c.done
}

func (c *sseClient) waitReload(timeout time.Duration) (bool, error) {
	select {
	case <-c.reloads:
		return true, nil
	case <-c.done:
		return false, c.readErr
	case <-time.After(timeout):
		return false, nil
	}
}

func (c *sseClient) waitClosed(timeout time.Duration) (bool, error) {
	select {
	case <-c.done:
		return true, c.readErr
	case <-time.After(timeout):
		return false, nil
	}
}

func waitUntil(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond()
}

func assertNoCORSHeaders(t *testing.T, h http.Header) {
	t.Helper()
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			t.Errorf("unexpected CORS header %q: %v", k, h.Values(k))
		}
	}
}

func TestParsePatterns(t *testing.T) {
	t.Parallel()

	tests := []struct {
		input    string
		expected []string
	}{
		{"*", []string{"*"}},
		{"*.html,*.css,*.js", []string{"*.html", "*.css", "*.js"}},
		{"*.html, *.css, *.js", []string{"*.html", "*.css", "*.js"}},
		{"", []string{"*"}},
		{"  ", []string{"*"}},
	}

	for _, tc := range tests {
		got := ParsePatterns(tc.input)
		if len(got) != len(tc.expected) {
			t.Errorf("ParsePatterns(%q) = %v, want %v", tc.input, got, tc.expected)
			continue
		}
		for i := range got {
			if got[i] != tc.expected[i] {
				t.Errorf("ParsePatterns(%q)[%d] = %q, want %q", tc.input, i, got[i], tc.expected[i])
			}
		}
	}
}

func TestMatchesPattern(t *testing.T) {
	t.Parallel()

	tests := []struct {
		patterns []string
		filename string
		expected bool
	}{
		{[]string{"*"}, "test.html", true},
		{[]string{"*"}, "test.css", true},
		{[]string{"*.html"}, "test.html", true},
		{[]string{"*.html"}, "test.css", false},
		{[]string{"*.html", "*.css"}, "test.css", true},
		{[]string{"*.html", "*.css"}, "test.js", false},
		{[]string{"*.html", "*.css", "*.js"}, "app.js", true},
	}

	for _, tc := range tests {
		got := matchesPattern(tc.patterns, tc.filename)
		if got != tc.expected {
			t.Errorf("matchesPattern(%v, %q) = %v, want %v", tc.patterns, tc.filename, got, tc.expected)
		}
	}
}

func TestSSEEndpoint(t *testing.T) {
	t.Parallel()

	lr, err := NewLegacy("*")
	if err != nil {
		t.Fatal(err)
	}
	defer lr.Close()

	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/__livereload", nil).WithContext(ctx)
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		lr.ServeHTTP(rec, req)
		close(done)
	}()

	if !waitUntil(time.Second, func() bool { return lr.hub.ClientCount(legacyMountID) == 1 }) {
		cancel()
		<-done
		t.Fatal("timed out waiting for SSE subscriber registration")
	}

	lr.Notify()
	time.Sleep(30 * time.Millisecond)

	cancel()
	<-done

	result := rec.Body.String()
	if !strings.Contains(result, "data: reload") {
		t.Errorf("expected SSE response to contain 'data: reload', got %q", result)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("expected Content-Type 'text/event-stream', got %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-cache, no-store" {
		t.Errorf("expected Cache-Control 'no-cache, no-store', got %q", cc)
	}
	assertNoCORSHeaders(t, rec.Header())
}

func TestSSEClearsWriteTimeout(t *testing.T) {
	t.Parallel()

	lr, err := NewLegacy("*")
	if err != nil {
		t.Fatal(err)
	}
	defer lr.Close()

	srv := httptest.NewUnstartedServer(lr)
	srv.Config.WriteTimeout = 80 * time.Millisecond
	srv.Start()
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/__livereload", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("SSE connect failed: %v", err)
	}
	defer resp.Body.Close()

	assertNoCORSHeaders(t, resp.Header)

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, ": connected") {
		t.Fatalf("expected initial connected comment, got (%q, %v)", line, err)
	}

	time.Sleep(150 * time.Millisecond)
	lr.Notify()

	found := false
	for range 5 {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("SSE read failed after WriteTimeout elapsed: %v", err)
		}
		if strings.TrimSpace(line) == "data: reload" {
			found = true
			break
		}
	}
	if !found {
		t.Error("did not receive reload event after WriteTimeout elapsed")
	}
}

func TestWatchHubLazyRefcountingTeardownAndUnregister(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	hub := NewWatchHubWithTiming(120*time.Millisecond, 30*time.Millisecond)
	defer hub.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/events/")
		hub.ServeMountSSE(id, w, r)
	}))
	defer srv.Close()

	// Unregistered mount returns 404 on HEAD and GET.
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		req, _ := http.NewRequest(method, srv.URL+"/events/m1", nil)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("%s unregistered mount failed: %v", method, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s unregistered mount status = %d, want 404", method, resp.StatusCode)
		}
	}

	// Registering a mount creates 0 OS watches.
	hub.Register(MountSpec{ID: "m1", CanonicalDir: dir})
	if got := hub.ActiveWatchCount(); got != 0 {
		t.Fatalf("ActiveWatchCount after Register = %d, want 0", got)
	}
	if got := hub.ClientCount("m1"); got != 0 {
		t.Fatalf("ClientCount after Register = %d, want 0", got)
	}

	// HEAD on active mount returns 200 with Cache-Control: no-store and still 0 OS watches.
	headReq, _ := http.NewRequest(http.MethodHead, srv.URL+"/events/m1", nil)
	headResp, err := srv.Client().Do(headReq)
	if err != nil {
		t.Fatalf("HEAD registered mount failed: %v", err)
	}
	_ = headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD registered mount status = %d, want 200", headResp.StatusCode)
	}
	if cc := headResp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("HEAD Cache-Control = %q, want no-store", cc)
	}
	if got := hub.ActiveWatchCount(); got != 0 {
		t.Fatalf("ActiveWatchCount after HEAD = %d, want 0", got)
	}

	// First SSE client attaches watches (0 -> 1).
	c1 := connectSSE(t, srv.URL+"/events/m1")
	assertNoCORSHeaders(t, c1.resp.Header)
	if cc := c1.resp.Header.Get("Cache-Control"); cc != "no-cache, no-store" {
		t.Errorf("SSE Cache-Control = %q, want no-cache, no-store", cc)
	}
	if got := hub.ActiveWatchCount(); got != 1 {
		c1.close()
		t.Fatalf("ActiveWatchCount with 1 SSE client = %d, want 1", got)
	}
	if got := hub.ClientCount("m1"); got != 1 {
		c1.close()
		t.Fatalf("ClientCount with 1 SSE client = %d, want 1", got)
	}

	// Disconnect and reconnect within grace window cancels teardown.
	c1.close()
	if !waitUntil(time.Second, func() bool { return hub.ClientCount("m1") == 0 }) {
		t.Fatal("ClientCount did not drop to 0 after disconnect")
	}
	time.Sleep(40 * time.Millisecond)
	if got := hub.ActiveWatchCount(); got != 1 {
		t.Fatalf("ActiveWatchCount during grace window = %d, want 1", got)
	}

	c2 := connectSSE(t, srv.URL+"/events/m1")
	// Wait past the original grace deadline to confirm teardown was canceled.
	time.Sleep(180 * time.Millisecond)
	if got := hub.ActiveWatchCount(); got != 1 {
		c2.close()
		t.Fatalf("ActiveWatchCount after reconnect inside grace = %d, want 1", got)
	}

	// Disconnect c2 and wait for grace teardown to drop ActiveWatchCount back to 0.
	c2.close()
	if !waitUntil(time.Second, func() bool { return hub.ActiveWatchCount() == 0 }) {
		t.Fatalf("ActiveWatchCount did not drop to 0 after grace teardown; got %d", hub.ActiveWatchCount())
	}

	// Reconnect and verify Unregister terminates connected SSE client cleanly and returns 404 thereafter.
	c3 := connectSSE(t, srv.URL+"/events/m1")
	defer c3.close()
	if got := hub.ActiveWatchCount(); got != 1 {
		t.Fatalf("ActiveWatchCount after reconnect = %d, want 1", got)
	}

	hub.Unregister("m1")

	closed, readErr := c3.waitClosed(2 * time.Second)
	if !closed {
		t.Fatal("SSE subscriber did not exit promptly after Unregister")
	}
	if readErr != nil {
		t.Fatalf("SSE stream read after Unregister returned error: %v", readErr)
	}

	if got := hub.ActiveWatchCount(); got != 0 {
		t.Fatalf("ActiveWatchCount after Unregister = %d, want 0", got)
	}

	headAfterReq, _ := http.NewRequest(http.MethodHead, srv.URL+"/events/m1", nil)
	headAfterResp, err := srv.Client().Do(headAfterReq)
	if err != nil {
		t.Fatalf("HEAD after Unregister failed: %v", err)
	}
	_ = headAfterResp.Body.Close()
	if headAfterResp.StatusCode != http.StatusNotFound {
		t.Fatalf("HEAD after Unregister status = %d, want 404", headAfterResp.StatusCode)
	}
}

type nonFlusherWriter struct {
	header http.Header
	code   int
}

func (w *nonFlusherWriter) Header() http.Header         { return w.header }
func (w *nonFlusherWriter) WriteHeader(statusCode int)  { w.code = statusCode }
func (w *nonFlusherWriter) Write(b []byte) (int, error) { return len(b), nil }

func TestServeMountSSENonFlusherAndMethodNotAllowed(t *testing.T) {
	t.Parallel()

	hub := NewWatchHub()
	defer hub.Close()
	hub.Register(MountSpec{ID: "m1"})

	nf := &nonFlusherWriter{header: make(http.Header)}
	req := httptest.NewRequest(http.MethodGet, "/events/m1", nil)
	hub.ServeMountSSE("m1", nf, req)
	if nf.code != http.StatusInternalServerError {
		t.Errorf("non-flusher status = %d, want 500", nf.code)
	}

	rec := httptest.NewRecorder()
	postReq := httptest.NewRequest(http.MethodPost, "/events/m1", nil)
	hub.ServeMountSSE("m1", rec, postReq)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST SSE status = %d, want 405", rec.Code)
	}
}

func TestSingleFileAtomicRenameWatchAndExplicitReload(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	target := filepath.Join(dir, "report.html")
	sibling := filepath.Join(dir, "other.html")
	if err := os.WriteFile(target, []byte("<html><body>v1</body></html>"), 0644); err != nil {
		t.Fatal(err)
	}

	hub := NewWatchHubWithTiming(100*time.Millisecond, 40*time.Millisecond)
	defer hub.Close()
	hub.Register(MountSpec{
		ID:           "file-mount",
		CanonicalDir: dir,
		FileBase:     "report.html",
	})

	if n := hub.Reload("file-mount"); n != 0 {
		t.Fatalf("Reload with 0 clients = %d, want 0", n)
	}
	if n := hub.Reload("unknown"); n != 0 {
		t.Fatalf("Reload unknown mount = %d, want 0", n)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeMountSSE("file-mount", w, r)
	}))
	defer srv.Close()

	c1 := connectSSE(t, srv.URL)
	defer c1.close()
	c2 := connectSSE(t, srv.URL)
	defer c2.close()

	// Explicit Reload notifies both connected clients and returns exact count.
	if n := hub.Reload("file-mount"); n != 2 {
		t.Fatalf("Reload with 2 clients = %d, want 2", n)
	}
	for i, c := range []*sseClient{c1, c2} {
		ok, err := c.waitReload(time.Second)
		if err != nil || !ok {
			t.Fatalf("client %d did not receive explicit reload: ok=%v err=%v", i+1, ok, err)
		}
	}

	// Editing a sibling file must NOT trigger reload on the single-file mount.
	if err := os.WriteFile(sibling, []byte("<html><body>sibling</body></html>"), 0644); err != nil {
		t.Fatal(err)
	}
	if ok, err := c1.waitReload(200 * time.Millisecond); err != nil || ok {
		t.Fatalf("unexpected reload from sibling write: ok=%v err=%v", ok, err)
	}

	// Atomic write-temp + rename replacing target file MUST trigger reload.
	tmpFile := filepath.Join(dir, "report.html.tmp")
	if err := os.WriteFile(tmpFile, []byte("<html><body>v2</body></html>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpFile, target); err != nil {
		t.Fatal(err)
	}

	ok, err := c1.waitReload(2 * time.Second)
	if err != nil || !ok {
		t.Fatalf("expected reload after atomic rename save: ok=%v err=%v", ok, err)
	}
}

func TestFileWatcher(t *testing.T) {
	t.Parallel()

	tmpDir := t.TempDir()

	lr, err := NewLegacy("*.html")
	if err != nil {
		t.Fatal(err)
	}
	defer lr.Close()

	if err := lr.Watch(tmpDir); err != nil {
		t.Fatal(err)
	}
	lr.Start()

	srv := httptest.NewServer(lr)
	defer srv.Close()

	client := connectSSE(t, srv.URL+"/__livereload")
	defer client.close()

	testFile := filepath.Join(tmpDir, "test.html")
	if err := os.WriteFile(testFile, []byte("<html></html>"), 0644); err != nil {
		t.Fatal(err)
	}

	ok, err := client.waitReload(2 * time.Second)
	if err != nil || !ok {
		t.Fatalf("expected notification for file change: ok=%v err=%v", ok, err)
	}
}

func TestFileWatcherDotPrefixedRoot(t *testing.T) {
	t.Parallel()

	dotRoot := filepath.Join(t.TempDir(), ".site")
	if err := os.MkdirAll(filepath.Join(dotRoot, ".git"), 0755); err != nil {
		t.Fatal(err)
	}

	lr, err := NewLegacy("*.html")
	if err != nil {
		t.Fatal(err)
	}
	defer lr.Close()

	if err := lr.Watch(dotRoot); err != nil {
		t.Fatal(err)
	}
	lr.Start()

	srv := httptest.NewServer(lr)
	defer srv.Close()

	client := connectSSE(t, srv.URL+"/__livereload")
	defer client.close()

	// Changes inside .git child dir must be ignored.
	if err := os.WriteFile(filepath.Join(dotRoot, ".git", "ignored.html"), []byte("nope"), 0644); err != nil {
		t.Fatal(err)
	}
	if ok, err := client.waitReload(200 * time.Millisecond); err != nil || ok {
		t.Fatalf("unexpected reload for file inside .git: ok=%v err=%v", ok, err)
	}

	// Changes in dot-prefixed root dir itself MUST trigger reload.
	if err := os.WriteFile(filepath.Join(dotRoot, "index.html"), []byte("<html></html>"), 0644); err != nil {
		t.Fatal(err)
	}
	if ok, err := client.waitReload(2 * time.Second); err != nil || !ok {
		t.Fatalf("expected notification for dot-prefixed root dir: ok=%v err=%v", ok, err)
	}
}

func TestDynamicSubdirWatchAndSymlinkIgnored(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	outside := t.TempDir()

	hub := NewWatchHubWithTiming(100*time.Millisecond, 40*time.Millisecond)
	defer hub.Close()
	hub.Register(MountSpec{ID: "m1", CanonicalDir: root, Patterns: []string{"*.html"}})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeMountSSE("m1", w, r)
	}))
	defer srv.Close()

	client := connectSSE(t, srv.URL)
	defer client.close()

	// Create a new real subdirectory after watch started and write inside it.
	sub := filepath.Join(root, "docs")
	if err := os.Mkdir(sub, 0755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(sub, "page.html"), []byte("<p>hi</p>"), 0644); err != nil {
		t.Fatal(err)
	}
	if ok, err := client.waitReload(2 * time.Second); err != nil || !ok {
		t.Fatalf("expected reload for file inside newly created subdir: ok=%v err=%v", ok, err)
	}

	// Create a symlinked directory pointing outside root; edits outside must NOT trigger reload.
	linkPath := filepath.Join(root, "escape")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Skipf("symlink creation unavailable in this environment: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(outside, "secret.html"), []byte("outside"), 0644); err != nil {
		t.Fatal(err)
	}
	if ok, err := client.waitReload(250 * time.Millisecond); err != nil || ok {
		t.Fatalf("symlinked outside directory must never trigger watch reload: ok=%v err=%v", ok, err)
	}
}

func TestWatchDirCapInvokesOnWarnOnce(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	for i := range MaxWatchedDirsPerMount + 5 {
		if err := os.Mkdir(filepath.Join(root, fmt.Sprintf("d%04d", i)), 0755); err != nil {
			t.Fatal(err)
		}
	}

	var warnCount atomic.Int32
	hub := NewWatchHubWithTiming(100*time.Millisecond, 30*time.Millisecond)
	hub.OnWarn = func(mountID, msg string) {
		if mountID == "capped" && strings.Contains(msg, strconv.Itoa(MaxWatchedDirsPerMount)) {
			warnCount.Add(1)
		}
	}
	defer hub.Close()
	hub.Register(MountSpec{ID: "capped", CanonicalDir: root})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeMountSSE("capped", w, r)
	}))
	defer srv.Close()

	client := connectSSE(t, srv.URL)
	defer client.close()

	if got := warnCount.Load(); got != 1 {
		t.Errorf("OnWarn count = %d, want 1", got)
	}

	// Stream remains functional even after cap warning.
	if n := hub.Reload("capped"); n != 1 {
		t.Fatalf("Reload after cap = %d, want 1", n)
	}
	if ok, err := client.waitReload(time.Second); err != nil || !ok {
		t.Fatalf("SSE stream should remain usable after cap warning: ok=%v err=%v", ok, err)
	}
}

func TestCloseStopsDebouncer(t *testing.T) {
	t.Parallel()

	hub := NewWatchHubWithTiming(100*time.Millisecond, 150*time.Millisecond)
	hub.Register(MountSpec{ID: "m1"})

	ch := make(chan struct{}, 1)
	hub.mu.Lock()
	entry := hub.mounts["m1"]
	entry.clients[ch] = struct{}{}
	gen := entry.watcherGen
	hub.mu.Unlock()

	hub.scheduleDebounce("m1", gen)
	if err := hub.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-ch:
		t.Error("debouncer fired after Close()")
	case <-time.After(250 * time.Millisecond):
	}
}

func TestLegacyWatchRejectsMissingDir(t *testing.T) {
	t.Parallel()

	lr, err := NewLegacy("*")
	if err != nil {
		t.Fatal(err)
	}
	defer lr.Close()

	if err := lr.Watch(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Fatal("expected error watching non-existent directory")
	}

	filePath := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(filePath, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := lr.Watch(filePath); err == nil {
		t.Fatal("expected error watching regular file via LegacyLiveReload.Watch")
	}
}

func TestScriptInjectionAndExtensionAgnostic(t *testing.T) {
	t.Parallel()

	eventsPath := "/m/abc123/__dserve_events"
	htmlHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!DOCTYPE html><html><body><h1>Rendered</h1></body></html>"))
	})

	wrapped := Middleware(htmlHandler, eventsPath, true)

	for _, target := range []string{"/README.md", "/notes.markdown", "/index.html", "/page.htm", "/app/users/123"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, target, nil)
			rec := httptest.NewRecorder()
			wrapped.ServeHTTP(rec, req)

			body := rec.Body.String()
			if !strings.Contains(body, `const url = "/m/abc123/__dserve_events";`) {
				t.Errorf("GET %s: missing mount-scoped events URL in body", target)
			}
			if !strings.Contains(body, "new EventSource(url)") {
				t.Errorf("GET %s: missing EventSource in body", target)
			}
			if !strings.Contains(body, "</script></body></html>") {
				t.Errorf("GET %s: expected script injected right before </body>", target)
			}
			if gotCL := rec.Header().Get("Content-Length"); gotCL != strconv.Itoa(len(body)) {
				t.Errorf("GET %s: Content-Length = %q, want %d", target, gotCL, len(body))
			}
		})
	}
}

func TestScriptInjectionCaseInsensitiveAndUnicode(t *testing.T) {
	t.Parallel()

	// Turkish dotted capital I (U+0130) expands byte length under strings/bytes.ToLower;
	// ASCII-only folding must preserve exact UTF-8 byte offsets.
	raw := "<html><BODY><p>İstanbul ß 🎉</p></BODY></HTML>"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(raw))
	})

	wrapped := Middleware(handler, "/__livereload", true)
	req := httptest.NewRequest(http.MethodGet, "/unicode.html", nil)
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "<p>İstanbul ß 🎉</p><script>") {
		t.Errorf("script injected at wrong offset on multibyte UTF-8 input: %q", body)
	}
	if !strings.HasSuffix(body, "</script></BODY></HTML>") {
		t.Errorf("closing tags not preserved: %q", body)
	}
	if gotCL := rec.Header().Get("Content-Length"); gotCL != strconv.Itoa(len(body)) {
		t.Errorf("Content-Length = %q, want %d", gotCL, len(body))
	}
}

func TestScriptInjectionBypasses(t *testing.T) {
	t.Parallel()

	htmlBody := "<html><body>hello</body></html>"
	htmlHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(htmlBody))
	})

	t.Run("nolive query param", func(t *testing.T) {
		t.Parallel()
		wrapped := Middleware(htmlHandler, "/m/1/__dserve_events", true)
		req := httptest.NewRequest(http.MethodGet, "/index.html?_dserve_nolive=1", nil)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		if rec.Body.String() != htmlBody {
			t.Errorf("_dserve_nolive=1 should skip injection, got %q", rec.Body.String())
		}
	})

	t.Run("disabled middleware", func(t *testing.T) {
		t.Parallel()
		wrapped := Middleware(htmlHandler, "/m/1/__dserve_events", false)
		req := httptest.NewRequest(http.MethodGet, "/index.html", nil)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		if rec.Body.String() != htmlBody {
			t.Errorf("enabled=false should skip injection, got %q", rec.Body.String())
		}
	})

	t.Run("empty eventsPath", func(t *testing.T) {
		t.Parallel()
		wrapped := Middleware(htmlHandler, "", true)
		req := httptest.NewRequest(http.MethodGet, "/index.html", nil)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		if rec.Body.String() != htmlBody {
			t.Errorf("empty eventsPath should skip injection, got %q", rec.Body.String())
		}
	})

	t.Run("Range header", func(t *testing.T) {
		t.Parallel()
		wrapped := Middleware(htmlHandler, "/m/1/__dserve_events", true)
		req := httptest.NewRequest(http.MethodGet, "/index.html", nil)
		req.Header.Set("Range", "bytes=0-10")
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		if rec.Body.String() != htmlBody {
			t.Errorf("Range request should skip injection, got %q", rec.Body.String())
		}
	})

	t.Run("non-GET method", func(t *testing.T) {
		t.Parallel()
		wrapped := Middleware(htmlHandler, "/m/1/__dserve_events", true)
		req := httptest.NewRequest(http.MethodPost, "/index.html", nil)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		if rec.Body.String() != htmlBody {
			t.Errorf("POST request should skip injection, got %q", rec.Body.String())
		}
	})

	t.Run("non-HTML Content-Type", func(t *testing.T) {
		t.Parallel()
		jsonHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"test": true}`))
		})
		wrapped := Middleware(jsonHandler, "/__livereload", true)
		req := httptest.NewRequest(http.MethodGet, "/api/data.json", nil)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		if rec.Body.String() != `{"test": true}` {
			t.Errorf("non-HTML should not be modified, got %q", rec.Body.String())
		}
	})

	t.Run("Content-Encoding present", func(t *testing.T) {
		t.Parallel()
		encodedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write([]byte("raw-compressed"))
		})
		wrapped := Middleware(encodedHandler, "/__livereload", true)
		req := httptest.NewRequest(http.MethodGet, "/index.html", nil)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)
		if rec.Body.String() != "raw-compressed" {
			t.Errorf("already-encoded body should not be modified, got %q", rec.Body.String())
		}
	})

	t.Run("non-2xx and 204 responses", func(t *testing.T) {
		t.Parallel()
		for _, code := range []int{http.StatusNoContent, http.StatusNotFound} {
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(code)
				if code != http.StatusNoContent {
					_, _ = w.Write([]byte("<html><body>not found</body></html>"))
				}
			})
			wrapped := Middleware(h, "/__livereload", true)
			req := httptest.NewRequest(http.MethodGet, "/missing.html", nil)
			rec := httptest.NewRecorder()
			wrapped.ServeHTTP(rec, req)
			if strings.Contains(rec.Body.String(), "EventSource") {
				t.Errorf("status %d should skip injection", code)
			}
		}
	})
}

func TestScriptInjectionExtensionlessAndConcurrent(t *testing.T) {
	t.Parallel()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>hello</body></html>"))
	})
	wrapped := Middleware(handler, "/__livereload", true)

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/app/users/123", nil)
			rec := httptest.NewRecorder()
			wrapped.ServeHTTP(rec, req)
			if !strings.Contains(rec.Body.String(), "EventSource") {
				t.Error("missing injected script on SPA route")
			}
		}()
	}
	wg.Wait()
}

func TestScriptInjectionBufferCap(t *testing.T) {
	t.Parallel()

	largeHTML := "<html><body>" + strings.Repeat("a", 256) + "</body></html>"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(largeHTML[:50]))
		_, _ = w.Write([]byte(largeHTML[50:]))
	})

	wrapped := MiddlewareWithLimit(handler, "/__livereload", true, 64)

	req := httptest.NewRequest(http.MethodGet, "/big.html", nil)
	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("got status %d, want 200", rec.Code)
	}
	if rec.Body.String() != largeHTML {
		t.Errorf("oversized HTML altered or truncated: got len %d, want %d", rec.Body.Len(), len(largeHTML))
	}
	if strings.Contains(rec.Body.String(), "EventSource") {
		t.Error("oversized HTML exceeding cap should stream without injection")
	}
}

func TestRegisterReconcilesActiveMountTarget(t *testing.T) {
	t.Parallel()

	dirA := t.TempDir()
	dirB := t.TempDir()

	hub := NewWatchHubWithTiming(100*time.Millisecond, 40*time.Millisecond)
	defer hub.Close()
	hub.Register(MountSpec{ID: "m1", CanonicalDir: dirA, Patterns: []string{"*.html"}})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeMountSSE("m1", w, r)
	}))
	defer srv.Close()

	client := connectSSE(t, srv.URL)
	defer client.close()

	// Re-register mount to dirB while client is connected.
	hub.Register(MountSpec{ID: "m1", CanonicalDir: dirB, Patterns: []string{"*.html"}})

	// Old directory should no longer trigger reloads.
	if err := os.WriteFile(filepath.Join(dirA, "old.html"), []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if ok, err := client.waitReload(200 * time.Millisecond); err != nil || ok {
		t.Fatalf("unexpected reload from old dir after reconcile: ok=%v err=%v", ok, err)
	}

	// New directory should trigger reload.
	if err := os.WriteFile(filepath.Join(dirB, "new.html"), []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}
	if ok, err := client.waitReload(2 * time.Second); err != nil || !ok {
		t.Fatalf("expected reload from new dir after reconcile: ok=%v err=%v", ok, err)
	}
}

func TestRemoveAndRecreateSubdirWatch(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0755); err != nil {
		t.Fatal(err)
	}

	hub := NewWatchHubWithTiming(100*time.Millisecond, 40*time.Millisecond)
	defer hub.Close()
	hub.Register(MountSpec{ID: "m1", CanonicalDir: root, Patterns: []string{"*.html"}})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hub.ServeMountSSE("m1", w, r)
	}))
	defer srv.Close()

	client := connectSSE(t, srv.URL)
	defer client.close()

	if err := os.RemoveAll(sub); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)

	if err := os.Mkdir(sub, 0755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)

	if err := os.WriteFile(filepath.Join(sub, "recreated.html"), []byte("<p>ok</p>"), 0644); err != nil {
		t.Fatal(err)
	}
	if ok, err := client.waitReload(2 * time.Second); err != nil || !ok {
		t.Fatalf("expected reload in recreated subdir: ok=%v err=%v", ok, err)
	}
}

func TestScriptInjectionFallbackPlacement(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		input     string
		wantAfter string
	}{
		{"before closing html", "<html><p>no body</p></html>", "</script></html>"},
		{"append when no tags", "<p>fragment</p>", "</script>"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(tc.input))
			})
			wrapped := Middleware(h, "/__livereload", true)
			req := httptest.NewRequest(http.MethodGet, "/frag", nil)
			rec := httptest.NewRecorder()
			wrapped.ServeHTTP(rec, req)

			if !strings.HasSuffix(rec.Body.String(), tc.wantAfter) {
				t.Errorf("body = %q, want suffix %q", rec.Body.String(), tc.wantAfter)
			}
		})
	}
}

func TestLiveReloadScriptContent(t *testing.T) {
	t.Parallel()

	script := string(buildLiveReloadScript("/dserve/m/mount42/__dserve_events"))

	wantSnippets := []string{
		`const url = "/dserve/m/mount42/__dserve_events";`,
		"new EventSource(url)",
		"es.onopen = function(){ delay = 500; }",
		"if (e.data === 'reload') location.reload()",
		"es.close()",
		"fetch(url, { method: 'HEAD' })",
		"r.status === 404 || r.status === 410",
		"Math.min(delay * 2, 15000)",
		".catch(retry)",
	}
	for _, s := range wantSnippets {
		if !strings.Contains(script, s) {
			t.Errorf("script missing %q:\n%s", s, script)
		}
	}
	if strings.Contains(script, "setTimeout(function(){ location.reload(); }, 1000)") {
		t.Error("script must not contain legacy 1s error reload storm")
	}
}

func TestWatchHubDirectoryBurstAndConcurrentShutdown(t *testing.T) {
	t.Parallel()

	t.Run("directory create and remove burst over 50 events", func(t *testing.T) {
		t.Parallel()

		root := t.TempDir()
		hub := NewWatchHubWithTiming(100*time.Millisecond, 30*time.Millisecond)
		hub.Register(MountSpec{ID: "burst", CanonicalDir: root})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hub.ServeMountSSE("burst", w, r)
		}))
		defer srv.Close()

		client := connectSSE(t, srv.URL)

		const burstDirs = 150
		dirs := make([]string, burstDirs)
		for i := range burstDirs {
			d := filepath.Join(root, fmt.Sprintf("dir-%03d", i))
			dirs[i] = d
			if err := os.Mkdir(d, 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, "page.html"), []byte("x"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		for _, d := range dirs {
			if err := os.RemoveAll(d); err != nil {
				t.Fatal(err)
			}
		}

		if ok, err := client.waitReload(3 * time.Second); err != nil || !ok {
			client.close()
			_ = hub.Close()
			t.Fatalf("expected reload during >50-event directory burst: ok=%v err=%v", ok, err)
		}

		// Drain any queued burst reload, then confirm the watcher remains responsive.
		time.Sleep(150 * time.Millisecond)
		for {
			select {
			case <-client.reloads:
			default:
				goto drained
			}
		}
	drained:
		if err := os.WriteFile(filepath.Join(root, "post-burst.html"), []byte("ok"), 0644); err != nil {
			t.Fatal(err)
		}
		if ok, err := client.waitReload(3 * time.Second); err != nil || !ok {
			client.close()
			_ = hub.Close()
			t.Fatalf("expected reload after burst settled: ok=%v err=%v", ok, err)
		}

		client.close()

		closeDone := make(chan error, 1)
		go func() {
			closeDone <- hub.Close()
		}()
		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("hub.Close returned error: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("hub.Close hung after directory burst")
		}
	})

	for _, mode := range []string{"unregister", "close"} {
		t.Run("concurrent "+mode+" during directory burst", func(t *testing.T) {
			t.Parallel()

			for iter := range 4 {
				root := t.TempDir()
				hub := NewWatchHubWithTiming(100*time.Millisecond, 30*time.Millisecond)
				hub.Register(MountSpec{ID: "m1", CanonicalDir: root})

				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hub.ServeMountSSE("m1", w, r)
				}))

				client := connectSSE(t, srv.URL)
				if got := hub.ActiveWatchCount(); got != 1 {
					client.close()
					srv.Close()
					_ = hub.Close()
					t.Fatalf("iter %d: ActiveWatchCount = %d, want 1", iter, got)
				}

				stopBurst := make(chan struct{})
				burstStarted := make(chan struct{})
				var burstWG sync.WaitGroup
				burstWG.Add(1)
				go func() {
					defer burstWG.Done()
					started := false
					for round := 0; ; round++ {
						select {
						case <-stopBurst:
							return
						default:
						}
						for i := range 60 {
							select {
							case <-stopBurst:
								return
							default:
							}
							d := filepath.Join(root, fmt.Sprintf("r%d-d%02d", round, i))
							_ = os.Mkdir(d, 0755)
							_ = os.WriteFile(filepath.Join(d, "f.html"), []byte("v"), 0644)
							_ = os.RemoveAll(d)
							if !started && i == 15 {
								started = true
								close(burstStarted)
							}
						}
					}
				}()

				select {
				case <-burstStarted:
				case <-time.After(3 * time.Second):
					close(stopBurst)
					burstWG.Wait()
					client.close()
					srv.Close()
					_ = hub.Close()
					t.Fatalf("iter %d: burst writer failed to start", iter)
				}

				opDone := make(chan error, 1)
				go func() {
					if mode == "unregister" {
						hub.Unregister("m1")
						opDone <- nil
					} else {
						opDone <- hub.Close()
					}
				}()

				select {
				case err := <-opDone:
					if err != nil {
						close(stopBurst)
						burstWG.Wait()
						client.close()
						srv.Close()
						t.Fatalf("iter %d: %s returned error: %v", iter, mode, err)
					}
				case <-time.After(5 * time.Second):
					close(stopBurst)
					burstWG.Wait()
					client.close()
					srv.Close()
					t.Fatalf("iter %d: %s hung during concurrent directory burst", iter, mode)
				}

				closed, readErr := client.waitClosed(2 * time.Second)
				close(stopBurst)
				burstWG.Wait()
				client.close()
				srv.Close()
				if mode == "unregister" {
					if err := hub.Close(); err != nil {
						t.Fatalf("iter %d: hub.Close after Unregister failed: %v", iter, err)
					}
				}

				if !closed {
					t.Fatalf("iter %d: SSE client did not exit after %s", iter, mode)
				}
				if readErr != nil {
					t.Fatalf("iter %d: SSE client read error after %s: %v", iter, mode, readErr)
				}
				if got := hub.ActiveWatchCount(); got != 0 {
					t.Fatalf("iter %d: ActiveWatchCount after %s = %d, want 0", iter, mode, got)
				}
			}
		})
	}
}
