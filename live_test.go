package main

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParsePatterns(t *testing.T) {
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
		got := parsePatterns(tc.input)
		if len(got) != len(tc.expected) {
			t.Errorf("parsePatterns(%q) = %v, want %v", tc.input, got, tc.expected)
			continue
		}
		for i := range got {
			if got[i] != tc.expected[i] {
				t.Errorf("parsePatterns(%q)[%d] = %q, want %q", tc.input, i, got[i], tc.expected[i])
			}
		}
	}
}

func TestMatchesPattern(t *testing.T) {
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
		lr := &LiveReload{patterns: tc.patterns}
		got := lr.matchesPattern(tc.filename)
		if got != tc.expected {
			t.Errorf("matchesPattern(%v, %q) = %v, want %v", tc.patterns, tc.filename, got, tc.expected)
		}
	}
}

func TestSSEEndpoint(t *testing.T) {
	lr, err := NewLiveReload("*")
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

	time.Sleep(50 * time.Millisecond)
	lr.Notify()
	time.Sleep(50 * time.Millisecond)

	// Cancel context and wait for handler to finish before reading buffer
	cancel()
	<-done

	result := rec.Body.String()
	if !strings.Contains(result, "data: reload") {
		t.Errorf("expected SSE response to contain 'data: reload', got %q", result)
	}

	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("expected Content-Type 'text/event-stream', got %q", ct)
	}
}

func TestSSEClearsWriteTimeout(t *testing.T) {
	t.Parallel()

	lr, err := NewLiveReload("*")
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

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, ": connected") {
		t.Fatalf("expected initial connected comment, got (%q, %v)", line, err)
	}

	time.Sleep(150 * time.Millisecond)
	lr.Notify()

	found := false
	for i := 0; i < 5; i++ {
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

func TestScriptInjection(t *testing.T) {
	lr, err := NewLiveReload("*")
	if err != nil {
		t.Fatal(err)
	}
	defer lr.Close()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<!DOCTYPE html><html><body><h1>Test</h1></body></html>"))
	})

	wrapped := liveReloadMiddleware(handler, lr)

	req := httptest.NewRequest(http.MethodGet, "/test.html", nil)
	rec := httptest.NewRecorder()

	wrapped.ServeHTTP(rec, req)

	body := rec.Body.String()
	if !strings.Contains(body, "EventSource") {
		t.Error("expected live reload script to be injected")
	}
	if !strings.Contains(body, "</body></html>") {
		t.Error("expected closing tags to be preserved")
	}
}

func TestScriptInjectionExtensionlessAndConcurrent(t *testing.T) {
	t.Parallel()

	lr, err := NewLiveReload("*")
	if err != nil {
		t.Fatal(err)
	}
	defer lr.Close()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>hello</body></html>"))
	})
	wrapped := liveReloadMiddleware(handler, lr)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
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

	lr, err := NewLiveReload("*")
	if err != nil {
		t.Fatal(err)
	}
	defer lr.Close()

	largeHTML := "<html><body>" + strings.Repeat("a", 256) + "</body></html>"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(largeHTML[:50]))
		_, _ = w.Write([]byte(largeHTML[50:]))
	})

	wrapped := liveReloadMiddlewareWithLimit(handler, lr, 64)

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

func TestScriptNotInjectedForNonHTML(t *testing.T) {
	lr, err := NewLiveReload("*")
	if err != nil {
		t.Fatal(err)
	}
	defer lr.Close()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"test": true}`))
	})

	wrapped := liveReloadMiddleware(handler, lr)

	req := httptest.NewRequest(http.MethodGet, "/api/data.json", nil)
	rec := httptest.NewRecorder()

	wrapped.ServeHTTP(rec, req)

	body := rec.Body.String()
	if strings.Contains(body, "EventSource") {
		t.Error("script should not be injected into non-HTML responses")
	}
	if body != `{"test": true}` {
		t.Errorf("expected original body, got %q", body)
	}
}

func TestFileWatcher(t *testing.T) {
	tmpDir := t.TempDir()

	lr, err := NewLiveReload("*.html")
	if err != nil {
		t.Fatal(err)
	}
	defer lr.Close()

	if err := lr.Watch(tmpDir); err != nil {
		t.Fatal(err)
	}
	lr.Start()

	notified := make(chan struct{}, 1)
	ch := make(chan struct{}, 1)
	lr.mu.Lock()
	lr.clients[ch] = true
	lr.mu.Unlock()

	go func() {
		<-ch
		notified <- struct{}{}
	}()

	testFile := filepath.Join(tmpDir, "test.html")
	if err := os.WriteFile(testFile, []byte("<html></html>"), 0644); err != nil {
		t.Fatal(err)
	}

	select {
	case <-notified:
	case <-time.After(500 * time.Millisecond):
		t.Error("expected notification for file change, timed out")
	}
}

func TestFileWatcherDotPrefixedRoot(t *testing.T) {
	t.Parallel()

	dotRoot := filepath.Join(t.TempDir(), ".site")
	if err := os.MkdirAll(filepath.Join(dotRoot, ".git"), 0755); err != nil {
		t.Fatal(err)
	}

	lr, err := NewLiveReload("*.html")
	if err != nil {
		t.Fatal(err)
	}
	defer lr.Close()

	if err := lr.Watch(dotRoot); err != nil {
		t.Fatal(err)
	}
	lr.Start()

	notified := make(chan struct{}, 1)
	ch := make(chan struct{}, 1)
	lr.mu.Lock()
	lr.clients[ch] = true
	lr.mu.Unlock()

	go func() {
		<-ch
		notified <- struct{}{}
	}()

	if err := os.WriteFile(filepath.Join(dotRoot, "index.html"), []byte("<html></html>"), 0644); err != nil {
		t.Fatal(err)
	}

	select {
	case <-notified:
	case <-time.After(1 * time.Second):
		t.Error("expected notification for dot-prefixed root dir, timed out")
	}
}

func TestCloseStopsDebouncer(t *testing.T) {
	t.Parallel()

	lr, err := NewLiveReload("*")
	if err != nil {
		t.Fatal(err)
	}

	ch := make(chan struct{}, 1)
	lr.mu.Lock()
	lr.clients[ch] = true
	lr.mu.Unlock()

	lr.notifyDebounced()
	if err := lr.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case <-ch:
		t.Error("debouncer fired after Close()")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestLiveReloadScriptContent(t *testing.T) {
	if !bytes.Contains(liveReloadScript, []byte("EventSource")) {
		t.Error("script should use EventSource for SSE")
	}
	if !bytes.Contains(liveReloadScript, []byte("/__livereload")) {
		t.Error("script should connect to /__livereload endpoint")
	}
	if !bytes.Contains(liveReloadScript, []byte("location.reload()")) {
		t.Error("script should call location.reload() on message")
	}
}
