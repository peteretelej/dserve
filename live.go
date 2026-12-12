package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

const maxLiveReloadBuffer = 10 << 20 // 10MB cap for buffering HTML responses

var liveReloadScript = []byte(`<script>
(function(){
  var es = new EventSource('/__livereload');
  es.onmessage = function(e) { if(e.data==='reload') location.reload(); };
  es.onerror = function() { setTimeout(function(){ location.reload(); }, 1000); };
})();
</script>`)

type LiveReload struct {
	clients    map[chan struct{}]bool
	mu         sync.RWMutex
	watcher    *fsnotify.Watcher
	patterns   []string
	debouncer  *time.Timer
	closed     bool
	debounceMu sync.Mutex
}

func NewLiveReload(patterns string) (*LiveReload, error) {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}

	lr := &LiveReload{
		clients:  make(map[chan struct{}]bool),
		watcher:  watcher,
		patterns: parsePatterns(patterns),
	}

	return lr, nil
}

func parsePatterns(s string) []string {
	var patterns []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			patterns = append(patterns, p)
		}
	}
	if len(patterns) == 0 {
		patterns = []string{"*"}
	}
	return patterns
}

func (lr *LiveReload) Watch(dir string) error {
	cleanDir := filepath.Clean(dir)
	return filepath.WalkDir(cleanDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != cleanDir {
				name := d.Name()
				if strings.HasPrefix(name, ".") || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
			}
			return lr.watcher.Add(p)
		}
		return nil
	})
}

func (lr *LiveReload) Start() {
	go func() {
		for {
			select {
			case event, ok := <-lr.watcher.Events:
				if !ok {
					return
				}
				if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) != 0 {
					if lr.matchesPattern(event.Name) {
						lr.notifyDebounced()
					}
				}
			case _, ok := <-lr.watcher.Errors:
				if !ok {
					return
				}
			}
		}
	}()
}

func (lr *LiveReload) notifyDebounced() {
	lr.debounceMu.Lock()
	defer lr.debounceMu.Unlock()
	if lr.closed {
		return
	}
	if lr.debouncer != nil {
		lr.debouncer.Stop()
	}
	lr.debouncer = time.AfterFunc(100*time.Millisecond, lr.Notify)
}

func (lr *LiveReload) matchesPattern(name string) bool {
	if len(lr.patterns) == 1 && lr.patterns[0] == "*" {
		return true
	}
	ext := filepath.Ext(name)
	base := filepath.Base(name)
	for _, p := range lr.patterns {
		if p == "*" {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			if ext == "."+p[2:] {
				return true
			}
		} else if matched, _ := filepath.Match(p, base); matched {
			return true
		}
	}
	return false
}

func (lr *LiveReload) Notify() {
	lr.mu.RLock()
	defer lr.mu.RUnlock()
	for ch := range lr.clients {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func supportsFlush(w http.ResponseWriter) bool {
	for {
		if _, ok := w.(http.Flusher); ok {
			return true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return false
		}
		w = u.Unwrap()
	}
}

func (lr *LiveReload) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !supportsFlush(w) {
		http.Error(w, "SSE not supported", http.StatusInternalServerError)
		return
	}

	rc := http.NewResponseController(w)
	// Clear http.Server WriteTimeout so long-lived SSE connections stay open.
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	ch := make(chan struct{}, 1)
	lr.mu.Lock()
	lr.clients[ch] = true
	lr.mu.Unlock()

	defer func() {
		lr.mu.Lock()
		delete(lr.clients, ch)
		lr.mu.Unlock()
	}()

	if _, err := fmt.Fprintf(w, ": connected\n\n"); err != nil {
		return
	}
	if err := rc.Flush(); err != nil {
		return
	}

	for {
		select {
		case <-ch:
			if _, err := fmt.Fprintf(w, "data: reload\n\n"); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		case <-r.Context().Done():
			return
		}
	}
}

func (lr *LiveReload) Close() error {
	lr.debounceMu.Lock()
	lr.closed = true
	if lr.debouncer != nil {
		lr.debouncer.Stop()
		lr.debouncer = nil
	}
	lr.debounceMu.Unlock()
	return lr.watcher.Close()
}

func liveReloadMiddleware(next http.Handler, lr *LiveReload) http.Handler {
	return liveReloadMiddlewareWithLimit(next, lr, maxLiveReloadBuffer)
}

func liveReloadMiddlewareWithLimit(next http.Handler, _ *LiveReload, maxBytes int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Range") != "" {
			next.ServeHTTP(w, r)
			return
		}

		ext := strings.ToLower(path.Ext(r.URL.Path))
		if ext != "" && ext != ".html" && ext != ".htm" {
			next.ServeHTTP(w, r)
			return
		}

		rec := &liveResponseRecorder{
			ResponseWriter: w,
			statusCode:     http.StatusOK,
			maxBytes:       maxBytes,
		}
		next.ServeHTTP(rec, r)

		if rec.passthrough || !rec.wroteHeader {
			return
		}

		out := injectLiveReloadScript(rec.body.Bytes())
		w.Header().Set("Content-Length", strconv.Itoa(len(out)))
		w.WriteHeader(rec.statusCode)
		_, _ = w.Write(out)
	})
}

func injectLiveReloadScript(body []byte) []byte {
	idx := bytes.LastIndex(body, []byte("</body>"))
	if idx == -1 {
		idx = bytes.LastIndex(body, []byte("</html>"))
	}
	out := make([]byte, 0, len(body)+len(liveReloadScript))
	if idx != -1 {
		out = append(out, body[:idx]...)
		out = append(out, liveReloadScript...)
		out = append(out, body[idx:]...)
	} else {
		out = append(out, body...)
		out = append(out, liveReloadScript...)
	}
	return out
}

type liveResponseRecorder struct {
	http.ResponseWriter
	body        bytes.Buffer
	statusCode  int
	maxBytes    int
	wroteHeader bool
	passthrough bool
}

func (r *liveResponseRecorder) isHTMLCandidate(code int) bool {
	if code < 200 || code >= 300 || code == http.StatusNoContent {
		return false
	}
	if r.Header().Get("Content-Encoding") != "" {
		return false
	}
	return strings.Contains(strings.ToLower(r.Header().Get("Content-Type")), "text/html")
}

func (r *liveResponseRecorder) WriteHeader(code int) {
	if r.wroteHeader {
		return
	}
	r.wroteHeader = true
	r.statusCode = code
	if !r.isHTMLCandidate(code) {
		r.passthrough = true
		r.ResponseWriter.WriteHeader(code)
	}
}

func (r *liveResponseRecorder) Write(b []byte) (int, error) {
	if !r.wroteHeader {
		if r.Header().Get("Content-Type") == "" {
			r.Header().Set("Content-Type", http.DetectContentType(b))
		}
		r.WriteHeader(http.StatusOK)
	}
	if r.passthrough {
		return r.ResponseWriter.Write(b)
	}
	if r.body.Len()+len(b) > r.maxBytes {
		r.passthrough = true
		r.ResponseWriter.WriteHeader(r.statusCode)
		if r.body.Len() > 0 {
			if _, err := r.ResponseWriter.Write(r.body.Bytes()); err != nil {
				r.body.Reset()
				return 0, err
			}
			r.body.Reset()
		}
		return r.ResponseWriter.Write(b)
	}
	return r.body.Write(b)
}
