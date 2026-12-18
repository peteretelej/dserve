package render

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/peteretelej/dserve/v4/internal/security"
	"github.com/peteretelej/dserve/v4/web"
)

func mustLegacyPolicyFS(t *testing.T, dir string, allowDotfiles bool) security.PolicyFS {
	t.Helper()
	pfs, err := security.NewLegacyPolicyFS(dir, allowDotfiles)
	if err != nil {
		t.Fatalf("NewLegacyPolicyFS(%q): %v", dir, err)
	}
	return pfs
}

func TestAuthoritativeMIMETypes(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cases := []struct {
		name     string
		content  string
		wantPref string
	}{
		{"app.mjs", "export const x = 1;", "text/javascript"},
		{"lib.cjs", "module.exports = 1;", "text/javascript"},
		{"main.js", "console.log(1);", "text/javascript"},
		{"app.js.map", `{"version":3}`, "application/json"},
		{"data.csv", "a,b\n1,2\n", "text/csv"},
		{"font.woff2", "wOF2", "font/woff2"},
		{"app.wasm", "\x00asm\x01\x00\x00\x00", "application/wasm"},
		{"site.webmanifest", `{"name":"app"}`, "application/manifest+json"},
		{"readme.md", "# Title\n", "text/markdown"},
		{"guide.markdown", "# Guide\n", "text/markdown"},
	}

	for _, tc := range cases {
		if err := os.WriteFile(filepath.Join(dir, tc.name), []byte(tc.content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	h := StaticHandler(mustLegacyPolicyFS(t, dir, false), StaticOptions{RenderMarkdown: false})

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := LookupMIME(tc.name); !strings.HasPrefix(got, tc.wantPref) {
				t.Errorf("LookupMIME(%q) = %q, want prefix %q", tc.name, got, tc.wantPref)
			}

			req := httptest.NewRequest(http.MethodGet, "/"+tc.name, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("GET /%s: got %d, want 200", tc.name, rec.Code)
			}
			got := rec.Header().Get("Content-Type")
			if !strings.HasPrefix(got, tc.wantPref) {
				t.Errorf("GET /%s Content-Type = %q, want prefix %q", tc.name, got, tc.wantPref)
			}
		})
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlineSet bool
}

func (d *deadlineRecorder) SetWriteDeadline(time.Time) error {
	d.deadlineSet = true
	return nil
}

func TestShouldCompress(t *testing.T) {
	t.Parallel()
	tests := []struct {
		contentType string
		want        bool
	}{
		{"text/html", true},
		{"text/html; charset=utf-8", true},
		{"text/css", true},
		{"text/plain", true},
		{"text/xml", true},
		{"text/event-stream", false},
		{"application/javascript", true},
		{"application/json", true},
		{"application/manifest+json; charset=utf-8", true},
		{"application/wasm", true},
		{"application/xml", true},
		{"application/xhtml+xml", true},
		{"image/svg+xml", true},
		{"image/png", false},
		{"image/jpeg", false},
		{"image/gif", false},
		{"video/mp4", false},
		{"audio/mpeg", false},
		{"application/octet-stream", false},
		{"application/pdf", false},
		{"font/woff2", false},
		{"", false},
	}

	for _, tt := range tests {
		t.Run(tt.contentType, func(t *testing.T) {
			if got := ShouldCompress(tt.contentType); got != tt.want {
				t.Errorf("ShouldCompress(%q) = %v, want %v", tt.contentType, got, tt.want)
			}
		})
	}
}

func TestGzipMiddleware(t *testing.T) {
	t.Parallel()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>Hello World</body></html>"))
	})

	wrapped := GzipMiddleware(handler)

	t.Run("compresses when client accepts gzip", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Accept-Encoding", "gzip, deflate")
		rec := httptest.NewRecorder()

		wrapped.ServeHTTP(rec, req)

		if rec.Header().Get("Content-Encoding") != "gzip" {
			t.Error("expected Content-Encoding: gzip")
		}
		if rec.Header().Get("Vary") != "Accept-Encoding" {
			t.Error("expected Vary: Accept-Encoding")
		}

		gr, err := gzip.NewReader(rec.Body)
		if err != nil {
			t.Fatalf("failed to create gzip reader: %v", err)
		}
		defer gr.Close()

		body, err := io.ReadAll(gr)
		if err != nil {
			t.Fatalf("failed to read gzip body: %v", err)
		}

		if !strings.Contains(string(body), "Hello World") {
			t.Error("decompressed body should contain 'Hello World'")
		}
	})

	t.Run("does not compress when client does not accept gzip", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		rec := httptest.NewRecorder()

		wrapped.ServeHTTP(rec, req)

		if rec.Header().Get("Content-Encoding") == "gzip" {
			t.Error("should not set Content-Encoding: gzip when client doesn't accept it")
		}

		body := rec.Body.String()
		if !strings.Contains(body, "Hello World") {
			t.Error("body should contain 'Hello World'")
		}
	})
}

func TestGzipMiddlewareSkipsNonCompressible(t *testing.T) {
	t.Parallel()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte{0x89, 0x50, 0x4E, 0x47})
	})

	wrapped := GzipMiddleware(handler)

	req := httptest.NewRequest("GET", "/image.png", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()

	wrapped.ServeHTTP(rec, req)

	if rec.Header().Get("Content-Encoding") == "gzip" {
		t.Error("should not compress image/png")
	}
}

func TestGzipEmptyBodyAndUnwrap(t *testing.T) {
	t.Parallel()

	t.Run("no stray gzip bytes when handler writes nothing", func(t *testing.T) {
		t.Parallel()
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
		wrapped := GzipMiddleware(handler)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)

		if rec.Body.Len() != 0 {
			t.Errorf("expected empty body, got %d stray bytes", rec.Body.Len())
		}
		if rec.Header().Get("Content-Encoding") != "" {
			t.Errorf("unexpected Content-Encoding: %q", rec.Header().Get("Content-Encoding"))
		}
	})

	t.Run("no stray gzip bytes on 304 Not Modified", func(t *testing.T) {
		t.Parallel()
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusNotModified)
		})
		wrapped := GzipMiddleware(handler)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotModified {
			t.Errorf("got status %d, want 304", rec.Code)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("expected empty body on 304, got %d bytes", rec.Body.Len())
		}
		if rec.Header().Get("Content-Encoding") != "" {
			t.Errorf("unexpected Content-Encoding on 304: %q", rec.Header().Get("Content-Encoding"))
		}
	})

	t.Run("no stray gzip bytes on HEAD", func(t *testing.T) {
		t.Parallel()
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
		})
		wrapped := GzipMiddleware(handler)

		req := httptest.NewRequest(http.MethodHead, "/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)

		if rec.Body.Len() != 0 {
			t.Errorf("expected empty body on HEAD, got %d bytes", rec.Body.Len())
		}
	})

	t.Run("supports ResponseController via Unwrap", func(t *testing.T) {
		t.Parallel()
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc := http.NewResponseController(w)
			if err := rc.SetWriteDeadline(time.Time{}); err != nil {
				t.Errorf("ResponseController.SetWriteDeadline failed through Unwrap: %v", err)
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("ok"))
		})
		wrapped := GzipMiddleware(handler)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
		wrapped.ServeHTTP(rec, req)

		if !rec.deadlineSet {
			t.Error("expected SetWriteDeadline to reach underlying ResponseWriter via Unwrap")
		}
	})

	t.Run("Flush before Write keeps headers and body encoding consistent", func(t *testing.T) {
		t.Parallel()
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rc := http.NewResponseController(w)
			_ = rc.Flush()
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("plain body"))
		})
		wrapped := GzipMiddleware(handler)

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)

		if !rec.Flushed {
			t.Error("expected underlying ResponseRecorder to be flushed")
		}
		if rec.Result().Header.Get("Content-Encoding") != "" {
			t.Errorf("expected uncompressed response after pre-header Flush, got Content-Encoding=%q", rec.Result().Header.Get("Content-Encoding"))
		}
		if rec.Body.String() != "plain body" {
			t.Errorf("expected plain uncompressed body, got %q", rec.Body.String())
		}
	})

	t.Run("handles multiple writes", func(t *testing.T) {
		t.Parallel()
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("first "))
			_, _ = w.Write([]byte("second "))
			_, _ = w.Write([]byte("third"))
		})

		wrapped := GzipMiddleware(handler)
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()

		wrapped.ServeHTTP(rec, req)

		gr, err := gzip.NewReader(rec.Body)
		if err != nil {
			t.Fatalf("failed to create gzip reader: %v", err)
		}
		defer gr.Close()

		body, _ := io.ReadAll(gr)
		if string(body) != "first second third" {
			t.Errorf("expected 'first second third', got %q", string(body))
		}
	})
}

func TestSPAMiddleware(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()

	if err := os.WriteFile(filepath.Join(tmpDir, "index.html"), []byte("SPA Index"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "app.html"), []byte("Custom App"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "style.css"), []byte("body{}"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(tmpDir, "assets"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "assets", "main.js"), []byte("console.log('hi')"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, ".env"), []byte("SECRET=1"), 0644); err != nil {
		t.Fatal(err)
	}

	pfs := mustLegacyPolicyFS(t, tmpDir, false)
	static := StaticHandler(pfs, StaticOptions{})

	t.Run("serves existing file", func(t *testing.T) {
		t.Parallel()
		wrapped := SPAMiddleware(static, pfs, "index.html")
		req := httptest.NewRequest("GET", "/style.css", nil)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || rec.Body.String() != "body{}" {
			t.Errorf("got (%d, %q), want (200, %q)", rec.Code, rec.Body.String(), "body{}")
		}
	})

	t.Run("serves file in subdirectory", func(t *testing.T) {
		t.Parallel()
		wrapped := SPAMiddleware(static, pfs, "index.html")
		req := httptest.NewRequest("GET", "/assets/main.js", nil)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || rec.Body.String() != "console.log('hi')" {
			t.Errorf("got (%d, %q), want (200, js)", rec.Code, rec.Body.String())
		}
	})

	t.Run("serves index.html for client-side routes including dotted slugs", func(t *testing.T) {
		t.Parallel()
		wrapped := SPAMiddleware(static, pfs, "index.html")
		for _, route := range []string{"/app/users/123", "/users/jane.doe", "/users/alice.me", "/domains/example.com"} {
			req := httptest.NewRequest("GET", route, nil)
			rec := httptest.NewRecorder()
			wrapped.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK || rec.Body.String() != "SPA Index" {
				t.Errorf("route %s: got (%d, %q), want (200, SPA Index)", route, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("returns real 404 for missing static assets", func(t *testing.T) {
		t.Parallel()
		wrapped := SPAMiddleware(static, pfs, "index.html")
		for _, asset := range []string{"/assets/missing.js", "/assets/missing.mjs", "/missing.css", "/img/logo.png", "/fonts/font.woff2", "/bundle.zip"} {
			req := httptest.NewRequest("GET", asset, nil)
			rec := httptest.NewRecorder()
			wrapped.ServeHTTP(rec, req)

			if rec.Code != http.StatusNotFound {
				t.Errorf("asset %s: got %d, want 404 (body=%q)", asset, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("serves custom fallback file", func(t *testing.T) {
		t.Parallel()
		wrapped := SPAMiddleware(static, pfs, "app.html")
		req := httptest.NewRequest("GET", "/some/route", nil)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || rec.Body.String() != "Custom App" {
			t.Errorf("got (%d, %q), want (200, Custom App)", rec.Code, rec.Body.String())
		}
	})

	t.Run("serves root index.html", func(t *testing.T) {
		t.Parallel()
		wrapped := SPAMiddleware(static, pfs, "index.html")
		req := httptest.NewRequest("GET", "/", nil)
		rec := httptest.NewRecorder()
		wrapped.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || rec.Body.String() != "SPA Index" {
			t.Errorf("got (%d, %q), want (200, SPA Index)", rec.Code, rec.Body.String())
		}
	})

	t.Run("blocks dotfiles with 404 instead of falling back", func(t *testing.T) {
		t.Parallel()
		wrapped := SPAMiddleware(static, pfs, "index.html")
		for _, target := range []string{"/.env", "/assets/.env", "/assets/.git/config"} {
			req := httptest.NewRequest("GET", target, nil)
			rec := httptest.NewRecorder()
			wrapped.ServeHTTP(rec, req)

			if rec.Code != http.StatusNotFound {
				t.Errorf("%s: got %d, want 404", target, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "SPA Index") {
				t.Errorf("%s: unexpectedly fell back to SPA index", target)
			}
		}
	})
}

func TestUIHandler(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	_ = os.WriteFile(filepath.Join(dir, "file.txt"), []byte("hello"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "image.png"), []byte("fake png"), 0644)
	_ = os.Mkdir(filepath.Join(dir, "subdir"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "subdir", "nested.txt"), []byte("nested"), 0644)

	handler := UIHandler(mustLegacyPolicyFS(t, dir, false), UIOptions{})

	t.Run("serves HTML for directory", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("expected status 200, got %d", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Errorf("expected Content-Type text/html, got %s", ct)
		}
		body := rec.Body.String()
		for _, want := range []string{"window.DSERVE", "file.txt", "subdir"} {
			if !strings.Contains(body, want) {
				t.Errorf("response missing %q", want)
			}
		}
	})

	t.Run("serves JSON with Accept header", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Accept", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("expected status 200, got %d", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
			t.Errorf("expected Content-Type application/json, got %s", ct)
		}
		var files []fileInfo
		if err := json.NewDecoder(rec.Body).Decode(&files); err != nil {
			t.Fatalf("failed to decode JSON: %v", err)
		}
		if len(files) != 3 {
			t.Errorf("expected 3 files, got %d", len(files))
		}
	})

	t.Run("serves file directly", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/file.txt", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || rec.Body.String() != "hello" {
			t.Errorf("got (%d, %q), want (200, hello)", rec.Code, rec.Body.String())
		}
	})

	t.Run("redirects directory without trailing slash using relative location", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/subdir", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusMovedPermanently {
			t.Errorf("expected status 301, got %d", rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "./subdir/" {
			t.Errorf("expected relative redirect ./subdir/, got %q", loc)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Errorf("expected Cache-Control: no-store, got %q", cc)
		}
	})

	t.Run("does not emit bogus redirect on path cleaning to root", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/subdir/..", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("GET /subdir/..: got %d (Location=%q), want 200", rec.Code, rec.Header().Get("Location"))
		}
	})

	t.Run("serves subdirectory", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/subdir/", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("expected status 200, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "nested.txt") {
			t.Error("response should contain nested.txt")
		}
	})

	t.Run("returns 404 for missing file", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/nonexistent.txt", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Errorf("expected status 404, got %d", rec.Code)
		}
	})
}

func TestUIHandlerWithFeaturesAndWebUIAtRoot(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "test.txt"), []byte("test"), 0644)
	_ = os.Mkdir(filepath.Join(dir, "withindex"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "withindex", "index.html"), []byte("<h1>Index</h1>"), 0644)
	pfs := mustLegacyPolicyFS(t, dir, false)

	t.Run("includes upload, zip, and actionBase flags in data", func(t *testing.T) {
		handler := UIHandler(pfs, UIOptions{
			ActionBase:    "mount",
			UploadEnabled: true,
			ZipEnabled:    true,
		})
		req := httptest.NewRequest("GET", "/", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		body := rec.Body.String()
		for _, want := range []string{`actionBase:"mount"`, "uploadEnabled:true", "zipEnabled:true"} {
			if !strings.Contains(body, want) {
				t.Errorf("response missing %q", want)
			}
		}
	})

	t.Run("WebUIAtRoot renders WebUI when index.html is absent and serves index.html when present", func(t *testing.T) {
		handler := NewMountHandler(MountHandlerConfig{
			PolicyFS:    pfs,
			WebUIAtRoot: true,
			UIOpts:      UIOptions{ActionBase: "mount", ZipEnabled: true},
		})

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "window.DSERVE") || !strings.Contains(rec.Body.String(), `actionBase:"mount"`) {
			t.Fatalf("GET /: expected WebUI HTML, got (%d, %q)", rec.Code, rec.Body.String())
		}

		req2 := httptest.NewRequest(http.MethodGet, "/withindex/", nil)
		rec2 := httptest.NewRecorder()
		handler.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK || rec2.Body.String() != "<h1>Index</h1>" {
			t.Fatalf("GET /withindex/: expected index.html, got (%d, %q)", rec2.Code, rec2.Body.String())
		}

		req3 := httptest.NewRequest(http.MethodGet, "/withindex?tab=1", nil)
		rec3 := httptest.NewRecorder()
		handler.ServeHTTP(rec3, req3)
		if rec3.Code != http.StatusMovedPermanently || rec3.Header().Get("Location") != "./withindex/?tab=1" {
			t.Fatalf("GET /withindex?tab=1: got (%d, %q), want (301, ./withindex/?tab=1)", rec3.Code, rec3.Header().Get("Location"))
		}
	})
}

func TestUIHandlerHidesDotfiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".hidden"), []byte("secret"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "visible.txt"), []byte("public"), 0644)
	_ = os.Mkdir(filepath.Join(dir, "sub"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "sub", ".env"), []byte("DB=1"), 0644)

	handler := UIHandler(mustLegacyPolicyFS(t, dir, false), UIOptions{})

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	var files []fileInfo
	_ = json.NewDecoder(rec.Body).Decode(&files)

	for _, f := range files {
		if f.Name == ".hidden" {
			t.Error("dotfile should be hidden in root directory listing")
		}
	}
	if len(files) != 2 {
		t.Errorf("expected visible.txt and sub, got %v", files)
	}

	for _, target := range []string{"/.hidden", "/sub/.env"} {
		t.Run("blocks direct access "+target, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, target, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("expected 404 for %s, got %d", target, rec.Code)
			}
		})
	}
}

func TestUIHandlerPrefixAndSecurity(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	dir := filepath.Join(parent, "served")
	_ = os.MkdirAll(filepath.Join(dir, "subdir"), 0755)
	_ = os.WriteFile(filepath.Join(parent, "parent-secret.txt"), []byte("parent"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>Home</h1>"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "app.mjs"), []byte("export default 1;"), 0644)

	mounted := http.StripPrefix("/__browse", UIHandler(mustLegacyPolicyFS(t, dir, false), UIOptions{
		BasePath:      "/__browse",
		ActionBase:    "",
		UploadEnabled: true,
		ZipEnabled:    true,
	}))

	t.Run("trailing slash redirect uses relative path and preserves query", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/__browse/subdir?sort=size", nil)
		rec := httptest.NewRecorder()
		mounted.ServeHTTP(rec, req)

		if rec.Code != http.StatusMovedPermanently {
			t.Fatalf("expected 301, got %d", rec.Code)
		}
		if got := rec.Header().Get("Location"); got != "./subdir/?sort=size" {
			t.Errorf("Location = %q, want %q", got, "./subdir/?sort=size")
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("expected Cache-Control: no-store, got %q", rec.Header().Get("Cache-Control"))
		}
	})

	t.Run("serves index.html directly without redirect loop", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/__browse/index.html", nil)
		rec := httptest.NewRecorder()
		mounted.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK || rec.Body.String() != "<h1>Home</h1>" {
			t.Fatalf("expected (200, <h1>Home</h1>), got (%d, %q)", rec.Code, rec.Body.String())
		}
	})

	t.Run("serves .mjs with authoritative JS MIME type", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/__browse/app.mjs", nil)
		rec := httptest.NewRecorder()
		mounted.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/javascript") {
			t.Errorf("got Content-Type %q, want text/javascript", rec.Header().Get("Content-Type"))
		}
	})

	t.Run("blocks Windows backslash directory traversal", func(t *testing.T) {
		t.Parallel()
		for _, target := range []string{"/__browse/%5c..%5c", "/__browse/%5c..%5c..%5c"} {
			req := httptest.NewRequest(http.MethodGet, target, nil)
			req.Header.Set("Accept", "application/json")
			rec := httptest.NewRecorder()
			mounted.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("GET %s: got %d, want 400", target, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "parent-secret") {
				t.Errorf("GET %s leaked parent directory", target)
			}
		}
	})

	t.Run("blocks Windows ADS and reserved device paths", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS != "windows" {
			// PolicyFS blocks ADS and reserved names cross-platform too; still assert 400.
		}
		for _, target := range []string{"/__browse/index.html:Zone.Identifier", "/__browse/CONIN$", "/__browse/NUL"} {
			req := httptest.NewRequest(http.MethodGet, target, nil)
			rec := httptest.NewRecorder()
			mounted.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("GET %s: got %d, want 400", target, rec.Code)
			}
		}
	})

	t.Run("hardened web/ui.html invariants", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/__browse/", nil)
		rec := httptest.NewRecorder()
		mounted.ServeHTTP(rec, req)

		if !strings.Contains(rec.Body.String(), `basePath:"/__browse"`) {
			t.Error("expected basePath:\"/__browse\" in window.DSERVE")
		}
		if strings.Contains(web.UIHTML, "innerHTML") {
			t.Error("web/ui.html must not use innerHTML")
		}
		if !strings.Contains(web.UIHTML, "try { return localStorage.getItem") {
			t.Error("web/ui.html must wrap localStorage in try/catch")
		}
		if !strings.Contains(web.UIHTML, `iframe.setAttribute('sandbox', 'allow-same-origin')`) {
			t.Error("web/ui.html must sandbox PDF preview iframe")
		}
		if !strings.Contains(web.UIHTML, "Open PDF in new tab") {
			t.Error("web/ui.html must include direct link above sandboxed PDF iframe")
		}
		if !strings.Contains(web.UIHTML, `D.actionBase === 'mount'`) {
			t.Error("web/ui.html must support dual-mode actionBase for mount-relative __zip")
		}
		if !strings.Contains(web.UIHTML, `return './' + encodeURIComponent(name)`) {
			t.Error("web/ui.html entryUrl must emit relative ./ links")
		}
		for _, line := range strings.Split(web.UIHTML, "\n") {
			if strings.Contains(line, "const previewExts") {
				for _, forbidden := range []string{"'html'", "'htm'", "'md'", "'markdown'"} {
					if strings.Contains(line, forbidden) {
						t.Errorf("previewExts must not include %s: %s", forbidden, line)
					}
				}
			}
		}
	})
}

func TestBoolStr(t *testing.T) {
	t.Parallel()
	if boolStr(true) != "true" {
		t.Error("boolStr(true) should return 'true'")
	}
	if boolStr(false) != "false" {
		t.Error("boolStr(false) should return 'false'")
	}
}

func TestStaticHandlerSymlinkAliasMIMEAndMarkdown(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "payload"), []byte("export const answer = 42;\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("# Alias Doc\n\nHello **markdown**.\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("payload", filepath.Join(dir, "app.mjs")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on this Windows environment: %v", err)
		}
		t.Fatalf("os.Symlink app.mjs: %v", err)
	}
	if err := os.Symlink("notes.txt", filepath.Join(dir, "README.md")); err != nil {
		t.Fatalf("os.Symlink README.md: %v", err)
	}

	h := StaticHandler(mustLegacyPolicyFS(t, dir, false), StaticOptions{RenderMarkdown: true})

	// Extensionless target reached via .mjs alias must preserve JS MIME type.
	reqJS := httptest.NewRequest(http.MethodGet, "/app.mjs", nil)
	recJS := httptest.NewRecorder()
	h.ServeHTTP(recJS, reqJS)
	if recJS.Code != http.StatusOK {
		t.Fatalf("GET /app.mjs: got %d, want 200", recJS.Code)
	}
	if ct := recJS.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/javascript") {
		t.Errorf("GET /app.mjs Content-Type = %q, want text/javascript prefix", ct)
	}

	// Non-markdown target reached via README.md alias must render Markdown with README.md header.
	reqMD := httptest.NewRequest(http.MethodGet, "/README.md", nil)
	recMD := httptest.NewRecorder()
	h.ServeHTTP(recMD, reqMD)
	if recMD.Code != http.StatusOK {
		t.Fatalf("GET /README.md: got %d, want 200", recMD.Code)
	}
	if ct := recMD.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET /README.md Content-Type = %q, want text/html prefix", ct)
	}
	bodyMD := recMD.Body.String()
	if !strings.Contains(bodyMD, "<span class=\"dserve-md-name\">README.md</span>") {
		t.Errorf("GET /README.md missing README.md header name in body: %s", bodyMD)
	}
	if !strings.Contains(bodyMD, "<strong>markdown</strong>") {
		t.Errorf("GET /README.md did not render markdown body: %s", bodyMD)
	}

	// ?raw=1 on README.md alias must serve text/markdown.
	reqRaw := httptest.NewRequest(http.MethodGet, "/README.md?raw=1", nil)
	recRaw := httptest.NewRecorder()
	h.ServeHTTP(recRaw, reqRaw)
	if recRaw.Code != http.StatusOK {
		t.Fatalf("GET /README.md?raw=1: got %d, want 200", recRaw.Code)
	}
	if ct := recRaw.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Errorf("GET /README.md?raw=1 Content-Type = %q, want text/markdown prefix", ct)
	}
}

func TestStaticHandlerTrailingDotRedirectAndSPAMissingMedia404(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>SPA</h1>"), 0644); err != nil {
		t.Fatal(err)
	}

	pfs := mustLegacyPolicyFS(t, dir, false)
	staticH := StaticHandler(pfs, StaticOptions{})

	// Trailing "/." must redirect to "./" rather than "./sub/" (which resolves to /sub/sub/).
	reqDot := httptest.NewRequest(http.MethodGet, "/sub/.", nil)
	recDot := httptest.NewRecorder()
	staticH.ServeHTTP(recDot, reqDot)
	if recDot.Code != http.StatusMovedPermanently {
		t.Fatalf("GET /sub/.: got %d, want 301", recDot.Code)
	}
	if loc := recDot.Header().Get("Location"); loc != "./" {
		t.Errorf("GET /sub/. Location = %q, want ./", loc)
	}

	// SPA must return 404 for missing UI-recognized media extensions like .bmp and .mov.
	spaH := SPAMiddleware(staticH, pfs, "index.html")
	for _, missing := range []string{"/images/logo.bmp", "/media/intro.mov", "/audio/clip.m4a"} {
		req := httptest.NewRequest(http.MethodGet, missing, nil)
		rec := httptest.NewRecorder()
		spaH.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("SPA GET %s: got %d, want 404", missing, rec.Code)
		}
	}
}
