package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestUIHandler(t *testing.T) {
	dir := t.TempDir()

	_ = os.WriteFile(filepath.Join(dir, "file.txt"), []byte("hello"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "image.png"), []byte("fake png"), 0644)
	_ = os.Mkdir(filepath.Join(dir, "subdir"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "subdir", "nested.txt"), []byte("nested"), 0644)

	handler := uiHandler(dir, "", false, false, false)

	t.Run("serves HTML for directory", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("expected status 200, got %d", rec.Code)
		}

		contentType := rec.Header().Get("Content-Type")
		if !strings.Contains(contentType, "text/html") {
			t.Errorf("expected Content-Type to contain text/html, got %s", contentType)
		}

		body := rec.Body.String()
		if !strings.Contains(body, "window.DSERVE") {
			t.Error("response should contain window.DSERVE data")
		}
		if !strings.Contains(body, "file.txt") {
			t.Error("response should contain file.txt")
		}
		if !strings.Contains(body, "subdir") {
			t.Error("response should contain subdir")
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

		contentType := rec.Header().Get("Content-Type")
		if contentType != "application/json" {
			t.Errorf("expected Content-Type application/json, got %s", contentType)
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

		if rec.Code != http.StatusOK {
			t.Errorf("expected status 200, got %d", rec.Code)
		}

		if rec.Body.String() != "hello" {
			t.Errorf("expected 'hello', got %q", rec.Body.String())
		}
	})

	t.Run("redirects directory without trailing slash", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/subdir", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusMovedPermanently {
			t.Errorf("expected status 301, got %d", rec.Code)
		}

		location := rec.Header().Get("Location")
		if location != "/subdir/" {
			t.Errorf("expected redirect to /subdir/, got %s", location)
		}
	})

	t.Run("serves subdirectory", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/subdir/", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("expected status 200, got %d", rec.Code)
		}

		body := rec.Body.String()
		if !strings.Contains(body, "nested.txt") {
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

func TestUIHandlerWithFeatures(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "test.txt"), []byte("test"), 0644)

	t.Run("includes upload flag in data", func(t *testing.T) {
		handler := uiHandler(dir, "", true, false, false)
		req := httptest.NewRequest("GET", "/", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		body := rec.Body.String()
		if !strings.Contains(body, "uploadEnabled:true") {
			t.Error("response should contain uploadEnabled:true")
		}
		if !strings.Contains(body, "zipEnabled:false") {
			t.Error("response should contain zipEnabled:false")
		}
	})

	t.Run("includes zip flag in data", func(t *testing.T) {
		handler := uiHandler(dir, "", false, true, false)
		req := httptest.NewRequest("GET", "/", nil)
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		body := rec.Body.String()
		if !strings.Contains(body, "uploadEnabled:false") {
			t.Error("response should contain uploadEnabled:false")
		}
		if !strings.Contains(body, "zipEnabled:true") {
			t.Error("response should contain zipEnabled:true")
		}
	})
}

func TestUIHandlerHidesDotfiles(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".hidden"), []byte("secret"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "visible.txt"), []byte("public"), 0644)

	handler := uiHandler(dir, "", false, false, false)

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

	if len(files) != 1 || files[0].Name != "visible.txt" {
		t.Errorf("expected only visible.txt, got %v", files)
	}

	t.Run("blocks direct access to root dotfile", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.hidden", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("expected 403 for root dotfile, got %d", rec.Code)
		}
	})
}

func TestUIHandlerPrefixAndSecurity(t *testing.T) {
	t.Parallel()

	parent := t.TempDir()
	dir := filepath.Join(parent, "served")
	_ = os.MkdirAll(filepath.Join(dir, "subdir"), 0755)
	_ = os.WriteFile(filepath.Join(parent, "parent-secret.txt"), []byte("parent"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>Home</h1>"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "app.mjs"), []byte("export default 1;"), 0644)

	mounted := http.StripPrefix("/__browse", uiHandler(dir, "/__browse", true, true, false))

	t.Run("trailing slash redirect preserves /__browse prefix", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/__browse/subdir?sort=size", nil)
		rec := httptest.NewRecorder()
		mounted.ServeHTTP(rec, req)

		if rec.Code != http.StatusMovedPermanently {
			t.Fatalf("expected 301, got %d", rec.Code)
		}
		if got := rec.Header().Get("Location"); got != "/__browse/subdir/?sort=size" {
			t.Errorf("Location = %q, want %q", got, "/__browse/subdir/?sort=size")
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

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (Location=%q)", rec.Code, rec.Header().Get("Location"))
		}
		if rec.Body.String() != "<h1>Home</h1>" {
			t.Errorf("unexpected body: %q", rec.Body.String())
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

	t.Run("blocks Windows ADS and reserved device paths via filepath.Localize", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS != "windows" {
			t.Skip("Windows-specific ADS and device path checks")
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

	t.Run("injects basePath and template avoids innerHTML and html preview", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/__browse/", nil)
		rec := httptest.NewRecorder()
		mounted.ServeHTTP(rec, req)

		if !strings.Contains(rec.Body.String(), `basePath:"/__browse"`) {
			t.Error("expected basePath:\"/__browse\" in window.DSERVE")
		}
		if strings.Contains(uiHTML, "innerHTML") {
			t.Error("web/ui.html must not use innerHTML")
		}
		if !strings.Contains(uiHTML, "try { return localStorage.getItem") {
			t.Error("web/ui.html must wrap localStorage in try/catch")
		}
		for _, line := range strings.Split(uiHTML, "\n") {
			if strings.Contains(line, "const previewExts") {
				if strings.Contains(line, "'html'") || strings.Contains(line, "'htm'") {
					t.Errorf("previewExts must not include html/htm: %s", line)
				}
			}
		}
	})
}

func TestBoolStr(t *testing.T) {
	if boolStr(true) != "true" {
		t.Error("boolStr(true) should return 'true'")
	}
	if boolStr(false) != "false" {
		t.Error("boolStr(false) should return 'false'")
	}
}
