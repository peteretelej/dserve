package main

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestZipHandler(t *testing.T) {
	tmpDir := t.TempDir()

	subDir := filepath.Join(tmpDir, "subdir")
	_ = os.Mkdir(subDir, 0755)
	_ = os.WriteFile(filepath.Join(tmpDir, "file1.txt"), []byte("content1"), 0644)
	_ = os.WriteFile(filepath.Join(subDir, "file2.txt"), []byte("content2"), 0644)
	_ = os.WriteFile(filepath.Join(tmpDir, ".hidden"), []byte("hidden"), 0644)

	handler := zipHandler(tmpDir, false)

	tests := []struct {
		name       string
		path       string
		wantStatus int
		checkZip   bool
	}{
		{
			name:       "download root",
			path:       "",
			wantStatus: http.StatusOK,
			checkZip:   true,
		},
		{
			name:       "download subdir",
			path:       "subdir",
			wantStatus: http.StatusOK,
			checkZip:   true,
		},
		{
			name:       "not found",
			path:       "nonexistent",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "not a directory",
			path:       "file1.txt",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "path traversal blocked",
			path:       "../../../etc",
			wantStatus: http.StatusNotFound, // Path normalization converts "../../../etc" to "etc" which doesn't exist
		},
		{
			name:       "windows backslash traversal blocked",
			path:       "%5c..%5c..%5c",
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/__zip?path="+tt.path, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("got status %d, want %d", rec.Code, tt.wantStatus)
			}

			if tt.checkZip && rec.Code == http.StatusOK {
				if ct := rec.Header().Get("Content-Type"); ct != "application/zip" {
					t.Errorf("got Content-Type %q, want application/zip", ct)
				}

				zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
				if err != nil {
					t.Fatalf("failed to open zip: %v", err)
				}

				if len(zr.File) == 0 {
					t.Error("zip is empty")
				}
			}
		})
	}
}

func TestZipDotfileExclusion(t *testing.T) {
	tmpDir := t.TempDir()

	_ = os.WriteFile(filepath.Join(tmpDir, "visible.txt"), []byte("visible"), 0644)
	_ = os.WriteFile(filepath.Join(tmpDir, ".hidden"), []byte("hidden"), 0644)
	hiddenDir := filepath.Join(tmpDir, ".hiddendir")
	_ = os.Mkdir(hiddenDir, 0755)
	_ = os.WriteFile(filepath.Join(hiddenDir, "secret.txt"), []byte("secret"), 0644)

	handler := zipHandler(tmpDir, false)

	req := httptest.NewRequest("GET", "/__zip", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("got status %d, want 200", rec.Code)
	}

	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("failed to open zip: %v", err)
	}

	for _, f := range zr.File {
		if f.Name == ".hidden" || f.Name == ".hiddendir/secret.txt" {
			t.Errorf("dotfile %q should be excluded from zip", f.Name)
		}
	}

	found := false
	for _, f := range zr.File {
		if f.Name == "visible.txt" {
			found = true
			break
		}
	}
	if !found {
		t.Error("visible.txt should be in zip")
	}

	t.Run("blocks direct zip request for root dotdir when dotfiles disabled", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/__zip?path=.hiddendir", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("got status %d, want 403", rec.Code)
		}
	})

	t.Run("includes root dotfiles when dotfiles enabled", func(t *testing.T) {
		allowHandler := zipHandler(tmpDir, true)
		req := httptest.NewRequest(http.MethodGet, "/__zip", nil)
		rec := httptest.NewRecorder()
		allowHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("got status %d, want 200", rec.Code)
		}
		zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
		if err != nil {
			t.Fatalf("failed to open zip: %v", err)
		}
		names := make(map[string]bool)
		for _, f := range zr.File {
			names[f.Name] = true
		}
		if !names[".hidden"] || !names[".hiddendir/secret.txt"] {
			t.Errorf("expected root dotfiles when dotfiles enabled, got %v", names)
		}
	})
}

func TestZipSanitizesContentDisposition(t *testing.T) {
	t.Parallel()

	if got := sanitizeZipFilename(`bad"name;evil`); strings.ContainsAny(got, "\";\\\r\n") {
		t.Errorf("sanitizeZipFilename left unsafe chars: %q", got)
	}
	if got := sanitizeZipFilename("line1\r\nX-Injected: 1"); strings.ContainsAny(got, "\r\n") {
		t.Errorf("sanitizeZipFilename left CRLF: %q", got)
	}
	if got := sanitizeZipFilename("..."); got != "download" {
		t.Errorf("sanitizeZipFilename(\"...\") = %q, want \"download\"", got)
	}
}

func TestZipDotPrefixedRootDir(t *testing.T) {
	t.Parallel()

	dotRoot := filepath.Join(t.TempDir(), ".site")
	if err := os.MkdirAll(dotRoot, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dotRoot, "hello.txt"), []byte("hi"), 0644)
	_ = os.WriteFile(filepath.Join(dotRoot, ".env"), []byte("secret"), 0644)

	handler := zipHandler(dotRoot, false)
	req := httptest.NewRequest(http.MethodGet, "/__zip", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("got status %d, want 200", rec.Code)
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("failed to open zip: %v", err)
	}
	names := make(map[string]bool)
	for _, f := range zr.File {
		names[f.Name] = true
	}
	if !names["hello.txt"] {
		t.Errorf("expected hello.txt in zip of dot-prefixed root, got %v", names)
	}
	if names[".env"] {
		t.Errorf("root dotfile .env should still be excluded, got %v", names)
	}
}

func TestZipDirectoryContents(t *testing.T) {
	tmpDir := t.TempDir()

	subDir := filepath.Join(tmpDir, "folder")
	_ = os.Mkdir(subDir, 0755)
	_ = os.WriteFile(filepath.Join(tmpDir, "root.txt"), []byte("root content"), 0644)
	_ = os.WriteFile(filepath.Join(subDir, "nested.txt"), []byte("nested content"), 0644)

	handler := zipHandler(tmpDir, false)

	req := httptest.NewRequest("GET", "/__zip", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("failed to open zip: %v", err)
	}

	expected := map[string]string{
		"root.txt":        "root content",
		"folder/nested.txt": "nested content",
	}

	for _, f := range zr.File {
		want, ok := expected[f.Name]
		if !ok {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Errorf("failed to open %s: %v", f.Name, err)
			continue
		}
		content, _ := io.ReadAll(rc)
		rc.Close()
		if string(content) != want {
			t.Errorf("%s: got %q, want %q", f.Name, content, want)
		}
		delete(expected, f.Name)
	}

	for name := range expected {
		t.Errorf("missing file in zip: %s", name)
	}
}
