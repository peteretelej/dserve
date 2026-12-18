package render

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/peteretelej/dserve/v3/internal/security"
)

func createSymlinkOrSkip(t *testing.T, target, link string) bool {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on this Windows environment: %v", err)
			return false
		}
		t.Fatalf("os.Symlink(%q, %q) failed: %v", target, link, err)
	}
	return true
}

func TestParseSize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input    string
		expected int64
		wantErr  bool
	}{
		{"100B", 100, false},
		{"100b", 100, false},
		{"1KB", 1024, false},
		{"1kb", 1024, false},
		{"10MB", 10 * 1024 * 1024, false},
		{"1GB", 1024 * 1024 * 1024, false},
		{"100", 100, false},
		{"  50MB  ", 50 * 1024 * 1024, false},
		{"abc", 0, true},
		{"MB", 0, true},
		{"", 0, true},
		{"0", 0, true},
		{"0MB", 0, true},
		{"-1", 0, true},
		{"-10MB", 0, true},
		{"-1B", 0, true},
		{"9999999999999GB", 0, true},
	}

	for _, tt := range tests {
		result, err := ParseSize(tt.input)
		if tt.wantErr {
			if err == nil {
				t.Errorf("ParseSize(%q) expected error, got nil", tt.input)
			}
		} else {
			if err != nil {
				t.Errorf("ParseSize(%q) unexpected error: %v", tt.input, err)
			}
			if result != tt.expected {
				t.Errorf("ParseSize(%q) = %d, want %d", tt.input, result, tt.expected)
			}
		}
	}
}

func TestSafeFilename(t *testing.T) {
	t.Parallel()
	tests := []struct {
		input    string
		expected string
	}{
		{"file.txt", "file.txt"},
		{"my file.txt", "my_file.txt"},
		{"../../../etc/passwd", "passwd"},
		{"/absolute/path/file.txt", "file.txt"},
		{".hidden", "hidden"},
		{"...dots", "dots"},
		{"file<>|:*.txt", "file_____.txt"},
		{"normal-file_123.txt", "normal-file_123.txt"},
		{`..\..\evil.txt`, "evil.txt"},
		{"console.txt", "console.txt"},
		{"CON", ""},
		{"con.txt", ""},
		{"PRN", ""},
		{"AUX.log", ""},
		{"NUL", ""},
		{"nul.tar.gz", ""},
		{"COM1", ""},
		{"com9.txt", ""},
		{"LPT1", ""},
		{"lpt9.pdf", ""},
		{"file.txt.", ""},
		{"file.txt ", ""},
		{"...", ""},
		{"", ""},
	}

	for _, tt := range tests {
		if result := safeFilename(tt.input); result != tt.expected {
			t.Errorf("safeFilename(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}

func TestCreateUniqueFileInRoot(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	f1, p1, err := createUniqueFileInRoot(root, "", "test.txt")
	if err != nil {
		t.Fatalf("first create failed: %v", err)
	}
	_ = f1.Close()
	if path.Base(p1) != "test.txt" {
		t.Errorf("expected test.txt, got %s", path.Base(p1))
	}

	f2, p2, err := createUniqueFileInRoot(root, "", "test.txt")
	if err != nil {
		t.Fatalf("second create failed: %v", err)
	}
	_ = f2.Close()
	if path.Base(p2) != "test_1.txt" {
		t.Errorf("expected test_1.txt, got %s", path.Base(p2))
	}

	f3, p3, err := createUniqueFileInRoot(root, "", "test.txt")
	if err != nil {
		t.Fatalf("third create failed: %v", err)
	}
	_ = f3.Close()
	if path.Base(p3) != "test_2.txt" {
		t.Errorf("expected test_2.txt, got %s", path.Base(p3))
	}
}

func TestCreateUniqueFileConcurrentNoOverwrite(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	handler := UploadHandler(dir, 1024*1024)

	const workers = 10
	var wg sync.WaitGroup
	names := make(chan string, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			var body bytes.Buffer
			w := multipart.NewWriter(&body)
			part, _ := w.CreateFormFile("file", "same.txt")
			_, _ = part.Write([]byte("payload"))
			_ = w.Close()

			req := httptest.NewRequest(http.MethodPost, "/__upload", &body)
			req.Header.Set("Content-Type", w.FormDataContentType())
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Errorf("worker %d: got status %d", id, rec.Code)
				return
			}
			var resp uploadResponse
			_ = json.NewDecoder(rec.Body).Decode(&resp)
			names <- resp.Filename
		}(i)
	}
	wg.Wait()
	close(names)

	seen := make(map[string]bool)
	for n := range names {
		if seen[n] {
			t.Errorf("duplicate filename produced under concurrency: %q", n)
		}
		seen[n] = true
	}
	if len(seen) != workers {
		t.Errorf("expected %d distinct files, got %d", workers, len(seen))
	}
}

func newMultipartUploadRequest(t *testing.T, target, filename, content, subdir string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte(content))
	if subdir != "" {
		_ = writer.WriteField("path", subdir)
	}
	_ = writer.Close()

	req := httptest.NewRequest(http.MethodPost, target, &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	return req
}

func TestUploadHandler(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	handler := UploadHandler(dir, 1024*1024)

	t.Run("successful headerless CLI upload", func(t *testing.T) {
		req := newMultipartUploadRequest(t, "/__upload", "test.txt", "hello world", "")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d", rec.Code)
		}
		var resp uploadResponse
		_ = json.NewDecoder(rec.Body).Decode(&resp)
		if !resp.Success || resp.Filename != "test.txt" || resp.Size != 11 {
			t.Errorf("unexpected response: %+v", resp)
		}
		content, _ := os.ReadFile(filepath.Join(dir, "test.txt"))
		if string(content) != "hello world" {
			t.Errorf("file content mismatch: %s", string(content))
		}
	})

	t.Run("CSRF guard rejects cross-site and mismatched origins and allows same-origin", func(t *testing.T) {
		blocked := []struct {
			name   string
			host   string
			origin string
			sfs    string
		}{
			{"cross-site sec-fetch-site", "localhost:9011", "", "cross-site"},
			{"same-site sec-fetch-site", "localhost:9011", "", "same-site"},
			{"null origin", "localhost:9011", "null", ""},
			{"mismatched origin host", "localhost:9011", "http://evil.example", ""},
			{"mismatched origin port", "localhost:9011", "http://localhost:9999", ""},
			{"cross-scheme origin", "localhost:9011", "https://localhost:9011", ""},
		}
		for _, tc := range blocked {
			t.Run(tc.name, func(t *testing.T) {
				req := newMultipartUploadRequest(t, "/__upload", "csrf.txt", "nope", "")
				req.Host = tc.host
				if tc.origin != "" {
					req.Header.Set("Origin", tc.origin)
				}
				if tc.sfs != "" {
					req.Header.Set("Sec-Fetch-Site", tc.sfs)
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)
				if rec.Code != http.StatusForbidden {
					t.Errorf("got %d, want 403", rec.Code)
				}
			})
		}

		req := newMultipartUploadRequest(t, "/__upload", "sameorigin.txt", "ok", "")
		req.Host = "localhost:9011"
		req.Header.Set("Origin", "http://localhost:9011")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("same-origin upload got %d, want 200", rec.Code)
		}
	})

	t.Run("method not allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/__upload", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("expected status 405, got %d", rec.Code)
		}
	})

	t.Run("no file provided", func(t *testing.T) {
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		_ = writer.Close()

		req := httptest.NewRequest(http.MethodPost, "/__upload", body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected status 400, got %d", rec.Code)
		}
		var resp uploadResponse
		_ = json.NewDecoder(rec.Body).Decode(&resp)
		if resp.Error != "no file provided" {
			t.Errorf("expected error='no file provided', got %s", resp.Error)
		}
	})

	t.Run("file too large", func(t *testing.T) {
		smallHandler := UploadHandler(dir, 10)
		req := newMultipartUploadRequest(t, "/__upload", "large.txt", strings.Repeat("x", 1000), "")
		rec := httptest.NewRecorder()
		smallHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("expected status 413, got %d", rec.Code)
		}
	})

	t.Run("upload with subdirectory", func(t *testing.T) {
		req := newMultipartUploadRequest(t, "/__upload", "subfile.txt", "subdir content", "subdir")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d", rec.Code)
		}
		content, err := os.ReadFile(filepath.Join(dir, "subdir", "subfile.txt"))
		if err != nil || string(content) != "subdir content" {
			t.Errorf("got (%q, %v), want 'subdir content'", string(content), err)
		}
	})

	t.Run("path traversal sanitized into root", func(t *testing.T) {
		req := newMultipartUploadRequest(t, "/__upload", "../../../etc/passwd", "evil content", "")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected status 200, got %d", rec.Code)
		}
		var resp uploadResponse
		_ = json.NewDecoder(rec.Body).Decode(&resp)
		if resp.Filename != "passwd" {
			t.Errorf("expected sanitized filename 'passwd', got %s", resp.Filename)
		}
		if _, err := os.Stat(filepath.Join(dir, "passwd")); err != nil {
			t.Errorf("expected sanitized upload in destDir: %v", err)
		}
	})

	t.Run("rejects Windows reserved filename", func(t *testing.T) {
		req := newMultipartUploadRequest(t, "/__upload", "CON.txt", "bad", "")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 for reserved filename, got %d", rec.Code)
		}
	})

	t.Run("root slash path uploads to root instead of underscore dir", func(t *testing.T) {
		req := newMultipartUploadRequest(t, "/__upload", "rootfile.txt", "root", "/")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if _, err := os.Stat(filepath.Join(dir, "rootfile.txt")); err != nil {
			t.Errorf("expected rootfile.txt in root dir: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "_")); err == nil {
			t.Error("unexpected '_' directory created for path='/'")
		}
	})

	t.Run("nested path uploads to nested subdirectory", func(t *testing.T) {
		req := newMultipartUploadRequest(t, "/__upload", "deep.txt", "deep", "/a/b/")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if _, err := os.Stat(filepath.Join(dir, "a", "b", "deep.txt")); err != nil {
			t.Errorf("expected deep.txt in a/b: %v", err)
		}
	})

	t.Run("malformed query returns 400", func(t *testing.T) {
		req := newMultipartUploadRequest(t, "/__upload?path=%ZZ", "q.txt", "payload", "")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 for malformed query, got %d", rec.Code)
		}
	})
}

func TestUploadHandlerSymlinkConfinement(t *testing.T) {
	t.Parallel()

	destDir := t.TempDir()
	outsideDir := t.TempDir()
	if !createSymlinkOrSkip(t, outsideDir, filepath.Join(destDir, "escape")) {
		return
	}

	handler := UploadHandler(destDir, 1024*1024)
	req := newMultipartUploadRequest(t, "/__upload", "pwn.txt", "escaped", "escape")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Fatalf("upload through escaping symlink unexpectedly succeeded")
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "pwn.txt")); err == nil {
		t.Fatal("uploaded file escaped destDir via symlink")
	}
}

func TestZipHandler(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()

	subDir := filepath.Join(tmpDir, "subdir")
	_ = os.Mkdir(subDir, 0755)
	_ = os.WriteFile(filepath.Join(tmpDir, "file1.txt"), []byte("content1"), 0644)
	_ = os.WriteFile(filepath.Join(subDir, "file2.txt"), []byte("content2"), 0644)
	_ = os.WriteFile(filepath.Join(tmpDir, ".hidden"), []byte("hidden"), 0644)

	handler := ZipHandler(mustLegacyPolicyFS(t, tmpDir, false))

	tests := []struct {
		name       string
		path       string
		wantStatus int
		checkZip   bool
	}{
		{"download root", "", http.StatusOK, true},
		{"download subdir", "subdir", http.StatusOK, true},
		{"not found", "nonexistent", http.StatusNotFound, false},
		{"not a directory", "file1.txt", http.StatusBadRequest, false},
		{"path traversal blocked", "../../../etc", http.StatusNotFound, false},
		{"windows backslash traversal blocked", "%5c..%5c..%5c", http.StatusBadRequest, false},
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

func TestZipScopeFileRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "only.txt"), []byte("hi"), 0644)
	canonicalDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := ZipHandler(security.PolicyFS{
		CanonicalDir: canonicalDir,
		Scope:        security.ScopeFile,
		FileBase:     "only.txt",
	})
	req := httptest.NewRequest(http.MethodGet, "/__zip", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("ScopeFile ZipHandler got %d, want 400", rec.Code)
	}
}

func TestZipDotfileExclusion(t *testing.T) {
	t.Parallel()
	tmpDir := t.TempDir()

	_ = os.WriteFile(filepath.Join(tmpDir, "visible.txt"), []byte("visible"), 0644)
	_ = os.WriteFile(filepath.Join(tmpDir, ".hidden"), []byte("hidden"), 0644)
	hiddenDir := filepath.Join(tmpDir, ".hiddendir")
	_ = os.Mkdir(hiddenDir, 0755)
	_ = os.WriteFile(filepath.Join(hiddenDir, "secret.txt"), []byte("secret"), 0644)

	handler := ZipHandler(mustLegacyPolicyFS(t, tmpDir, false))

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

	found := false
	for _, f := range zr.File {
		if f.Name == ".hidden" || f.Name == ".hiddendir/secret.txt" {
			t.Errorf("dotfile %q should be excluded from zip", f.Name)
		}
		if f.Name == "visible.txt" {
			found = true
		}
	}
	if !found {
		t.Error("visible.txt should be in zip")
	}

	t.Run("blocks direct zip request for root dotdir with 404 when dotfiles disabled", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/__zip?path=.hiddendir", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("got status %d, want 404", rec.Code)
		}
	})

	t.Run("includes root dotfiles when dotfiles enabled", func(t *testing.T) {
		allowHandler := ZipHandler(mustLegacyPolicyFS(t, tmpDir, true))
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

	handler := ZipHandler(mustLegacyPolicyFS(t, dotRoot, false))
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
	t.Parallel()
	tmpDir := t.TempDir()

	subDir := filepath.Join(tmpDir, "folder")
	_ = os.Mkdir(subDir, 0755)
	_ = os.WriteFile(filepath.Join(tmpDir, "root.txt"), []byte("root content"), 0644)
	_ = os.WriteFile(filepath.Join(subDir, "nested.txt"), []byte("nested content"), 0644)

	handler := ZipHandler(mustLegacyPolicyFS(t, tmpDir, false))
	req := httptest.NewRequest("GET", "/__zip", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("failed to open zip: %v", err)
	}

	expected := map[string]string{
		"root.txt":          "root content",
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
		_ = rc.Close()
		if string(content) != want {
			t.Errorf("%s: got %q, want %q", f.Name, content, want)
		}
		delete(expected, f.Name)
	}

	for name := range expected {
		t.Errorf("missing file in zip: %s", name)
	}
}

func TestUploadCreatesMissingDestDirForNestedUpload(t *testing.T) {
	t.Parallel()

	destDir := filepath.Join(t.TempDir(), "new-uploads")
	h := UploadHandler(destDir, 10<<20)

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := mw.WriteField("path", "nested/sub"); err != nil {
		t.Fatal(err)
	}
	part, err := mw.CreateFormFile("file", "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("uploaded-bytes")); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://localhost:9011/__upload", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /__upload to missing destDir: got %d (%s), want 200", rec.Code, rec.Body.String())
	}
	got, err := os.ReadFile(filepath.Join(destDir, "nested", "sub", "hello.txt"))
	if err != nil {
		t.Fatalf("read uploaded file: %v", err)
	}
	if string(got) != "uploaded-bytes" {
		t.Errorf("uploaded content = %q, want uploaded-bytes", string(got))
	}
}
