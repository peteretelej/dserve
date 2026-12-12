package main

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestParseSize(t *testing.T) {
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
		result, err := parseSize(tt.input)
		if tt.wantErr {
			if err == nil {
				t.Errorf("parseSize(%q) expected error, got nil", tt.input)
			}
		} else {
			if err != nil {
				t.Errorf("parseSize(%q) unexpected error: %v", tt.input, err)
			}
			if result != tt.expected {
				t.Errorf("parseSize(%q) = %d, want %d", tt.input, result, tt.expected)
			}
		}
	}
}

func TestSafeFilename(t *testing.T) {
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
		result := safeFilename(tt.input)
		if result != tt.expected {
			t.Errorf("safeFilename(%q) = %q, want %q", tt.input, result, tt.expected)
		}
	}
}

func TestCreateUniqueFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	f1, p1, err := createUniqueFile(dir, "test.txt")
	if err != nil {
		t.Fatalf("first create failed: %v", err)
	}
	_ = f1.Close()
	if filepath.Base(p1) != "test.txt" {
		t.Errorf("createUniqueFile should return test.txt when file doesn't exist, got %s", filepath.Base(p1))
	}

	f2, p2, err := createUniqueFile(dir, "test.txt")
	if err != nil {
		t.Fatalf("second create failed: %v", err)
	}
	_ = f2.Close()
	if filepath.Base(p2) != "test_1.txt" {
		t.Errorf("createUniqueFile should return test_1.txt when test.txt exists, got %s", filepath.Base(p2))
	}

	f3, p3, err := createUniqueFile(dir, "test.txt")
	if err != nil {
		t.Fatalf("third create failed: %v", err)
	}
	_ = f3.Close()
	if filepath.Base(p3) != "test_2.txt" {
		t.Errorf("createUniqueFile should return test_2.txt when test.txt and test_1.txt exist, got %s", filepath.Base(p3))
	}
}

func TestCreateUniqueFileConcurrentNoOverwrite(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	handler := uploadHandler(dir, 1024*1024)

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

func TestUploadHandler(t *testing.T) {
	dir := t.TempDir()
	handler := uploadHandler(dir, 1024*1024)

	t.Run("successful upload", func(t *testing.T) {
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, _ := writer.CreateFormFile("file", "test.txt")
		_, _ = part.Write([]byte("hello world"))
		writer.Close()

		req := httptest.NewRequest(http.MethodPost, "/__upload", body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("expected status 200, got %d", rec.Code)
		}

		var resp uploadResponse
		_ = json.NewDecoder(rec.Body).Decode(&resp)
		if !resp.Success {
			t.Errorf("expected success=true, got error: %s", resp.Error)
		}
		if resp.Filename != "test.txt" {
			t.Errorf("expected filename=test.txt, got %s", resp.Filename)
		}
		if resp.Size != 11 {
			t.Errorf("expected size=11, got %d", resp.Size)
		}

		content, _ := os.ReadFile(filepath.Join(dir, "test.txt"))
		if string(content) != "hello world" {
			t.Errorf("file content mismatch: %s", string(content))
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
		writer.Close()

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
		smallHandler := uploadHandler(dir, 10)

		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, _ := writer.CreateFormFile("file", "large.txt")
		_, _ = part.Write(bytes.Repeat([]byte("x"), 1000))
		writer.Close()

		req := httptest.NewRequest(http.MethodPost, "/__upload", body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		rec := httptest.NewRecorder()

		smallHandler.ServeHTTP(rec, req)

		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("expected status 413, got %d", rec.Code)
		}
	})

	t.Run("upload with subdirectory", func(t *testing.T) {
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, _ := writer.CreateFormFile("file", "subfile.txt")
		_, _ = part.Write([]byte("subdir content"))
		_ = writer.WriteField("path", "subdir")
		writer.Close()

		req := httptest.NewRequest(http.MethodPost, "/__upload", body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("expected status 200, got %d", rec.Code)
		}

		content, err := os.ReadFile(filepath.Join(dir, "subdir", "subfile.txt"))
		if err != nil {
			t.Errorf("file not created in subdir: %v", err)
		}
		if string(content) != "subdir content" {
			t.Errorf("file content mismatch: %s", string(content))
		}
	})

	t.Run("path traversal blocked", func(t *testing.T) {
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, _ := writer.CreateFormFile("file", "../../../etc/passwd")
		_, _ = part.Write([]byte("evil content"))
		writer.Close()

		req := httptest.NewRequest(http.MethodPost, "/__upload", body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		rec := httptest.NewRecorder()

		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("expected status 200, got %d", rec.Code)
		}

		var resp uploadResponse
		_ = json.NewDecoder(rec.Body).Decode(&resp)
		if resp.Filename != "passwd" {
			t.Errorf("expected sanitized filename 'passwd', got %s", resp.Filename)
		}

		// Verify the sanitized file was created inside the temp dir
		uploadedPath := filepath.Join(dir, "passwd")
		if _, err := os.Stat(uploadedPath); err != nil {
			t.Errorf("expected sanitized upload in temp dir: %v", err)
		}

		// Verify the path is inside the temp directory
		absUploaded, _ := filepath.Abs(uploadedPath)
		absDir, _ := filepath.Abs(dir)
		rel, _ := filepath.Rel(absDir, absUploaded)
		if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			t.Error("uploaded file escaped temp directory")
		}
	})

	t.Run("rejects Windows reserved filename", func(t *testing.T) {
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, _ := writer.CreateFormFile("file", "CON.txt")
		_, _ = part.Write([]byte("bad"))
		_ = writer.Close()

		req := httptest.NewRequest(http.MethodPost, "/__upload", body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 for reserved filename, got %d", rec.Code)
		}
	})

	t.Run("root slash path uploads to root instead of underscore dir", func(t *testing.T) {
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, _ := writer.CreateFormFile("file", "rootfile.txt")
		_, _ = part.Write([]byte("root"))
		_ = writer.WriteField("path", "/")
		_ = writer.Close()

		req := httptest.NewRequest(http.MethodPost, "/__upload", body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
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
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, _ := writer.CreateFormFile("file", "deep.txt")
		_, _ = part.Write([]byte("deep"))
		_ = writer.WriteField("path", "/a/b/")
		_ = writer.Close()

		req := httptest.NewRequest(http.MethodPost, "/__upload", body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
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
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)
		part, _ := writer.CreateFormFile("file", "q.txt")
		_, _ = part.Write([]byte("payload"))
		_ = writer.Close()

		req := httptest.NewRequest(http.MethodPost, "/__upload?path=%ZZ", body)
		req.Header.Set("Content-Type", writer.FormDataContentType())
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 for malformed query, got %d", rec.Code)
		}
	})
}

