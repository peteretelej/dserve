package main

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlineSet bool
}

func (d *deadlineRecorder) SetWriteDeadline(time.Time) error {
	d.deadlineSet = true
	return nil
}

func TestShouldCompress(t *testing.T) {
	tests := []struct {
		contentType string
		want        bool
	}{
		{"text/html", true},
		{"text/html; charset=utf-8", true},
		{"text/css", true},
		{"text/plain", true},
		{"text/xml", true},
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
			if got := shouldCompress(tt.contentType); got != tt.want {
				t.Errorf("shouldCompress(%q) = %v, want %v", tt.contentType, got, tt.want)
			}
		})
	}
}

func TestGzipMiddleware(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>Hello World</body></html>"))
	})

	wrapped := gzipMiddleware(handler)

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
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte{0x89, 0x50, 0x4E, 0x47}) // PNG magic bytes
	})

	wrapped := gzipMiddleware(handler)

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
		wrapped := gzipMiddleware(handler)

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
		wrapped := gzipMiddleware(handler)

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
		wrapped := gzipMiddleware(handler)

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
		wrapped := gzipMiddleware(handler)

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
		wrapped := gzipMiddleware(handler)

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
}

func TestGzipResponseWriter(t *testing.T) {
	t.Run("handles multiple writes", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("first "))
			_, _ = w.Write([]byte("second "))
			_, _ = w.Write([]byte("third"))
		})

		wrapped := gzipMiddleware(handler)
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
