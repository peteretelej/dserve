package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
	}

	for _, tc := range cases {
		if err := os.WriteFile(filepath.Join(dir, tc.name), []byte(tc.content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	fs := http.FileServer(http.Dir(dir))

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, "/"+tc.name, nil)
			rec := httptest.NewRecorder()
			fs.ServeHTTP(rec, req)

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
