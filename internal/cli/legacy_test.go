package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peteretelej/dserve/v3/internal/security"
	"github.com/peteretelej/dserve/v3/internal/watch"
)

var fakeFSHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "fs") })

func TestAuthInit(t *testing.T) {
	tests := []struct {
		input   string
		wantErr bool
		wantNil bool
	}{
		{"", false, true},
		{"admin:password123", false, false},
		{"user:pass", false, false},
		{"ab:c", true, true},       // username too short
		{"abc:", true, true},       // no password
		{":password", true, true},  // no username
		{"nopassword", true, true}, // no colon
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			t.Parallel()
			c, err := security.ParseBasicAuth(tt.input)
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseBasicAuth(%q) error = %v, wantErr %v", tt.input, err, tt.wantErr)
			}
			if tt.wantNil && c != nil {
				t.Errorf("ParseBasicAuth(%q) creds should be nil", tt.input)
			}
			if !tt.wantNil && c == nil {
				t.Errorf("ParseBasicAuth(%q) creds should not be nil", tt.input)
			}
		})
	}
}

func TestAuthInitParsesCorrectly(t *testing.T) {
	t.Parallel()
	c, err := security.ParseBasicAuth("myuser:mypassword")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.Username != "myuser" {
		t.Errorf("expected username 'myuser', got %q", c.Username)
	}
	if c.Password != "mypassword" {
		t.Errorf("expected password 'mypassword', got %q", c.Password)
	}
}

func TestValidBasicAuth(t *testing.T) {
	t.Parallel()
	creds := &security.AuthCreds{
		Username: "test",
		Password: "want12345",
	}

	tests := []struct {
		username string
		password string
		valid    bool
	}{
		{"tester", "abc", false},
		{"test", "want12345", true},
		{"test", "wrongpass", false},
		{"wronguser", "want12345", false},
	}

	for _, tt := range tests {
		t.Run(tt.username, func(t *testing.T) {
			t.Parallel()
			req, err := http.NewRequest("GET", "/", nil)
			if err != nil {
				t.Fatalf("failed to create request: %v", err)
			}
			auth := []byte(tt.username + ":" + tt.password)
			req.Header.Set("Authorization",
				fmt.Sprintf("Basic %s", base64.StdEncoding.EncodeToString(auth)))

			valid := security.ValidBasicAuth(req, creds)
			if tt.valid != valid {
				t.Errorf("expected valid %t, got %t", tt.valid, valid)
			}
		})
	}
}

func TestValidBasicAuthNoCreds(t *testing.T) {
	t.Parallel()
	req, _ := http.NewRequest("GET", "/", nil)
	if security.ValidBasicAuth(req, nil) {
		t.Error("ValidBasicAuth should return false when creds is nil")
	}
}

func TestValidBasicAuthNoHeader(t *testing.T) {
	t.Parallel()
	creds := &security.AuthCreds{Username: "test", Password: "pass"}

	req, _ := http.NewRequest("GET", "/", nil)
	if security.ValidBasicAuth(req, creds) {
		t.Error("ValidBasicAuth should return false when no auth header")
	}
}

func TestBASICAUTH(t *testing.T) {
	t.Parallel()
	creds := &security.AuthCreds{Username: "user", Password: "pass"}

	handler := security.BasicAuthMiddleware(fakeFSHandler, creds)

	t.Run("rejects unauthenticated", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Errorf("expected 401, got %d", rec.Code)
		}
		if rec.Header().Get("WWW-Authenticate") == "" {
			t.Error("expected WWW-Authenticate header")
		}
	})

	t.Run("allows authenticated", func(t *testing.T) {
		req := httptest.NewRequest("GET", "/", nil)
		auth := base64.StdEncoding.EncodeToString([]byte("user:pass"))
		req.Header.Set("Authorization", "Basic "+auth)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("expected 200, got %d", rec.Code)
		}
		if rec.Body.String() != "fs" {
			t.Errorf("expected body 'fs', got %q", rec.Body.String())
		}
	})
}

func TestPolicyFSAllDepthDotfilesAndSecrets(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".hidden"), []byte("hidden"), 0644)
	_ = os.WriteFile(filepath.Join(dir, ".env"), []byte("SECRET=1"), 0644)
	_ = os.MkdirAll(filepath.Join(dir, ".git"), 0755)
	_ = os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("[core]"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "visible"), []byte("ok"), 0644)
	_ = os.MkdirAll(filepath.Join(dir, "path", "to"), 0755)
	_ = os.WriteFile(filepath.Join(dir, "path", "to", ".hidden"), []byte("nested-hidden"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "path", "to", ".env"), []byte("NESTED=1"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "path", "to", "id_rsa"), []byte("key"), 0644)

	handler := NewLegacyHandler(&Config{Dir: dir})

	tests := []struct {
		path       string
		wantStatus int
	}{
		{"/.hidden", http.StatusNotFound},
		{"/.git", http.StatusNotFound},
		{"/.git/config", http.StatusNotFound},
		{"/.env", http.StatusNotFound},
		{"/path/to/.hidden", http.StatusNotFound},
		{"/path/to/.env", http.StatusNotFound},
		{"/path/to/id_rsa", http.StatusNotFound},
		{"/visible", http.StatusOK},
		{"/", http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest("GET", tt.path, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("path %q: expected %d, got %d", tt.path, tt.wantStatus, rec.Code)
			}
		})
	}
}

func TestBasicAuthProtectsAllEndpoints(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html><body>home</body></html>"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("secret"), 0644)

	lr, err := watch.NewLegacy("*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lr.Close() })

	handler := NewLegacyHandler(&Config{
		Dir:        dir,
		Auth:       &security.AuthCreds{Username: "admin", Password: "secret"},
		SPA:        "index.html",
		Compress:   true,
		LiveReload: lr,
		Upload:     &UploadConfig{Dir: dir, MaxBytes: 1024 * 1024},
		Zip:        true,
		WebUI:      true,
	})

	endpoints := []struct {
		method string
		target string
	}{
		{http.MethodGet, "/"},
		{http.MethodGet, "/secret.txt"},
		{http.MethodGet, "/missing/spa/route"},
		{http.MethodGet, "/__browse/"},
		{http.MethodGet, "/__browse/secret.txt"},
		{http.MethodGet, "/__zip"},
		{http.MethodPost, "/__upload"},
		{http.MethodGet, "/__livereload"},
	}

	for _, ep := range endpoints {
		t.Run("unauthenticated "+ep.method+" "+ep.target, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(ep.method, ep.target, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s without auth: got %d, want 401", ep.method, ep.target, rec.Code)
			}
		})
	}

	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:secret"))

	t.Run("authenticated requests succeed", func(t *testing.T) {
		t.Parallel()
		for _, target := range []string{"/missing/spa/route", "/__browse/", "/__zip"} {
			req := httptest.NewRequest(http.MethodGet, target, nil)
			req.Header.Set("Authorization", authHeader)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Errorf("GET %s with auth: got %d, want 200", target, rec.Code)
			}
		}

		var body bytes.Buffer
		w := multipart.NewWriter(&body)
		part, _ := w.CreateFormFile("file", "authed.txt")
		_, _ = part.Write([]byte("ok"))
		_ = w.Close()

		req := httptest.NewRequest(http.MethodPost, "/__upload", &body)
		req.Header.Set("Authorization", authHeader)
		req.Header.Set("Content-Type", w.FormDataContentType())
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("POST /__upload with auth: got %d, want 200", rec.Code)
		}
	})
}

func TestLiveReloadWithCompressDoesNotCorruptHTML(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!DOCTYPE html><html><body><h1>Hello</h1></body></html>"), 0644)

	lr, err := watch.NewLegacy("*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lr.Close() })

	handler := NewLegacyHandler(&Config{
		Dir:        dir,
		Compress:   true,
		LiveReload: lr,
		SPA:        "index.html",
	})

	for _, target := range []string{"/", "/app/users/42"} {
		t.Run(target, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, target, nil)
			req.Header.Set("Accept-Encoding", "gzip")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("got %d, want 200", rec.Code)
			}
			if rec.Header().Get("Content-Encoding") != "gzip" {
				t.Fatalf("expected Content-Encoding: gzip, got %q", rec.Header().Get("Content-Encoding"))
			}

			gr, err := gzip.NewReader(rec.Body)
			if err != nil {
				t.Fatalf("gzip stream corrupted: %v", err)
			}
			defer gr.Close()

			decompressed, err := io.ReadAll(gr)
			if err != nil {
				t.Fatalf("failed reading gzip body: %v", err)
			}
			html := string(decompressed)
			if !strings.Contains(html, "<h1>Hello</h1>") || !strings.Contains(html, `"/__livereload"`) || !strings.Contains(html, "EventSource") {
				t.Errorf("unexpected decompressed HTML: %q", html)
			}
		})
	}
}

func TestWebUILiveReloadInjectsBrowseHTML(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!DOCTYPE html><html><body><h1>Index</h1></body></html>"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "page.htm"), []byte("<html><body><p>Legacy</p></body></html>"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "app.js"), []byte("console.log('ok');"), 0644)

	lr, err := watch.NewLegacy("*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lr.Close() })

	handler := NewLegacyHandler(&Config{
		Dir:        dir,
		WebUI:      true,
		LiveReload: lr,
	})

	tests := []struct {
		name       string
		target     string
		accept     string
		wantSubstr string
		wantReload bool
	}{
		{"htm file", "/__browse/page.htm", "", "<p>Legacy</p>", true},
		{"html file", "/__browse/index.html", "", "<h1>Index</h1>", true},
		{"js file", "/__browse/app.js", "", "console.log('ok');", false},
		{"directory listing", "/__browse/", "", `basePath:"/__browse"`, true},
		{"directory json", "/__browse/", "application/json", `"page.htm"`, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodGet, tt.target, nil)
			if tt.accept != "" {
				req.Header.Set("Accept", tt.accept)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s: got %d, want 200", tt.target, rec.Code)
			}
			body := rec.Body.String()
			if !strings.Contains(body, tt.wantSubstr) {
				t.Errorf("GET %s: missing %q in body %q", tt.target, tt.wantSubstr, body)
			}
			hasReload := strings.Contains(body, `"/__livereload"`) && strings.Contains(body, "EventSource")
			if hasReload != tt.wantReload {
				t.Errorf("GET %s: live reload injected=%v, want %v", tt.target, hasReload, tt.wantReload)
			}
		})
	}
}

func TestLegacyWebUIRendersMarkdownWhileRootStaysRaw(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Legacy Doc\n\nHello **world**.\n"), 0644); err != nil {
		t.Fatal(err)
	}
	handler := NewLegacyHandler(&Config{
		Dir:   dir,
		WebUI: true,
	})

	browseReq := httptest.NewRequest(http.MethodGet, "/__browse/README.md", nil)
	browseRec := httptest.NewRecorder()
	handler.ServeHTTP(browseRec, browseReq)
	if browseRec.Code != http.StatusOK {
		t.Fatalf("GET /__browse/README.md: got %d, want 200", browseRec.Code)
	}
	if ct := browseRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("GET /__browse/README.md Content-Type = %q, want text/html", ct)
	}
	if !strings.Contains(browseRec.Body.String(), "<strong>world</strong>") {
		t.Errorf("GET /__browse/README.md did not render markdown HTML: %s", browseRec.Body.String())
	}

	rootReq := httptest.NewRequest(http.MethodGet, "/README.md", nil)
	rootRec := httptest.NewRecorder()
	handler.ServeHTTP(rootRec, rootReq)
	if rootRec.Code != http.StatusOK {
		t.Fatalf("GET /README.md: got %d, want 200", rootRec.Code)
	}
	if ct := rootRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Errorf("GET /README.md Content-Type = %q, want text/markdown", ct)
	}
	if strings.Contains(rootRec.Body.String(), "<strong>") {
		t.Errorf("GET /README.md should serve raw markdown in legacy root mode")
	}
}

func TestParseFlagsOptionalLiveAndSPA(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		args      []string
		wantLive  bool
		liveVal   string
		wantSPA   bool
		spaVal    string
		wantLocal bool
		wantAuth  string
		wantPort  int
		wantDir   string
	}{
		{
			name:     "bare live",
			args:     []string{"--live"},
			wantLive: true,
			liveVal:  "*",
			wantPort: 9011,
			wantDir:  "./",
		},
		{
			name:     "bare spa and live",
			args:     []string{"--spa", "--live"},
			wantLive: true,
			liveVal:  "*",
			wantSPA:  true,
			spaVal:   "index.html",
			wantPort: 9011,
			wantDir:  "./",
		},
		{
			name:     "equals values",
			args:     []string{"--spa=app.html", "--live=*.html,*.css"},
			wantLive: true,
			liveVal:  "*.html,*.css",
			wantSPA:  true,
			spaVal:   "app.html",
			wantPort: 9011,
			wantDir:  "./",
		},
		{
			name:     "explicit false",
			args:     []string{"--spa=false", "--live=false"},
			wantPort: 9011,
			wantDir:  "./",
		},
		{
			name:      "space-separated spa preserves trailing auth and local flags",
			args:      []string{"--spa", "app.html", "--basicauth", "admin:secret", "--local", "--port", "8081"},
			wantSPA:   true,
			spaVal:    "app.html",
			wantLocal: true,
			wantAuth:  "admin:secret",
			wantPort:  8081,
			wantDir:   "./",
		},
		{
			name:      "space-separated live preserves trailing flags",
			args:      []string{"-live", "*.html,*.css", "-local", "-port", "8082"},
			wantLive:  true,
			liveVal:   "*.html,*.css",
			wantLocal: true,
			wantPort:  8082,
			wantDir:   "./",
		},
		{
			name:     "value-taking flag arg starting with -live is preserved",
			args:     []string{"--dir", "-live", "--port", "9012"},
			wantPort: 9012,
			wantDir:  "-live",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts, err := parseFlags(tt.args)
			if err != nil {
				t.Fatalf("parseFlags(%v) unexpected error: %v", tt.args, err)
			}
			if opts.live.set != tt.wantLive || opts.live.val != tt.liveVal {
				t.Errorf("live = (%v, %q), want (%v, %q)", opts.live.set, opts.live.val, tt.wantLive, tt.liveVal)
			}
			if opts.spa.set != tt.wantSPA || opts.spa.val != tt.spaVal {
				t.Errorf("spa = (%v, %q), want (%v, %q)", opts.spa.set, opts.spa.val, tt.wantSPA, tt.spaVal)
			}
			if opts.local != tt.wantLocal || opts.basicauth != tt.wantAuth || opts.port != tt.wantPort || opts.dir != tt.wantDir {
				t.Errorf("got local=%v auth=%q port=%d dir=%q", opts.local, opts.basicauth, opts.port, opts.dir)
			}
		})
	}
}

func TestParseFlagsRejectsUnexpectedTrailingArgs(t *testing.T) {
	t.Parallel()

	_, err := parseFlags([]string{"-port", "9011", "unexpected-positional"})
	if err == nil {
		t.Fatal("expected error for unexpected trailing argument in legacy mode")
	}
	if security.CodeOf(err) != security.CodeInvalidArgs {
		t.Errorf("expected code %s, got %q (%v)", security.CodeInvalidArgs, security.CodeOf(err), err)
	}
}
