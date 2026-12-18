package render

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peteretelej/dserve/v3/internal/security"
)

func TestMarkdownRendererGFMSafetyAndTOC(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	docWithTOC := strings.Join([]string{
		"# Project `dserve` Guide",
		"",
		"Visit https://example.com and ~~old text~~.",
		"",
		"| Name | Value |",
		"| --- | --- |",
		"| alpha | 1 |",
		"",
		"- [x] done task",
		"- [ ] open task",
		"",
		"## Setup Steps",
		"",
		"```go",
		"fmt.Println(\"hello\")",
		"```",
		"",
		"### Security Notes",
		"",
		"<script>alert('xss')</script>",
		"<img src=x onerror=alert(1)>",
		"",
	}, "\n")

	docShort := "# Only One\n\n## And Two\n\nPlain body.\n"

	_ = os.WriteFile(filepath.Join(dir, "guide.md"), []byte(docWithTOC), 0644)
	_ = os.WriteFile(filepath.Join(dir, "short.markdown"), []byte(docShort), 0644)

	pfs := mustLegacyPolicyFS(t, dir, false)
	handler := NewMountHandler(MountHandlerConfig{
		PolicyFS:       pfs,
		RenderMarkdown: true,
		Live:           true,
		EventsPath:     "/m/test/__dserve_events",
	})

	t.Run("renders GFM, safe HTML omission, server-side TOC, copy script, and live reload", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/guide.md", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /guide.md: got %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("Content-Type = %q, want text/html", ct)
		}

		body := rec.Body.String()
		mustContain := []string{
			"<title>Project dserve Guide</title>",
			"<table>",
			"<td>alpha</td>",
			"<del>old text</del>",
			`type="checkbox"`,
			`<a href="https://example.com"`,
			`<details class="dserve-toc"><summary>Contents</summary><ul>`,
			`<h1 id="project-dserve-guide">`,
			`<a href="#project-dserve-guide">Project dserve Guide</a>`,
			`<h2 id="setup-steps">`,
			`<a href="#setup-steps">Setup Steps</a>`,
			`<h3 id="security-notes">`,
			`<a href="#security-notes">Security Notes</a>`,
			`href="?raw=1"`,
			`navigator.clipboard.writeText`,
			`dserve-md-theme`,
			`"/m/test/__dserve_events"`,
			`EventSource`,
		}
		for _, want := range mustContain {
			if !strings.Contains(body, want) {
				t.Errorf("rendered HTML missing %q", want)
			}
		}

		mustNotContain := []string{
			"<script>alert('xss')</script>",
			"onerror=alert(1)",
			"dserve`dserve",
		}
		for _, bad := range mustNotContain {
			if strings.Contains(body, bad) {
				t.Errorf("rendered HTML unexpectedly contained %q", bad)
			}
		}
	})

	t.Run("omits TOC when fewer than 3 headings and supports .markdown extension", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/short.markdown", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET /short.markdown: got %d, want 200", rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, `<details class="dserve-toc">`) {
			t.Errorf("expected no TOC element for < 3 headings")
		}
		if !strings.Contains(body, "<title>Only One</title>") {
			t.Errorf("expected H1 title in rendered .markdown")
		}
	})

	t.Run("skips live reload on _dserve_nolive=1", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/guide.md?_dserve_nolive=1", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("got %d, want 200", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "EventSource") {
			t.Error("expected live reload script to be skipped on _dserve_nolive=1")
		}
	})

	t.Run("serves raw markdown on ?raw=1", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/guide.md?raw=1", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("got %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
			t.Errorf("Content-Type = %q, want text/markdown", ct)
		}
		if rec.Body.String() != docWithTOC {
			t.Error("expected exact raw markdown content on ?raw=1")
		}
		if strings.Contains(rec.Body.String(), "EventSource") {
			t.Error("live reload must not inject into raw text/markdown")
		}
	})

	t.Run("serves raw markdown on Accept: text/markdown without text/html", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/guide.md", nil)
		req.Header.Set("Accept", "text/markdown")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("got %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
			t.Errorf("Content-Type = %q, want text/markdown", ct)
		}
		if rec.Body.String() != docWithTOC {
			t.Error("expected exact raw markdown for Accept: text/markdown")
		}
	})

	t.Run("renders HTML when Accept includes both text/html and text/markdown", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/guide.md", nil)
		req.Header.Set("Accept", "text/html, text/markdown")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("got %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("Content-Type = %q, want text/html", ct)
		}
	})

	t.Run("HEAD returns HTML headers without body", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodHead, "/guide.md", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("HEAD /guide.md: got %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("HEAD Content-Type = %q, want text/html", ct)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("HEAD response should have empty body, got %d bytes", rec.Body.Len())
		}
		if rec.Header().Get("Content-Length") == "" {
			t.Error("HEAD response should include Content-Length")
		}
	})
}

func TestMarkdownLargeFileFallsBackToRaw(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	huge := append([]byte("# Huge\n\n"), bytes.Repeat([]byte("a"), int(maxMarkdownBytes)+64)...)
	if err := os.WriteFile(filepath.Join(dir, "huge.md"), huge, 0644); err != nil {
		t.Fatal(err)
	}

	handler := StaticHandler(mustLegacyPolicyFS(t, dir, false), StaticOptions{RenderMarkdown: true})
	req := httptest.NewRequest(http.MethodGet, "/huge.md", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET /huge.md: got %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Errorf("large markdown Content-Type = %q, want text/markdown", ct)
	}
	if int64(rec.Body.Len()) != int64(len(huge)) {
		t.Errorf("large markdown body len = %d, want %d", rec.Body.Len(), len(huge))
	}
}

func TestMarkdownScopeFileAndUIHandler(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	mdPath := filepath.Join(dir, "notes.md")
	_ = os.WriteFile(mdPath, []byte("# Scoped Note\n\nHello.\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "sibling.md"), []byte("# Sibling\n"), 0644)

	canonicalDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	filePFS := security.PolicyFS{
		CanonicalDir: canonicalDir,
		Scope:        security.ScopeFile,
		FileBase:     "notes.md",
	}

	staticH := StaticHandler(filePFS, StaticOptions{RenderMarkdown: true})
	for _, target := range []string{"/", "/notes.md"} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		staticH.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: got %d, want 200", target, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "<h1 id=\"scoped-note\">Scoped Note</h1>") {
			t.Errorf("GET %s: expected rendered markdown, got %q", target, rec.Body.String())
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/sibling.md", nil)
	rec := httptest.NewRecorder()
	staticH.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /sibling.md on ScopeFile: got %d, want 404", rec.Code)
	}

	uiH := UIHandler(mustLegacyPolicyFS(t, dir, false), UIOptions{RenderMarkdown: true})
	req2 := httptest.NewRequest(http.MethodGet, "/notes.md", nil)
	rec2 := httptest.NewRecorder()
	uiH.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.HasPrefix(rec2.Header().Get("Content-Type"), "text/html") {
		t.Errorf("UIHandler RenderMarkdown GET /notes.md: got (%d, %q), want (200, text/html)", rec2.Code, rec2.Header().Get("Content-Type"))
	}
}
