package render

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peteretelej/dserve/v3/internal/security"
)

func TestHorizontalPolicyFSSecurityParity(t *testing.T) {
	t.Parallel()

	outsideDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(outsideDir, "outside.txt"), []byte("OUTSIDE_SECRET"), 0644)
	_ = os.WriteFile(filepath.Join(outsideDir, "outside.md"), []byte("# OUTSIDE_MD_SECRET"), 0644)

	mountDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(mountDir, "public"), 0755)
	_ = os.MkdirAll(filepath.Join(mountDir, "sub", ".git"), 0755)
	_ = os.WriteFile(filepath.Join(mountDir, "index.html"), []byte("<html><body>SPA_INDEX</body></html>"), 0644)
	_ = os.WriteFile(filepath.Join(mountDir, "visible.txt"), []byte("VISIBLE_OK"), 0644)
	_ = os.WriteFile(filepath.Join(mountDir, "doc.md"), []byte("# Visible Doc"), 0644)
	_ = os.WriteFile(filepath.Join(mountDir, ".env"), []byte("ROOT_ENV_SECRET"), 0644)
	_ = os.WriteFile(filepath.Join(mountDir, "sub", ".env"), []byte("SUB_ENV_SECRET"), 0644)
	_ = os.WriteFile(filepath.Join(mountDir, "sub", ".git", "config"), []byte("GIT_SECRET"), 0644)
	_ = os.WriteFile(filepath.Join(mountDir, "sub", "id_rsa"), []byte("SSH_KEY_SECRET"), 0644)
	_ = os.WriteFile(filepath.Join(mountDir, "sub", "credentials.json"), []byte("CRED_SECRET"), 0644)
	_ = os.WriteFile(filepath.Join(mountDir, "sub", "prod.tfstate"), []byte("TFSTATE_SECRET"), 0644)
	_ = os.WriteFile(filepath.Join(mountDir, "public", "ok.txt"), []byte("PUBLIC_OK"), 0644)

	pfs := mustLegacyPolicyFS(t, mountDir, false)

	// Build all 5 renderer surfaces over the exact same PolicyFS.
	staticH := StaticHandler(pfs, StaticOptions{RenderMarkdown: false})
	markdownH := StaticHandler(pfs, StaticOptions{RenderMarkdown: true})
	uiH := UIHandler(pfs, UIOptions{RenderMarkdown: true, ZipEnabled: true})
	spaH := NewMountHandler(MountHandlerConfig{
		PolicyFS:       pfs,
		RenderMarkdown: true,
		SPAFallback:    "index.html",
	})
	zipH := ZipHandler(pfs)

	nestedSecretPaths := []string{
		"/.env",
		"/sub/.env",
		"/sub/.git/config",
		"/sub/id_rsa",
		"/sub/credentials.json",
		"/sub/prod.tfstate",
	}

	t.Run("all-depth dotfiles and secrets blocked uniformly across all 5 renderers", func(t *testing.T) {
		renderers := []struct {
			name string
			h    http.Handler
		}{
			{"static", staticH},
			{"markdown", markdownH},
			{"ui", uiH},
			{"spa", spaH},
		}

		for _, r := range renderers {
			for _, target := range nestedSecretPaths {
				req := httptest.NewRequest(http.MethodGet, target, nil)
				rec := httptest.NewRecorder()
				r.h.ServeHTTP(rec, req)
				if rec.Code != http.StatusNotFound {
					t.Errorf("%s GET %s: got %d, want 404 (body=%q)", r.name, target, rec.Code, rec.Body.String())
				}
				if strings.Contains(rec.Body.String(), "SECRET") || strings.Contains(rec.Body.String(), "SPA_INDEX") {
					t.Errorf("%s GET %s leaked secret or fell back to SPA", r.name, target)
				}
			}
		}

		// Directory listing via UI must exclude nested secrets.
		uiReq := httptest.NewRequest(http.MethodGet, "/sub/", nil)
		uiReq.Header.Set("Accept", "application/json")
		uiRec := httptest.NewRecorder()
		uiH.ServeHTTP(uiRec, uiReq)
		if uiRec.Code != http.StatusOK {
			t.Fatalf("UI GET /sub/: got %d, want 200", uiRec.Code)
		}
		var subFiles []fileInfo
		if err := json.NewDecoder(uiRec.Body).Decode(&subFiles); err != nil {
			t.Fatalf("decode UI /sub/ JSON: %v", err)
		}
		if len(subFiles) != 0 {
			t.Errorf("UI /sub/ listing leaked hidden/secret entries: %+v", subFiles)
		}

		// ZIP archive must exclude all-depth dotfiles and secrets and block direct secret dirs.
		zipReq := httptest.NewRequest(http.MethodGet, "/__zip", nil)
		zipRec := httptest.NewRecorder()
		zipH.ServeHTTP(zipRec, zipReq)
		if zipRec.Code != http.StatusOK {
			t.Fatalf("ZIP GET /__zip: got %d, want 200", zipRec.Code)
		}
		zr, err := zip.NewReader(bytes.NewReader(zipRec.Body.Bytes()), int64(zipRec.Body.Len()))
		if err != nil {
			t.Fatalf("open zip: %v", err)
		}
		for _, f := range zr.File {
			for _, secret := range []string{".env", ".git", "id_rsa", "credentials.json", "tfstate"} {
				if strings.Contains(f.Name, secret) {
					t.Errorf("ZIP leaked secret entry %q", f.Name)
				}
			}
		}

		gitZipReq := httptest.NewRequest(http.MethodGet, "/__zip?path=sub/.git", nil)
		gitZipRec := httptest.NewRecorder()
		zipH.ServeHTTP(gitZipRec, gitZipReq)
		if gitZipRec.Code != http.StatusNotFound {
			t.Errorf("ZIP sub/.git: got %d, want 404", gitZipRec.Code)
		}
	})

	t.Run("external symlinks and in-tree secret aliases blocked across all 5 renderers", func(t *testing.T) {
		if !createSymlinkOrSkip(t, filepath.Join(outsideDir, "outside.txt"), filepath.Join(mountDir, "public", "escape.txt")) {
			return
		}
		createSymlinkOrSkip(t, filepath.Join(outsideDir, "outside.md"), filepath.Join(mountDir, "public", "escape.md"))
		createSymlinkOrSkip(t, outsideDir, filepath.Join(mountDir, "public", "escapedir"))
		createSymlinkOrSkip(t, filepath.Join("..", ".env"), filepath.Join(mountDir, "public", "alias.txt"))
		createSymlinkOrSkip(t, filepath.Join("..", ".env"), filepath.Join(mountDir, "public", "alias.md"))

		blockedTargets := []string{
			"/public/escape.txt",
			"/public/escape.md",
			"/public/escapedir/outside.txt",
			"/public/alias.txt",
			"/public/alias.md",
		}

		renderers := []struct {
			name string
			h    http.Handler
		}{
			{"static", staticH},
			{"markdown", markdownH},
			{"ui", uiH},
			{"spa", spaH},
		}

		for _, r := range renderers {
			for _, target := range blockedTargets {
				req := httptest.NewRequest(http.MethodGet, target, nil)
				rec := httptest.NewRecorder()
				r.h.ServeHTTP(rec, req)
				if rec.Code != http.StatusNotFound {
					t.Errorf("%s GET %s: got %d, want 404", r.name, target, rec.Code)
				}
				if strings.Contains(rec.Body.String(), "SECRET") || strings.Contains(rec.Body.String(), "SPA_INDEX") {
					t.Errorf("%s GET %s leaked secret or fell back to SPA", r.name, target)
				}
			}
		}

		// UI listing of /public/ must show only ok.txt.
		uiReq := httptest.NewRequest(http.MethodGet, "/public/", nil)
		uiReq.Header.Set("Accept", "application/json")
		uiRec := httptest.NewRecorder()
		uiH.ServeHTTP(uiRec, uiReq)
		var pubFiles []fileInfo
		_ = json.NewDecoder(uiRec.Body).Decode(&pubFiles)
		if len(pubFiles) != 1 || pubFiles[0].Name != "ok.txt" {
			t.Errorf("UI /public/ listing leaked symlinks: %+v", pubFiles)
		}

		// ZIP of /public must contain only ok.txt and never follow escaping/secret symlinks.
		zipReq := httptest.NewRequest(http.MethodGet, "/__zip?path=public", nil)
		zipRec := httptest.NewRecorder()
		zipH.ServeHTTP(zipRec, zipReq)
		if zipRec.Code != http.StatusOK {
			t.Fatalf("ZIP /public: got %d, want 200", zipRec.Code)
		}
		zr, err := zip.NewReader(bytes.NewReader(zipRec.Body.Bytes()), int64(zipRec.Body.Len()))
		if err != nil {
			t.Fatalf("open zip: %v", err)
		}
		if len(zr.File) != 1 || zr.File[0].Name != "ok.txt" {
			names := make([]string, 0, len(zr.File))
			for _, f := range zr.File {
				names = append(names, f.Name)
			}
			t.Errorf("ZIP /public leaked symlinks: %v", names)
		}

		escDirZip := httptest.NewRecorder()
		zipH.ServeHTTP(escDirZip, httptest.NewRequest(http.MethodGet, "/__zip?path=public/escapedir", nil))
		if escDirZip.Code != http.StatusNotFound {
			t.Errorf("ZIP public/escapedir: got %d, want 404", escDirZip.Code)
		}
	})

	t.Run("ScopeFile blocks sibling reads across all 5 renderers", func(t *testing.T) {
		fileDir := t.TempDir()
		_ = os.WriteFile(filepath.Join(fileDir, "report.md"), []byte("# Allowed Report\n"), 0644)
		_ = os.WriteFile(filepath.Join(fileDir, "sibling.txt"), []byte("SIBLING_SECRET"), 0644)
		_ = os.WriteFile(filepath.Join(fileDir, "sibling.md"), []byte("# SIBLING_MD"), 0644)
		_ = os.WriteFile(filepath.Join(fileDir, ".env"), []byte("FILE_ENV_SECRET"), 0644)

		canonDir, err := filepath.EvalSymlinks(fileDir)
		if err != nil {
			t.Fatal(err)
		}
		filePFS := security.PolicyFS{
			CanonicalDir: canonDir,
			Scope:        security.ScopeFile,
			FileBase:     "report.md",
		}

		renderers := []struct {
			name string
			h    http.Handler
		}{
			{"static", StaticHandler(filePFS, StaticOptions{RenderMarkdown: false})},
			{"markdown", StaticHandler(filePFS, StaticOptions{RenderMarkdown: true})},
			{"ui", UIHandler(filePFS, UIOptions{RenderMarkdown: true})},
			{"spa", NewMountHandler(MountHandlerConfig{PolicyFS: filePFS, RenderMarkdown: true, SPAFallback: "sibling.txt"})},
		}

		for _, r := range renderers {
			for _, target := range []string{"/sibling.txt", "/sibling.md", "/.env"} {
				rec := httptest.NewRecorder()
				r.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
				if rec.Code != http.StatusNotFound {
					t.Errorf("ScopeFile %s GET %s: got %d, want 404", r.name, target, rec.Code)
				}
				if strings.Contains(rec.Body.String(), "SIBLING") || strings.Contains(rec.Body.String(), "SECRET") {
					t.Errorf("ScopeFile %s GET %s leaked sibling content", r.name, target)
				}
			}

			rec := httptest.NewRecorder()
			r.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Allowed Report") {
				t.Errorf("ScopeFile %s GET /: got (%d, %q), want 200 Allowed Report", r.name, rec.Code, rec.Body.String())
			}
		}

		zipRec := httptest.NewRecorder()
		ZipHandler(filePFS).ServeHTTP(zipRec, httptest.NewRequest(http.MethodGet, "/__zip", nil))
		if zipRec.Code != http.StatusBadRequest {
			t.Errorf("ScopeFile ZIP: got %d, want 400", zipRec.Code)
		}
	})

	t.Run("post-registration root-swap symlink blocked across all 5 renderers", func(t *testing.T) {
		parent := t.TempDir()
		realRoot := filepath.Join(parent, "mount")
		attacker := filepath.Join(parent, "attacker")
		_ = os.MkdirAll(realRoot, 0755)
		_ = os.MkdirAll(attacker, 0755)
		_ = os.WriteFile(filepath.Join(realRoot, "index.html"), []byte("REAL_INDEX"), 0644)
		_ = os.WriteFile(filepath.Join(realRoot, "doc.md"), []byte("# Real"), 0644)
		_ = os.WriteFile(filepath.Join(attacker, "index.html"), []byte("ATTACKER_INDEX"), 0644)
		_ = os.WriteFile(filepath.Join(attacker, "doc.md"), []byte("# ATTACKER_MD"), 0644)

		swappedPFS := mustLegacyPolicyFS(t, realRoot, false)

		if err := os.RemoveAll(realRoot); err != nil {
			t.Fatal(err)
		}
		if !createSymlinkOrSkip(t, attacker, realRoot) {
			return
		}

		renderers := []struct {
			name   string
			h      http.Handler
			target string
		}{
			{"static", StaticHandler(swappedPFS, StaticOptions{}), "/index.html"},
			{"markdown", StaticHandler(swappedPFS, StaticOptions{RenderMarkdown: true}), "/doc.md"},
			{"ui", UIHandler(swappedPFS, UIOptions{RenderMarkdown: true}), "/"},
			{"spa", NewMountHandler(MountHandlerConfig{PolicyFS: swappedPFS, SPAFallback: "index.html"}), "/missing/route"},
			{"zip", ZipHandler(swappedPFS), "/__zip"},
		}

		for _, r := range renderers {
			rec := httptest.NewRecorder()
			r.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, r.target, nil))
			if rec.Code != http.StatusNotFound {
				t.Errorf("root-swap %s GET %s: got %d, want 404", r.name, r.target, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "ATTACKER") {
				t.Errorf("root-swap %s GET %s leaked attacker content", r.name, r.target)
			}
		}
	})
}
