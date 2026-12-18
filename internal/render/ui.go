package render

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/peteretelej/dserve/v3/internal/security"
	"github.com/peteretelej/dserve/v3/web"
)

type fileInfo struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	IsDir    bool      `json:"isDir"`
}

// UIHandler serves the interactive WebUI directory browser and file viewer backed by PolicyFS.
func UIHandler(pfs security.PolicyFS, opts UIOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		urlPath := r.URL.Path
		if urlPath == "" {
			urlPath = "/"
		}
		cleanURL, rel, err := cleanRequestPath(urlPath)
		if err != nil {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}

		if pfs.Scope == security.ScopeFile {
			if err := security.ValidateRequestRelPath(rel, pfs.AllowDotfiles); err != nil {
				writePolicyError(w, r, err)
				return
			}
			if rel != "" && !pfs.MatchesFileBase(rel) {
				http.NotFound(w, r)
				return
			}
			f, info, cleanup, err := pfs.Open(pfs.FileBase)
			if err != nil {
				writePolicyError(w, r, err)
				return
			}
			defer cleanup()
			serveOpenedFile(w, r, f, info, opts.RenderMarkdown)
			return
		}

		f, info, cleanup, err := pfs.Open(rel)
		if err != nil {
			writePolicyError(w, r, err)
			return
		}
		defer cleanup()

		if !info.IsDir() {
			serveOpenedFile(w, r, f, info, opts.RenderMarkdown)
			return
		}

		if !strings.HasSuffix(r.URL.Path, "/") && rel != "" && rel != "." {
			redirectToDir(w, r, rel)
			return
		}

		serveUIDir(w, r, pfs, cleanURL, rel, opts)
	})
}

func serveUIDir(w http.ResponseWriter, r *http.Request, pfs security.PolicyFS, cleanURL, rel string, opts UIOptions) {
	entries, err := pfs.ReadDir(rel)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}

	files := make([]fileInfo, 0, len(entries))
	for _, fi := range entries {
		files = append(files, fileInfo{
			Name:     fi.Name(),
			Size:     fi.Size(),
			Modified: fi.ModTime(),
			IsDir:    fi.IsDir(),
		})
	}

	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(files)
		return
	}

	displayPath := cleanURL
	if !strings.HasSuffix(displayPath, "/") {
		displayPath += "/"
	}

	cleanBase := strings.TrimRight(opts.BasePath, "/")
	filesJSON, _ := json.Marshal(files)
	pathJSON, _ := json.Marshal(displayPath)
	basePathJSON, _ := json.Marshal(cleanBase)
	actionBaseJSON, _ := json.Marshal(opts.ActionBase)

	dataScript := `<script>window.DSERVE={files:` + string(filesJSON) +
		`,path:` + string(pathJSON) +
		`,basePath:` + string(basePathJSON) +
		`,actionBase:` + string(actionBaseJSON) +
		`,uploadEnabled:` + boolStr(opts.UploadEnabled) +
		`,zipEnabled:` + boolStr(opts.ZipEnabled) + `};</script>`

	page := strings.Replace(web.UIHTML, "<!-- DSERVE_DATA_PLACEHOLDER -->", dataScript, 1)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	http.ServeContent(w, r, "", time.Time{}, strings.NewReader(page))
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
