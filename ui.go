package main

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

//go:embed web/ui.html
var uiHTML string

type fileInfo struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	IsDir    bool      `json:"isDir"`
}

func uiHandler(rootDir, basePath string, uploadEnabled, zipEnabled, showDotfiles bool) http.Handler {
	cleanBase := strings.TrimRight(basePath, "/")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		urlPath := r.URL.Path
		if urlPath == "" {
			urlPath = "/"
		}
		if strings.ContainsAny(urlPath, "\\\x00") {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
		// Normalize URL path to prevent directory traversal
		cleanURLPath := path.Clean("/" + urlPath)
		if !showDotfiles && strings.HasPrefix(cleanURLPath, "/.") {
			http.Error(w, "access to dotfiles in root directory is forbidden", http.StatusForbidden)
			return
		}
		relPath := strings.TrimPrefix(cleanURLPath, "/")
		localPath := relPath
		if localPath == "" {
			localPath = "."
		}
		localPath, err := filepath.Localize(localPath)
		if err != nil {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
		fullPath := filepath.Join(rootDir, localPath)
		if !isWithinDir(rootDir, fullPath) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		info, err := os.Stat(fullPath)
		if err != nil {
			http.NotFound(w, r)
			return
		}

		if !info.IsDir() {
			f, err := os.Open(fullPath)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			defer f.Close()
			if ct := lookupMIME(info.Name()); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			http.ServeContent(w, r, info.Name(), info.ModTime(), f)
			return
		}

		if !strings.HasSuffix(r.URL.Path, "/") && r.URL.Path != "" {
			targetPath := cleanBase + cleanURLPath + "/"
			loc := (&url.URL{Path: targetPath}).EscapedPath()
			if r.URL.RawQuery != "" {
				loc += "?" + r.URL.RawQuery
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, loc, http.StatusMovedPermanently)
			return
		}

		entries, err := os.ReadDir(fullPath)
		if err != nil {
			http.Error(w, "cannot read directory", http.StatusInternalServerError)
			return
		}

		isRoot := relPath == "" || relPath == "."
		files := make([]fileInfo, 0, len(entries))
		for _, e := range entries {
			if !showDotfiles && isRoot && strings.HasPrefix(e.Name(), ".") {
				continue
			}
			fi, err := e.Info()
			if err != nil {
				continue
			}
			files = append(files, fileInfo{
				Name:     e.Name(),
				Size:     fi.Size(),
				Modified: fi.ModTime(),
				IsDir:    e.IsDir(),
			})
		}

		if strings.Contains(r.Header.Get("Accept"), "application/json") {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(files)
			return
		}

		displayPath := cleanURLPath
		if !strings.HasSuffix(displayPath, "/") {
			displayPath += "/"
		}

		filesJSON, _ := json.Marshal(files)
		pathJSON, _ := json.Marshal(displayPath)
		basePathJSON, _ := json.Marshal(cleanBase)
		dataScript := `<script>window.DSERVE={files:` + string(filesJSON) +
			`,path:` + string(pathJSON) +
			`,basePath:` + string(basePathJSON) +
			`,uploadEnabled:` + boolStr(uploadEnabled) +
			`,zipEnabled:` + boolStr(zipEnabled) + `};</script>`

		html := strings.Replace(uiHTML, "<!-- DSERVE_DATA_PLACEHOLDER -->", dataScript, 1)

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(html))
	})
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
