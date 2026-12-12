package main

import (
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

func spaMiddleware(next http.Handler, rootDir, indexFile string, allowDotfiles bool) http.Handler {
	cleanIndex := strings.TrimPrefix(path.Clean("/"+indexFile), "/")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.ContainsAny(r.URL.Path, "\\\x00") {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
		cleanURL := path.Clean("/" + r.URL.Path)
		if !allowDotfiles && strings.HasPrefix(cleanURL, "/.") {
			http.Error(w, "access to dotfiles in root directory is forbidden", http.StatusForbidden)
			return
		}
		relPath := strings.TrimPrefix(cleanURL, "/")
		if relPath == "" {
			next.ServeHTTP(w, r)
			return
		}

		localPath, err := filepath.Localize(relPath)
		if err != nil {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
		target := filepath.Join(rootDir, localPath)
		if !isWithinDir(rootDir, target) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		info, err := os.Stat(target)
		if err == nil && info.IsDir() {
			next.ServeHTTP(w, r)
			return
		}

		if err != nil && os.IsNotExist(err) {
			if cleanIndex == "" {
				http.NotFound(w, r)
				return
			}
			localIndex, locErr := filepath.Localize(cleanIndex)
			if locErr != nil {
				http.Error(w, "invalid path", http.StatusBadRequest)
				return
			}
			fallback := filepath.Join(rootDir, localIndex)
			if !isWithinDir(rootDir, fallback) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			f, openErr := os.Open(fallback)
			if openErr != nil {
				http.NotFound(w, r)
				return
			}
			defer f.Close()
			fi, statErr := f.Stat()
			if statErr != nil || fi.IsDir() {
				http.NotFound(w, r)
				return
			}
			if ct := lookupMIME(fi.Name()); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			http.ServeContent(w, r, fi.Name(), fi.ModTime(), f)
			return
		}

		next.ServeHTTP(w, r)
	})
}
