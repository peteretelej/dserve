package main

import (
	"archive/zip"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

func zipHandler(rootDir string, allowDotfiles bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqPath := r.URL.Query().Get("path")
		if reqPath == "" {
			reqPath = "/"
		}
		if strings.ContainsAny(reqPath, "\\\x00") {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}

		// Normalize URL path to prevent directory traversal
		cleanURLPath := path.Clean("/" + reqPath)
		if !allowDotfiles && strings.HasPrefix(cleanURLPath, "/.") {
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

		absRoot, err := filepath.Abs(rootDir)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		absPath, err := filepath.Abs(fullPath)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		// Validate path is within root using filepath.Rel
		rel, err := filepath.Rel(absRoot, absPath)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		info, err := os.Stat(fullPath)
		if os.IsNotExist(err) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		if !info.IsDir() {
			http.Error(w, "not a directory", http.StatusBadRequest)
			return
		}

		dirName := filepath.Base(absPath)
		if dirName == "." || dirName == "/" {
			dirName = "download"
		}
		zipName := sanitizeZipFilename(dirName) + ".zip"
		cd := mime.FormatMediaType("attachment", map[string]string{"filename": zipName})
		if cd == "" {
			cd = `attachment; filename="download.zip"`
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", cd)

		if err := zipDirectory(w, absPath, absRoot, allowDotfiles); err != nil {
			// Headers already sent, can't change status. Log for debugging.
			log.Printf("zip write error for %s: %v", absPath, err)
			return
		}
	})
}

func sanitizeZipFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			continue
		}
		switch r {
		case '"', '\\', '/', ';':
			b.WriteByte('_')
		default:
			b.WriteRune(r)
		}
	}
	clean := strings.TrimSpace(b.String())
	clean = strings.Trim(clean, ".")
	if clean == "" {
		return "download"
	}
	return clean
}

func zipDirectory(w io.Writer, dir string, root string, allowDotfiles bool) error {
	zw := zip.NewWriter(w)

	walkErr := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}

		if info.IsDir() {
			if !allowDotfiles {
				relToRoot, _ := filepath.Rel(root, p)
				base := filepath.Base(p)
				if relToRoot != "." && strings.HasPrefix(base, ".") && filepath.Dir(relToRoot) == "." {
					return filepath.SkipDir
				}
			}
			return nil
		}

		if !allowDotfiles {
			relToRoot, _ := filepath.Rel(root, p)
			base := filepath.Base(p)
			if strings.HasPrefix(base, ".") && filepath.Dir(relToRoot) == "." {
				return nil
			}
		}

		relToDir, err := filepath.Rel(dir, p)
		if err != nil {
			return nil
		}

		header, err := zip.FileInfoHeader(info)
		if err != nil {
			return nil
		}
		header.Name = filepath.ToSlash(relToDir)
		header.Method = zip.Deflate

		writer, err := zw.CreateHeader(header)
		if err != nil {
			return err
		}

		file, err := os.Open(p)
		if err != nil {
			return nil
		}

		if _, err := io.Copy(writer, file); err != nil {
			_ = file.Close()
			return err
		}
		return file.Close()
	})

	closeErr := zw.Close()
	if walkErr != nil {
		return walkErr
	}
	return closeErr
}
