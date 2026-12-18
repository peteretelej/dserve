package render

import (
	"archive/zip"
	"io"
	"io/fs"
	"log"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/peteretelej/dserve/v4/internal/security"
)

// ZipHandler streams a PolicyFS-confined directory as a ZIP archive.
func ZipHandler(pfs security.PolicyFS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if pfs.Scope == security.ScopeFile {
			http.Error(w, "not a directory", http.StatusBadRequest)
			return
		}

		reqPath := r.URL.Query().Get("path")
		if reqPath == "" {
			reqPath = "/"
		}
		_, rel, err := cleanRequestPath(reqPath)
		if err != nil {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}

		info, err := pfs.Stat(rel)
		if err != nil {
			writePolicyError(w, r, err)
			return
		}
		if !info.IsDir() {
			http.Error(w, "not a directory", http.StatusBadRequest)
			return
		}

		dirName := path.Base(rel)
		if rel == "" || rel == "." || dirName == "." || dirName == "/" {
			dirName = filepath.Base(pfs.CanonicalDir)
		}
		if dirName == "." || dirName == "/" || dirName == "" {
			dirName = "download"
		}
		zipName := sanitizeZipFilename(dirName) + ".zip"
		cd := mime.FormatMediaType("attachment", map[string]string{"filename": zipName})
		if cd == "" {
			cd = `attachment; filename="download.zip"`
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", cd)

		if err := zipDirectory(w, pfs, rel); err != nil {
			log.Printf("zip write error for %q: %v", rel, err)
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

func zipDirectory(w io.Writer, pfs security.PolicyFS, rel string) error {
	zw := zip.NewWriter(w)

	walkErr := pfs.Walk(rel, func(entryRel string, info fs.FileInfo, open func() (*os.File, error)) error {
		file, err := open()
		if err != nil {
			return nil
		}

		header, err := zip.FileInfoHeader(info)
		if err != nil {
			_ = file.Close()
			return nil
		}
		header.Name = entryRel
		header.Method = zip.Deflate

		writer, err := zw.CreateHeader(header)
		if err != nil {
			_ = file.Close()
			return err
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
