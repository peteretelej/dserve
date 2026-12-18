package render

import (
	"errors"
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/peteretelej/dserve/v4/internal/security"
)

// extraStaticAssetExts supplements builtinMIMETypes with common archive/binary/font
// extensions so missing static assets return real 404s deterministically across OSes
// without consulting OS-dependent mime.TypeByExtension.
var extraStaticAssetExts = map[string]struct{}{
	".zip":  {},
	".gz":   {},
	".tar":  {},
	".rar":  {},
	".7z":   {},
	".exe":  {},
	".dmg":  {},
	".apk":  {},
	".bin":  {},
	".eot":  {},
	".bmp":  {},
	".mov":  {},
	".m4a":  {},
	".flac": {},
	".aac":  {},
}

func hasStaticAssetExt(rel string) bool {
	ext := strings.ToLower(path.Ext(rel))
	if ext == "" {
		return false
	}
	if _, ok := builtinMIMETypes[ext]; ok {
		return true
	}
	_, ok := extraStaticAssetExts[ext]
	return ok
}

// SPAMiddleware falls back to indexFile for missing client-side routes while
// preserving PolicyFS denials, invalid path 400s, and real 404s for missing static assets.
func SPAMiddleware(next http.Handler, pfs security.PolicyFS, indexFile string) http.Handler {
	cleanIndex := strings.TrimPrefix(path.Clean("/"+indexFile), "/")
	indexHasInvalidChars := strings.ContainsAny(indexFile, "\\\x00:")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, rel, err := cleanRequestPath(r.URL.Path)
		if err != nil {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}

		if err := security.ValidateRequestRelPath(rel, pfs.AllowDotfiles); err != nil {
			writePolicyError(w, r, err)
			return
		}

		if rel == "" || pfs.Scope == security.ScopeFile {
			next.ServeHTTP(w, r)
			return
		}

		_, statErr := pfs.Stat(rel)
		if statErr == nil {
			next.ServeHTTP(w, r)
			return
		}
		if errors.Is(statErr, security.ErrInvalidRequestPath) {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
		if errors.Is(statErr, security.ErrPolicyPathDenied) {
			http.NotFound(w, r)
			return
		}
		if !errors.Is(statErr, fs.ErrNotExist) {
			next.ServeHTTP(w, r)
			return
		}

		if hasStaticAssetExt(rel) {
			http.NotFound(w, r)
			return
		}

		if cleanIndex == "" || indexHasInvalidChars {
			http.NotFound(w, r)
			return
		}

		f, fi, cleanup, openErr := pfs.Open(cleanIndex)
		if openErr != nil {
			writePolicyError(w, r, openErr)
			return
		}
		defer cleanup()
		if fi.IsDir() {
			http.NotFound(w, r)
			return
		}
		serveRawFile(w, r, f, fi)
	})
}
