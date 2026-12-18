package render

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/peteretelej/dserve/v3/internal/security"
	"github.com/peteretelej/dserve/v3/internal/watch"
)

// UIOptions configures the embedded WebUI directory listing and file handler.
type UIOptions struct {
	BasePath       string
	ActionBase     string
	UploadEnabled  bool
	ZipEnabled     bool
	RenderMarkdown bool
}

// StaticOptions configures direct static file and directory serving.
type StaticOptions struct {
	RenderMarkdown bool
	WebUIAtRoot    bool
	UIOpts         UIOptions
}

// MountHandlerConfig configures the canonical content middleware chain for a mount.
type MountHandlerConfig struct {
	PolicyFS       security.PolicyFS
	RenderMarkdown bool
	WebUIAtRoot    bool
	UIOpts         UIOptions
	Compress       bool
	Live           bool
	EventsPath     string
	SPAFallback    string
}

// Authoritative MIME types registered over OS/Windows HKCR defaults so broken
// registry entries (e.g. .mjs/.cjs -> text/plain) cannot break ES modules,
// sourcemaps, CSV, Markdown, or fonts.
var builtinMIMETypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".htm":         "text/html; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".cjs":         "text/javascript; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".map":         "application/json; charset=utf-8",
	".webmanifest": "application/manifest+json; charset=utf-8",
	".xml":         "application/xml; charset=utf-8",
	".svg":         "image/svg+xml",
	".txt":         "text/plain; charset=utf-8",
	".md":          "text/markdown; charset=utf-8",
	".markdown":    "text/markdown; charset=utf-8",
	".csv":         "text/csv; charset=utf-8",
	".yaml":        "text/yaml; charset=utf-8",
	".yml":         "text/yaml; charset=utf-8",
	".wasm":        "application/wasm",
	".woff":        "font/woff",
	".woff2":       "font/woff2",
	".ttf":         "font/ttf",
	".otf":         "font/otf",
	".png":         "image/png",
	".jpg":         "image/jpeg",
	".jpeg":        "image/jpeg",
	".gif":         "image/gif",
	".webp":        "image/webp",
	".avif":        "image/avif",
	".ico":         "image/x-icon",
	".pdf":         "application/pdf",
	".mp4":         "video/mp4",
	".webm":        "video/webm",
	".mp3":         "audio/mpeg",
	".wav":         "audio/wav",
	".ogg":         "audio/ogg",
}

func init() {
	for ext, ct := range builtinMIMETypes {
		_ = mime.AddExtensionType(ext, ct)
		_ = mime.AddExtensionType(strings.ToUpper(ext), ct)
	}
}

// LookupMIME returns the authoritative MIME type for a filename, preferring
// dserve's built-in table over OS registry mappings.
func LookupMIME(name string) string {
	ext := strings.ToLower(path.Ext(name))
	if ext == "" {
		return ""
	}
	if ct, ok := builtinMIMETypes[ext]; ok {
		return ct
	}
	return mime.TypeByExtension(ext)
}

var compressibleTypes = []string{
	"text/",
	"application/javascript",
	"application/json",
	"application/manifest+json",
	"application/wasm",
	"application/xml",
	"application/xhtml+xml",
	"image/svg+xml",
}

var gzipWriterPool = sync.Pool{
	New: func() any {
		return gzip.NewWriter(io.Discard)
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gw          *gzip.Writer
	wroteHeader bool
	skipGzip    bool
}

func (w *gzipResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *gzipResponseWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if !w.skipGzip {
		_ = w.gw.Flush()
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *gzipResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true

	ct := w.Header().Get("Content-Type")
	if code == http.StatusNoContent ||
		code == http.StatusNotModified ||
		(code >= 100 && code < 200) ||
		w.Header().Get("Content-Encoding") != "" ||
		w.Header().Get("Content-Length") == "0" ||
		ct == "" ||
		!ShouldCompress(ct) {
		w.skipGzip = true
	}

	if !w.skipGzip {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Vary", "Accept-Encoding")
		w.Header().Del("Content-Length")
	}

	w.ResponseWriter.WriteHeader(code)
}

func (w *gzipResponseWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", http.DetectContentType(b))
		}
		w.WriteHeader(http.StatusOK)
	}

	if w.skipGzip {
		return w.ResponseWriter.Write(b)
	}
	return w.gw.Write(b)
}

// GzipMiddleware compresses eligible HTTP responses when the client advertises gzip.
func GzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead || r.Header.Get("Range") != "" {
			next.ServeHTTP(w, r)
			return
		}

		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			next.ServeHTTP(w, r)
			return
		}

		gz := gzipWriterPool.Get().(*gzip.Writer)
		gz.Reset(w)

		gzw := &gzipResponseWriter{ResponseWriter: w, gw: gz}
		next.ServeHTTP(gzw, r)

		if gzw.wroteHeader && !gzw.skipGzip {
			_ = gz.Close()
		}
		gz.Reset(io.Discard)
		gzipWriterPool.Put(gz)
	})
}

// ShouldCompress reports whether a Content-Type header should be gzip-compressed.
func ShouldCompress(contentType string) bool {
	ct := strings.ToLower(contentType)
	if strings.HasPrefix(ct, "text/event-stream") {
		return false
	}
	for _, prefix := range compressibleTypes {
		if strings.HasPrefix(ct, prefix) {
			return true
		}
	}
	return false
}

// NewMountHandler composes the canonical 4-step content chain from outermost to innermost:
// GzipMiddleware -> watch.Middleware -> SPAMiddleware -> StaticHandler.
func NewMountHandler(cfg MountHandlerConfig) http.Handler {
	h := StaticHandler(cfg.PolicyFS, StaticOptions{
		RenderMarkdown: cfg.RenderMarkdown,
		WebUIAtRoot:    cfg.WebUIAtRoot,
		UIOpts:         cfg.UIOpts,
	})
	if cfg.SPAFallback != "" {
		h = SPAMiddleware(h, cfg.PolicyFS, cfg.SPAFallback)
	}
	if cfg.Live {
		h = watch.Middleware(h, cfg.EventsPath, true)
	}
	if cfg.Compress {
		h = GzipMiddleware(h)
	}
	return h
}

// StaticHandler serves files and directory listings strictly through PolicyFS.
func StaticHandler(pfs security.PolicyFS, opts StaticOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanURL, rel, err := cleanRequestPath(r.URL.Path)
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

		indexRel := path.Join(rel, "index.html")
		if idxFile, idxInfo, idxCleanup, idxErr := pfs.Open(indexRel); idxErr == nil {
			defer idxCleanup()
			if idxInfo.Mode().IsRegular() {
				serveRawFile(w, r, idxFile, idxInfo)
				return
			}
		}

		if opts.WebUIAtRoot {
			serveUIDir(w, r, pfs, cleanURL, rel, opts.UIOpts)
			return
		}

		servePlainDirListing(w, r, pfs, cleanURL, rel)
	})
}

func cleanRequestPath(raw string) (string, string, error) {
	if strings.ContainsAny(raw, "\\\x00:") {
		return "", "", security.ErrInvalidRequestPath
	}
	cleanURL := path.Clean("/" + raw)
	rel := strings.TrimPrefix(cleanURL, "/")
	return cleanURL, rel, nil
}

func writePolicyError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, security.ErrInvalidRequestPath) {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, security.ErrPolicyPathDenied) {
		http.NotFound(w, r)
		return
	}
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func redirectToDir(w http.ResponseWriter, r *http.Request, rel string) {
	loc := "./" + url.PathEscape(path.Base(rel)) + "/"
	if strings.HasSuffix(r.URL.Path, "/.") {
		loc = "./"
	} else if strings.HasSuffix(r.URL.Path, "/..") {
		loc = "../"
	}
	if r.URL.RawQuery != "" {
		loc += "?" + r.URL.RawQuery
	}
	w.Header().Set("Location", loc)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusMovedPermanently)
		_, _ = fmt.Fprintf(w, "<a href=\"%s\">Moved Permanently</a>.\n\n", html.EscapeString(loc))
		return
	}
	w.WriteHeader(http.StatusMovedPermanently)
}

func serveOpenedFile(w http.ResponseWriter, r *http.Request, f *os.File, info fs.FileInfo, renderMarkdown bool) {
	if renderMarkdown && IsMarkdownFile(info.Name()) && !wantsRawMarkdown(r) {
		ServeMarkdown(w, r, f, info)
		return
	}
	serveRawFile(w, r, f, info)
}

func serveRawFile(w http.ResponseWriter, r *http.Request, f *os.File, info fs.FileInfo) {
	if ct := LookupMIME(info.Name()); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
}

func servePlainDirListing(w http.ResponseWriter, r *http.Request, pfs security.PolicyFS, cleanURL, rel string) {
	entries, err := pfs.ReadDir(rel)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	slices.SortFunc(entries, func(a, b fs.FileInfo) int {
		return strings.Compare(a.Name(), b.Name())
	})

	displayPath := cleanURL
	if !strings.HasSuffix(displayPath, "/") {
		displayPath += "/"
	}

	var buf bytes.Buffer
	escapedPath := html.EscapeString(displayPath)
	fmt.Fprintf(&buf, "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><title>Index of %s</title></head><body><h1>Index of %s</h1><pre>\n", escapedPath, escapedPath)
	for _, entry := range entries {
		name := entry.Name()
		href := url.PathEscape(name)
		label := name
		if entry.IsDir() {
			href += "/"
			label += "/"
		}
		fmt.Fprintf(&buf, "<a href=\"%s\">%s</a>\n", href, html.EscapeString(label))
	}
	buf.WriteString("</pre></body></html>\n")

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(buf.Bytes()))
}
