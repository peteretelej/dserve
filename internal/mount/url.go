package mount

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/peteretelej/dserve/v4/internal/security"
)

// URLConfig controls scheme, host, port, and optional reverse-proxy base URL formatting.
type URLConfig struct {
	Scheme        string
	Host          string
	Port          int
	PublicBaseURL string
}

func normalizeURLConfig(cfg URLConfig, tlsEnabled bool) URLConfig {
	out := cfg
	if out.Scheme == "" {
		if tlsEnabled {
			out.Scheme = "https"
		} else {
			out.Scheme = "http"
		}
	}
	if out.Host == "" {
		out.Host = "localhost"
	}
	if out.Port <= 0 {
		out.Port = DefaultPort
	}
	out.PublicBaseURL = strings.TrimSpace(out.PublicBaseURL)
	return out
}

func parsePublicBaseURL(raw string) (*url.URL, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, false
	}
	return u, true
}

func publicBasePathPrefix(raw string) string {
	u, ok := parsePublicBaseURL(raw)
	if !ok {
		return ""
	}
	return strings.TrimRight(u.Path, "/")
}

func buildMountURLs(cfg URLConfig, id string, scope security.Scope, fileBase string, isolated bool, isolatedPort int, cleanEntry, query, fragment string) (mountURL, noLiveURL, basePath string) {
	var rootBase string
	if isolated {
		basePath = "/"
		rootBase = fmt.Sprintf("%s://%s/", cfg.Scheme, net.JoinHostPort("127.0.0.1", strconv.Itoa(isolatedPort)))
	} else {
		basePath = "/m/" + id + "/"
		if u, ok := parsePublicBaseURL(cfg.PublicBaseURL); ok {
			rootBase = strings.TrimRight(u.String(), "/") + basePath
		} else {
			rootBase = fmt.Sprintf("%s://%s%s", cfg.Scheme, net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), basePath)
		}
	}

	var b strings.Builder
	b.WriteString(rootBase)
	if scope == security.ScopeFile {
		b.WriteString(url.PathEscape(fileBase))
	} else if cleanEntry != "" {
		b.WriteString(escapeRelPath(cleanEntry))
	}
	if query != "" {
		b.WriteByte('?')
		b.WriteString(query)
	}
	if fragment != "" {
		b.WriteByte('#')
		b.WriteString(fragment)
	}

	mountURL = b.String()
	noLiveURL, err := BuildNoLiveURL(mountURL)
	if err != nil {
		noLiveURL = mountURL
	}
	return mountURL, noLiveURL, basePath
}

func escapeRelPath(rel string) string {
	trailingSlash := strings.HasSuffix(rel, "/")
	trimmed := strings.TrimSuffix(rel, "/")
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	out := strings.Join(parts, "/")
	if trailingSlash {
		out += "/"
	}
	return out
}

func formatEntry(cleanEntry, query, fragment string) string {
	if cleanEntry == "" && query == "" && fragment == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString(cleanEntry)
	if query != "" {
		b.WriteByte('?')
		b.WriteString(query)
	}
	if fragment != "" {
		b.WriteByte('#')
		b.WriteString(fragment)
	}
	return b.String()
}

// ValidateEntry parses and validates a per-call entry path (with optional ?query and #fragment)
// against the mount target using Stage 2 policy rules and PolicyFS containment.
func ValidateEntry(target security.MountTarget, rawEntry string) (cleanEntry string, fragment string, query string, err error) {
	if rawEntry == "" {
		return "", "", "", nil
	}
	if target.Scope == security.ScopeFile {
		return "", "", "", security.NewError(
			security.CodeInvalidArgs,
			"entry cannot be combined with a single-file path; pass the parent directory as path and the file as entry",
			"serve the parent directory as path and pass the filename as entry",
		)
	}

	beforeFrag, frag, _ := strings.Cut(rawEntry, "#")
	rawPath, q, _ := strings.Cut(beforeFrag, "?")

	p := rawPath
	for strings.HasPrefix(p, "./") {
		p = strings.TrimPrefix(p, "./")
	}
	p = strings.TrimPrefix(p, "/")
	if p == "." {
		p = ""
	}

	if err := security.ValidateRequestRelPath(p, false); err != nil {
		if errors.Is(err, security.ErrPolicyPathDenied) {
			return "", "", "", security.WrapError(
				security.CodePolicyDenied,
				fmt.Sprintf("entry %q is denied by security policy", rawEntry),
				"choose a non-hidden, non-secret file inside the mounted directory",
				err,
			)
		}
		return "", "", "", security.WrapError(
			security.CodeInvalidPath,
			fmt.Sprintf("invalid entry path %q", rawEntry),
			"provide a clean relative path inside the mounted directory",
			err,
		)
	}

	pfs := security.NewPolicyFS(target, false)
	info, err := pfs.Stat(p)
	if err != nil {
		switch {
		case errors.Is(err, security.ErrInvalidRequestPath):
			return "", "", "", security.WrapError(
				security.CodeInvalidPath,
				fmt.Sprintf("invalid entry path %q", rawEntry),
				"provide a clean relative path inside the mounted directory",
				err,
			)
		case errors.Is(err, security.ErrPolicyPathDenied):
			return "", "", "", security.WrapError(
				security.CodePolicyDenied,
				fmt.Sprintf("entry %q is denied by security policy", rawEntry),
				"choose a non-hidden, non-secret file inside the mounted directory",
				err,
			)
		case errors.Is(err, fs.ErrNotExist):
			return "", "", "", security.WrapError(
				security.CodeNotFound,
				fmt.Sprintf("entry %q does not exist in mount", rawEntry),
				"verify the relative path inside the mounted directory",
				err,
			)
		default:
			return "", "", "", security.WrapError(
				security.CodeInvalidPath,
				fmt.Sprintf("cannot access entry %q", rawEntry),
				"verify the relative path inside the mounted directory",
				err,
			)
		}
	}

	if strings.HasSuffix(p, "/") && !info.IsDir() {
		return "", "", "", security.NewError(
			security.CodeNotFound,
			fmt.Sprintf("entry %q is not a directory", rawEntry),
			"remove the trailing slash for a file entry",
		)
	}

	return p, frag, q, nil
}

// BuildNoLiveURL returns rawURL with _dserve_nolive=1 inserted into its query string,
// preserving all existing query parameters and keeping any #fragment after the query string.
func BuildNoLiveURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("_dserve_nolive", "1")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func computeHints(target security.MountTarget, cleanEntry string) (hint string, suggestedEntry string) {
	if target.Scope == security.ScopeFile {
		ext := filepath.Ext(target.FileBase)
		if strings.EqualFold(ext, ".html") || strings.EqualFold(ext, ".htm") {
			entries, err := os.ReadDir(target.CanonicalDir)
			if err != nil {
				return "", ""
			}
			for _, e := range entries {
				name := e.Name()
				if name == target.FileBase || security.IsHiddenEntry(name, false) {
					continue
				}
				if e.IsDir() || isWebAssetExt(filepath.Ext(name)) {
					return "Single-file scope serves only this file. If it loads sibling assets or links, serve the directory with path=<dir> and entry=<file>.", ""
				}
			}
		}
		return "", ""
	}

	if target.Scope == security.ScopeDir && cleanEntry == "" {
		entries, err := security.NewPolicyFS(target, false).ReadDir(".")
		if err != nil {
			return "", ""
		}
		var htmlFiles []string
		for _, fi := range entries {
			if fi.IsDir() {
				continue
			}
			name := fi.Name()
			if name == "index.html" {
				return "", ""
			}
			ext := filepath.Ext(name)
			if strings.EqualFold(ext, ".html") || strings.EqualFold(ext, ".htm") {
				htmlFiles = append(htmlFiles, name)
			}
		}
		if len(htmlFiles) == 1 {
			return fmt.Sprintf("No index.html found; pass entry=%q to open it directly.", htmlFiles[0]), htmlFiles[0]
		}
	}

	return "", ""
}

func isWebAssetExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".js", ".mjs", ".css", ".html", ".htm", ".json":
		return true
	default:
		return false
	}
}
