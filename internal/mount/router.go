package mount

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/peteretelej/dserve/v3/internal/render"
	"github.com/peteretelej/dserve/v3/internal/security"
	"github.com/peteretelej/dserve/v3/internal/watch"
)

// NewSharedHandler builds the uniform data-plane HTTP handler for the shared fixed-port listener.
func NewSharedHandler(reg *Registry, listenPort int, allowedHosts []string) http.Handler {
	router := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasUnsafeRequestPath(r) {
			http.NotFound(w, r)
			return
		}

		p := r.URL.Path
		if p == "/" || p == "/m" || p == "/m/" || !strings.HasPrefix(p, "/m/") {
			http.NotFound(w, r)
			return
		}

		rest := strings.TrimPrefix(p, "/m/")
		id, subpath, hasSlash := strings.Cut(rest, "/")
		if id == "" {
			http.NotFound(w, r)
			return
		}

		snap, ok := reg.sharedSnapshot(id)
		if !ok {
			http.NotFound(w, r)
			return
		}

		if !hasSlash {
			loc := "./" + url.PathEscape(id) + "/"
			if snap.scope == security.ScopeFile {
				loc += url.PathEscape(snap.fileBase)
			}
			writeRelativeRedirect(w, r, loc)
			return
		}

		if subpath == "__dserve_events" {
			if !snap.live {
				http.NotFound(w, r)
				return
			}
			reg.hub.ServeMountSSE(id, w, r)
			return
		}

		if subpath == "__zip" {
			if !snap.zip {
				http.NotFound(w, r)
				return
			}
			render.ZipHandler(snap.policyFS).ServeHTTP(w, r)
			return
		}

		eventsPath := reg.publicBasePathPrefix() + "/m/" + id + "/__dserve_events"
		h := render.NewMountHandler(render.MountHandlerConfig{
			PolicyFS:       snap.policyFS,
			RenderMarkdown: true,
			WebUIAtRoot:    true,
			UIOpts: render.UIOptions{
				BasePath:       "/m/" + id,
				ActionBase:     "mount",
				ZipEnabled:     snap.zip,
				RenderMarkdown: true,
			},
			Compress:    true,
			Live:        snap.live,
			EventsPath:  eventsPath,
			SPAFallback: "",
		})
		http.StripPrefix("/m/"+id, h).ServeHTTP(w, r)
	})

	return security.HostGateMiddleware(listenPort, allowedHosts, security.DataPlaneHeadersMiddleware(router))
}

func newIsolatedHandler(reg *Registry, mountID string, isolatedPort int, allowedHosts []string, hub *watch.WatchHub) http.Handler {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasUnsafeRequestPath(r) {
			http.NotFound(w, r)
			return
		}

		snap, ok := reg.isolatedSnapshot(mountID)
		if !ok {
			http.NotFound(w, r)
			return
		}

		if r.URL.Path == "/__dserve_events" {
			if !snap.live {
				http.NotFound(w, r)
				return
			}
			hub.ServeMountSSE(snap.id, w, r)
			return
		}

		if r.URL.Path == "/__zip" {
			if !snap.zip {
				http.NotFound(w, r)
				return
			}
			render.ZipHandler(snap.policyFS).ServeHTTP(w, r)
			return
		}

		spaIndex := ""
		if snap.spa {
			spaIndex = "index.html"
		}

		h := render.NewMountHandler(render.MountHandlerConfig{
			PolicyFS:       snap.policyFS,
			RenderMarkdown: true,
			WebUIAtRoot:    !snap.spa,
			UIOpts: render.UIOptions{
				BasePath:       "",
				ActionBase:     "mount",
				ZipEnabled:     snap.zip,
				RenderMarkdown: true,
			},
			Compress:    true,
			Live:        snap.live,
			EventsPath:  "/__dserve_events",
			SPAFallback: spaIndex,
		})
		h.ServeHTTP(w, r)
	})

	return security.HostGateMiddleware(isolatedPort, allowedHosts, security.DataPlaneHeadersMiddleware(inner))
}

func hasUnsafeRequestPath(r *http.Request) bool {
	if pathContainsUnsafe(r.URL.Path) {
		return true
	}
	if r.URL.RawPath != "" && pathContainsUnsafe(r.URL.RawPath) {
		return true
	}
	return false
}

func pathContainsUnsafe(p string) bool {
	if strings.ContainsAny(p, "\\\x00") {
		return true
	}
	return slices.Contains(strings.Split(p, "/"), "..")
}

// writeRelativeRedirect writes a 301 Location header directly without http.Redirect's
// root-absolute path normalization so subpath reverse proxies resolve relative redirects cleanly.
func writeRelativeRedirect(w http.ResponseWriter, r *http.Request, loc string) {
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
