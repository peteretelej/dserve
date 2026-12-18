package security

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type parsedAllowedHost struct {
	host    string
	port    int
	hasPort bool
}

// ParseAllowedHost parses and normalizes one allowed-host entry.
// Bare hostnames match any port (or omitted port); host:port requires an exact match.
func ParseAllowedHost(entry string) (string, int, bool, error) {
	host, port, hasPort, err := parseStrictHostPort(entry)
	if err != nil {
		return "", 0, false, err
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", 0, false, fmt.Errorf("empty host in %q", entry)
	}
	return host, port, hasPort, nil
}

func HostGateMiddleware(listenPort int, allowedHosts []string, next http.Handler) http.Handler {
	parsed := make([]parsedAllowedHost, 0, len(allowedHosts))
	for _, entry := range allowedHosts {
		h, p, hasPort, err := ParseAllowedHost(entry)
		if err != nil {
			continue
		}
		parsed = append(parsed, parsedAllowedHost{host: h, port: p, hasPort: hasPort})
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqHost, reqPort, hasPort, err := parseStrictHostPort(r.Host)
		if err != nil {
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return
		}
		normHost := strings.TrimSuffix(reqHost, ".")
		if normHost == "" {
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return
		}

		if isLoopbackHost(normHost) {
			if hasPort {
				if reqPort == listenPort {
					next.ServeHTTP(w, r)
					return
				}
			} else if (listenPort == 80 && r.TLS == nil) || (listenPort == 443 && r.TLS != nil) {
				next.ServeHTTP(w, r)
				return
			}
		}

		for _, allow := range parsed {
			if normHost != allow.host {
				continue
			}
			if !allow.hasPort || (hasPort && reqPort == allow.port) {
				next.ServeHTTP(w, r)
				return
			}
		}

		http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
	})
}

func DataPlaneHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func UploadCSRFMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" {
			if !strings.EqualFold(strings.TrimSpace(sfs), "same-origin") {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}

		if origin := r.Header.Get("Origin"); origin != "" {
			if !originMatchesRequest(origin, r) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func originMatchesRequest(origin string, r *http.Request) bool {
	if r.Host == "" || strings.EqualFold(strings.TrimSpace(origin), "null") {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}

	expectedScheme := "http"
	defaultPort := 80
	if r.TLS != nil {
		expectedScheme = "https"
		defaultPort = 443
	}
	if !strings.EqualFold(u.Scheme, expectedScheme) {
		return false
	}
	if u.Host == "" || u.User != nil {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return false
	}

	origHost, origPort, origHasPort, err := parseStrictHostPort(u.Host)
	if err != nil {
		return false
	}
	reqHost, reqPort, reqHasPort, err := parseStrictHostPort(r.Host)
	if err != nil {
		return false
	}

	if !origHasPort {
		origPort = defaultPort
	}
	if !reqHasPort {
		reqPort = defaultPort
	}
	return origHost == reqHost && origPort == reqPort
}

func parseStrictHostPort(raw string) (string, int, bool, error) {
	if raw == "" {
		return "", 0, false, errors.New("empty host")
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '@' || c <= 0x20 || c == 0x7f {
			return "", 0, false, errors.New("invalid character in host")
		}
	}

	if strings.HasPrefix(raw, "[") {
		if strings.HasSuffix(raw, "]") {
			inner := raw[1 : len(raw)-1]
			ip := net.ParseIP(inner)
			if ip == nil || ip.To4() != nil {
				return "", 0, false, errors.New("invalid bracketed IPv6 host")
			}
			return strings.ToLower(ip.String()), 0, false, nil
		}
		h, pStr, err := net.SplitHostPort(raw)
		if err != nil {
			return "", 0, false, err
		}
		ip := net.ParseIP(h)
		if ip == nil || ip.To4() != nil {
			return "", 0, false, errors.New("invalid bracketed IPv6 host")
		}
		port, err := parseStrictPort(pStr)
		if err != nil {
			return "", 0, false, err
		}
		return strings.ToLower(ip.String()), port, true, nil
	}

	if strings.ContainsAny(raw, "[]") {
		return "", 0, false, errors.New("unexpected brackets in host")
	}

	if strings.ContainsRune(raw, ':') {
		if strings.Count(raw, ":") > 1 {
			return "", 0, false, errors.New("unbracketed IPv6 host")
		}
		h, pStr, err := net.SplitHostPort(raw)
		if err != nil || h == "" {
			return "", 0, false, errors.New("invalid host:port")
		}
		port, err := parseStrictPort(pStr)
		if err != nil {
			return "", 0, false, err
		}
		return strings.ToLower(h), port, true, nil
	}

	return strings.ToLower(raw), 0, false, nil
}

func parseStrictPort(pStr string) (int, error) {
	if pStr == "" {
		return 0, errors.New("empty port")
	}
	for i := 0; i < len(pStr); i++ {
		if pStr[i] < '0' || pStr[i] > '9' {
			return 0, errors.New("non-numeric port")
		}
	}
	port, err := strconv.Atoi(pStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("port out of range")
	}
	return port, nil
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

type AuthCreds struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func ParseBasicAuth(bAuth string) (*AuthCreds, error) {
	if bAuth == "" {
		return nil, nil
	}
	i := strings.Index(bAuth, ":")
	if i < 3 || i >= len(bAuth)-1 {
		return nil, errors.New("invalid basicauth flag value: value should be USERNAME:PASSWORD, e.g. dserve -basicauth admin:passw0rd")
	}
	return &AuthCreds{
		Username: bAuth[:i],
		Password: bAuth[i+1:],
	}, nil
}

func ValidBasicAuth(r *http.Request, creds *AuthCreds) bool {
	if creds == nil {
		return false
	}
	u, p, ok := r.BasicAuth()
	if !ok {
		return false
	}
	userMatch := subtle.ConstantTimeCompare([]byte(u), []byte(creds.Username))
	passMatch := subtle.ConstantTimeCompare([]byte(p), []byte(creds.Password))
	return (userMatch & passMatch) == 1
}

func BasicAuthMiddleware(next http.Handler, creds *AuthCreds) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ValidBasicAuth(r, creds) {
			w.Header().Set("WWW-Authenticate", `Basic realm="dserve Basic Authentication"`)
			http.Error(w, "Not Authorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
