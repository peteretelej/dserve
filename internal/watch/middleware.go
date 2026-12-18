package watch

import (
	"bytes"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// MaxBufferBytes caps in-memory HTML buffering before streaming passthrough.
const MaxBufferBytes = 10 << 20

// Middleware injects a mount-scoped live-reload script into HTML responses.
func Middleware(next http.Handler, eventsPath string, enabled bool) http.Handler {
	return MiddlewareWithLimit(next, eventsPath, enabled, MaxBufferBytes)
}

// MiddlewareWithLimit injects a mount-scoped live-reload script into HTML responses
// up to maxBytes, streaming larger responses unmodified.
func MiddlewareWithLimit(next http.Handler, eventsPath string, enabled bool, maxBytes int) http.Handler {
	if !enabled || eventsPath == "" {
		return next
	}
	if maxBytes < 0 {
		maxBytes = MaxBufferBytes
	}

	script := buildLiveReloadScript(eventsPath)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet ||
			r.Header.Get("Range") != "" ||
			r.URL.Query().Get("_dserve_nolive") == "1" {
			next.ServeHTTP(w, r)
			return
		}

		rec := &liveResponseRecorder{
			ResponseWriter: w,
			statusCode:     http.StatusOK,
			maxBytes:       maxBytes,
		}
		next.ServeHTTP(rec, r)

		if rec.passthrough || !rec.wroteHeader {
			return
		}

		out := injectLiveReloadScript(rec.body.Bytes(), script)
		w.Header().Set("Content-Length", strconv.Itoa(len(out)))
		w.WriteHeader(rec.statusCode)
		_, _ = w.Write(out)
	})
}

func buildLiveReloadScript(eventsPath string) []byte {
	quoted := strings.ReplaceAll(strconv.Quote(eventsPath), "<", `\u003c`)
	return []byte(fmt.Sprintf(`<script>
(function(){
  const url = %s;
  let delay = 500, es, stopped = false;
  function retry(){
    setTimeout(connect, delay);
    delay = Math.min(delay * 2, 15000);
  }
  function connect(){
    if (stopped) return;
    es = new EventSource(url);
    es.onopen = function(){ delay = 500; };
    es.onmessage = function(e){ if (e.data === 'reload') location.reload(); };
    es.onerror = function(){
      es.close();
      fetch(url, { method: 'HEAD' }).then(function(r){
        if (r.status === 404 || r.status === 410) { stopped = true; return; }
        retry();
      }).catch(retry);
    };
  }
  connect();
})();
</script>`, quoted))
}

var (
	closingBodyTag = []byte("</body>")
	closingHTMLTag = []byte("</html>")
)

func injectLiveReloadScript(body, script []byte) []byte {
	idx := lastIndexASCIIFold(body, closingBodyTag)
	if idx == -1 {
		idx = lastIndexASCIIFold(body, closingHTMLTag)
	}
	out := make([]byte, 0, len(body)+len(script))
	if idx != -1 {
		out = append(out, body[:idx]...)
		out = append(out, script...)
		out = append(out, body[idx:]...)
	} else {
		out = append(out, body...)
		out = append(out, script...)
	}
	return out
}

// lastIndexASCIIFold finds the last occurrence of lowercase ASCII lowerNeedle in b
// using strict 1:1 ASCII folding so multibyte UTF-8 runes cannot shift byte indices.
func lastIndexASCIIFold(b, lowerNeedle []byte) int {
	n := len(lowerNeedle)
	if n == 0 || len(b) < n {
		return -1
	}
	for i := len(b) - n; i >= 0; i-- {
		matched := true
		for j := 0; j < n; j++ {
			c := b[i+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return i
		}
	}
	return -1
}

type liveResponseRecorder struct {
	http.ResponseWriter
	body        bytes.Buffer
	statusCode  int
	maxBytes    int
	wroteHeader bool
	passthrough bool
}

func (r *liveResponseRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (r *liveResponseRecorder) isHTMLCandidate(code int) bool {
	if code < 200 || code >= 300 || code == http.StatusNoContent {
		return false
	}
	if r.Header().Get("Content-Encoding") != "" {
		return false
	}
	return strings.Contains(strings.ToLower(r.Header().Get("Content-Type")), "text/html")
}

func (r *liveResponseRecorder) WriteHeader(code int) {
	if r.wroteHeader {
		return
	}
	r.wroteHeader = true
	r.statusCode = code
	if !r.isHTMLCandidate(code) {
		r.passthrough = true
		r.ResponseWriter.WriteHeader(code)
	}
}

func (r *liveResponseRecorder) Write(b []byte) (int, error) {
	if !r.wroteHeader {
		if r.Header().Get("Content-Type") == "" {
			r.Header().Set("Content-Type", http.DetectContentType(b))
		}
		r.WriteHeader(http.StatusOK)
	}
	if r.passthrough {
		return r.ResponseWriter.Write(b)
	}
	if r.body.Len()+len(b) > r.maxBytes {
		r.passthrough = true
		r.ResponseWriter.WriteHeader(r.statusCode)
		if r.body.Len() > 0 {
			if _, err := r.ResponseWriter.Write(r.body.Bytes()); err != nil {
				r.body.Reset()
				return 0, err
			}
			r.body.Reset()
		}
		return r.ResponseWriter.Write(b)
	}
	return r.body.Write(b)
}
