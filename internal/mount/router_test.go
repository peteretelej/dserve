package mount

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/peteretelej/dserve/v3/internal/security"
	"github.com/peteretelej/dserve/v3/internal/tlsutil"
	"github.com/peteretelej/dserve/v3/internal/watch"
)

func assertDefensiveHeaders(t *testing.T, resp *http.Response, expectNoCache bool) {
	t.Helper()
	if got := resp.Header.Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Errorf("CORP = %q, want same-origin", got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", got)
	}
	cc := resp.Header.Get("Cache-Control")
	if expectNoCache {
		if cc != "no-cache, no-store" {
			t.Errorf("Cache-Control = %q, want 'no-cache, no-store'", cc)
		}
	} else if cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
}

func TestBindDualStackFallbackAndPinnedPortInUse(t *testing.T) {
	blocker, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blocker: %v", err)
	}
	defer blocker.Close()
	occupiedPort := blocker.Addr().(*net.TCPAddr).Port

	// Pinned bind on occupied port must fail fast with CodePortInUse.
	if ln4, ln6, _, _, err := BindDualStack(occupiedPort, true); err == nil {
		if ln4 != nil {
			_ = ln4.Close()
		}
		if ln6 != nil {
			_ = ln6.Close()
		}
		t.Fatalf("expected pinned BindDualStack(%d) to fail", occupiedPort)
	} else if security.CodeOf(err) != security.CodePortInUse {
		t.Fatalf("expected CodePortInUse, got %v", err)
	}

	// Unpinned bind auto-probes next free port with fallback=true.
	ln4, ln6, boundPort, fallback, err := BindDualStack(occupiedPort, false)
	if err != nil {
		t.Fatalf("unpinned BindDualStack(%d): %v", occupiedPort, err)
	}
	if !fallback || boundPort == occupiedPort {
		t.Fatalf("expected port fallback from %d, got boundPort=%d fallback=%v", occupiedPort, boundPort, fallback)
	}

	srv := NewDataPlaneServer(ln4, ln6, boundPort, fallback, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}), nil)
	srv.Start()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
	}()

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/", boundPort))
	if err != nil {
		t.Fatalf("GET IPv4 bound server: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("unexpected IPv4 response: %d %q", resp.StatusCode, string(body))
	}

	if ln6 != nil {
		resp6, err := client.Get(fmt.Sprintf("http://[::1]:%d/", boundPort))
		if err != nil {
			t.Fatalf("GET IPv6 bound server: %v", err)
		}
		body6, _ := io.ReadAll(resp6.Body)
		_ = resp6.Body.Close()
		if resp6.StatusCode != http.StatusOK || string(body6) != "ok" {
			t.Fatalf("unexpected IPv6 response: %d %q", resp6.StatusCode, string(body6))
		}
	}
}

func TestBindDualStackIPv6CollisionClosesIPv4(t *testing.T) {
	// Probe whether IPv6 loopback is available on this host.
	v6Probe, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable on host: %v", err)
	}
	port := v6Probe.Addr().(*net.TCPAddr).Port
	defer v6Probe.Close()

	// IPv4 on `port` is likely free while IPv6 is occupied; pinned bind must fail
	// and close IPv4 so loopbacks never split ports.
	ln4, ln6, _, _, bindErr := BindDualStack(port, true)
	if bindErr == nil {
		if ln4 != nil {
			_ = ln4.Close()
		}
		if ln6 != nil {
			_ = ln6.Close()
		}
		t.Fatalf("expected IPv6 collision on port %d to fail BindDualStack", port)
	}
	if security.CodeOf(bindErr) != security.CodePortInUse {
		t.Fatalf("expected CodePortInUse, got %v", bindErr)
	}
}

func TestDataPlaneServerTLS(t *testing.T) {
	certPEM, keyPEM, err := tlsutil.GenerateSelfSignedCert()
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}

	ln4, ln6, boundPort, fallback, err := BindDualStack(0, true)
	if err != nil {
		t.Fatalf("BindDualStack(0, true): %v", err)
	}
	srv := NewDataPlaneServer(ln4, ln6, boundPort, fallback, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tls-ok"))
	}), tlsCfg)
	srv.Start()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	resp, err := client.Get(fmt.Sprintf("https://127.0.0.1:%d/", boundPort))
	if err != nil {
		t.Fatalf("HTTPS GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "tls-ok" {
		t.Fatalf("unexpected HTTPS response: %d %q", resp.StatusCode, string(body))
	}
}

type trackingListener struct {
	net.Listener
	accepts atomic.Int32
	closes  atomic.Int32
}

func (l *trackingListener) Accept() (net.Conn, error) {
	l.accepts.Add(1)
	return l.Listener.Accept()
}

func (l *trackingListener) Close() error {
	l.closes.Add(1)
	return l.Listener.Close()
}

func TestDataPlaneServerShutdownBeforeAndConcurrentWithStart(t *testing.T) {
	t.Run("pre-start shutdown closes once and blocks later start", func(t *testing.T) {
		ln4, ln6, boundPort, fallback, err := BindDualStack(0, true)
		if err != nil {
			t.Fatalf("BindDualStack: %v", err)
		}
		tln4 := &trackingListener{Listener: ln4}
		var tln6 *trackingListener
		var ln6Arg net.Listener
		if ln6 != nil {
			tln6 = &trackingListener{Listener: ln6}
			ln6Arg = tln6
		}

		srv := NewDataPlaneServer(tln4, ln6Arg, boundPort, fallback, http.NewServeMux(), nil)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		if err := srv.Shutdown(ctx); err != nil {
			t.Fatalf("first pre-start Shutdown: %v", err)
		}
		if err := srv.Shutdown(ctx); err != nil {
			t.Fatalf("second pre-start Shutdown: %v", err)
		}
		if got := tln4.closes.Load(); got != 1 {
			t.Fatalf("ipv4 listener closes = %d, want 1", got)
		}
		if tln6 != nil && tln6.closes.Load() != 1 {
			t.Fatalf("ipv6 listener closes = %d, want 1", tln6.closes.Load())
		}

		srv.Start()
		srv.mu.Lock()
		started := srv.started
		srv.mu.Unlock()
		if started {
			t.Fatalf("expected Start after Shutdown to remain unstarted")
		}
		if got := tln4.accepts.Load(); got != 0 {
			t.Fatalf("ipv4 listener accepts after closed Start = %d, want 0", got)
		}
		if tln6 != nil && tln6.accepts.Load() != 0 {
			t.Fatalf("ipv6 listener accepts after closed Start = %d, want 0", tln6.accepts.Load())
		}
	})

	t.Run("pre-start shutdown ignores already closed listener", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen: %v", err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()

		srv := NewDataPlaneServer(ln, nil, port, false, http.NewServeMux(), nil)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Fatalf("Shutdown on already-closed listener: %v", err)
		}
	})

	t.Run("concurrent start and shutdown", func(t *testing.T) {
		for i := 0; i < 50; i++ {
			ln4, ln6, boundPort, fallback, err := BindDualStack(0, true)
			if err != nil {
				t.Fatalf("iter %d BindDualStack: %v", i, err)
			}
			srv := NewDataPlaneServer(ln4, ln6, boundPort, fallback, http.NewServeMux(), nil)

			ready := make(chan struct{})
			var wg sync.WaitGroup
			errCh := make(chan error, 2)

			wg.Add(3)
			go func() {
				defer wg.Done()
				<-ready
				srv.Start()
			}()
			for range 2 {
				go func() {
					defer wg.Done()
					<-ready
					ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cancel()
					errCh <- srv.Shutdown(ctx)
				}()
			}

			close(ready)
			wg.Wait()
			close(errCh)

			for sErr := range errCh {
				if sErr != nil {
					t.Fatalf("iter %d concurrent Shutdown: %v", i, sErr)
				}
			}

			if !errors.Is(ln4.Close(), net.ErrClosed) {
				t.Fatalf("iter %d expected ipv4 listener to be closed after Shutdown", i)
			}
			if ln6 != nil && !errors.Is(ln6.Close(), net.ErrClosed) {
				t.Fatalf("iter %d expected ipv6 listener to be closed after Shutdown", i)
			}
		}
	})
}

func TestSharedAndIsolatedUniformSecurityAndRouting(t *testing.T) {
	root := t.TempDir()
	sharedDir := makeMountFixtureDir(t, root, "shared-app")
	isoDir := makeMountFixtureDir(t, root, "iso-app")
	singleDir := makeMountFixtureDir(t, root, "single-dir")
	outsideSecret := writeFixtureFile(t, root, "outside-secret.txt", "top-secret")

	for _, dir := range []string{sharedDir, isoDir} {
		writeFixtureFile(t, dir, "index.html", "<!doctype html><html><body><h1>Hello</h1></body></html>")
		writeFixtureFile(t, dir, "notes.md", "# Title\n\nBody text.")
		writeFixtureFile(t, dir, ".env", "API_KEY=secret")
		writeFixtureFile(t, dir, "cert.pem", "PRIVATE KEY")
		_ = os.Symlink(outsideSecret, filepath.Join(dir, "leak.txt"))
	}
	singleFile := writeFixtureFile(t, singleDir, "hello world.html", "<!doctype html><html><body>Single</body></html>")
	writeFixtureFile(t, singleDir, "sibling.txt", "do not serve")

	ln4, ln6, sharedPort, fallback, err := BindDualStack(0, true)
	if err != nil {
		t.Fatalf("BindDualStack: %v", err)
	}

	allowedHosts := []string{"preview.example.test"}
	hub := watch.NewWatchHubWithTiming(50*time.Millisecond, 20*time.Millisecond)
	reg := NewRegistry(RegistryConfig{
		HMACSalt:     []byte("router-test-salt-123456789012345"),
		PolicyOpts:   testPolicyOpts(t, root),
		AllowedHosts: allowedHosts,
		URLCfg: URLConfig{
			Scheme: "http",
			Host:   "localhost",
			Port:   sharedPort,
		},
		PortFallback: fallback,
		WatchHub:     hub,
	})
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = reg.Close(ctx)
	}()

	sharedHandler := NewSharedHandler(reg, sharedPort, allowedHosts)
	srv := NewDataPlaneServer(ln4, ln6, sharedPort, fallback, sharedHandler, nil)
	srv.Start()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	sharedRes, err := reg.Serve(ServeRequest{Path: sharedDir, Zip: boolPtr(true)})
	if err != nil {
		t.Fatalf("Serve shared: %v", err)
	}
	isoRes, err := reg.Serve(ServeRequest{Path: isoDir, SPA: boolPtr(true), Zip: boolPtr(true)})
	if err != nil {
		t.Fatalf("Serve isolated SPA: %v", err)
	}
	fileRes, err := reg.Serve(ServeRequest{Path: singleFile})
	if err != nil {
		t.Fatalf("Serve single file: %v", err)
	}

	noRedirectClient := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	sharedBase := fmt.Sprintf("http://127.0.0.1:%d", sharedPort)

	// 1. Non-enumeration on /, /m, /m/ and isolated ID must return 404 on shared port.
	for _, p := range []string{"/", "/m", "/m/", "/m/" + isoRes.MountID + "/"} {
		resp, err := noRedirectClient.Get(sharedBase + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", p, resp.StatusCode)
		}
		assertDefensiveHeaders(t, resp, false)
	}

	// 2. Relative redirects for /m/<id> (dir and single-file) preserving query string.
	resp, err := noRedirectClient.Get(sharedBase + "/m/" + sharedRes.MountID + "?x=1")
	if err != nil {
		t.Fatalf("GET /m/<id>: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("GET /m/<id> status = %d, want 301", resp.StatusCode)
	}
	wantLoc := "./" + sharedRes.MountID + "/?x=1"
	if got := resp.Header.Get("Location"); got != wantLoc {
		t.Fatalf("Location = %q, want %q", got, wantLoc)
	}
	assertDefensiveHeaders(t, resp, false)

	respFileRedir, err := noRedirectClient.Get(sharedBase + "/m/" + fileRes.MountID)
	if err != nil {
		t.Fatalf("GET /m/<fileID>: %v", err)
	}
	_ = respFileRedir.Body.Close()
	if respFileRedir.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("GET /m/<fileID> status = %d, want 301", respFileRedir.StatusCode)
	}
	wantFileLoc := "./" + fileRes.MountID + "/hello%20world.html"
	if got := respFileRedir.Header.Get("Location"); got != wantFileLoc {
		t.Fatalf("file redirect Location = %q, want %q", got, wantFileLoc)
	}

	// 3. Pre-dispatch path hygiene blocks cross-mount traversal (.., backslash, NUL).
	for _, rawPath := range []string{
		"/m/" + sharedRes.MountID + "/../" + fileRes.MountID + "/hello%20world.html",
		"/m/" + sharedRes.MountID + "/sub%5cfile",
		"/m/" + sharedRes.MountID + "/bad%00name",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://localhost:9012/", nil)
		req.Host = fmt.Sprintf("127.0.0.1:%d", sharedPort)
		req.URL.Path = "/m/" + sharedRes.MountID + "/../" + fileRes.MountID + "/hello world.html"
		if strings.Contains(rawPath, "%5c") {
			req.URL.Path = "/m/" + sharedRes.MountID + `/sub\file`
		} else if strings.Contains(rawPath, "%00") {
			req.URL.Path = "/m/" + sharedRes.MountID + "/bad\x00name"
		}
		rec := httptest.NewRecorder()
		sharedHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("unsafe path %q status = %d, want 404", rawPath, rec.Code)
		}
	}

	// 4. Uniform security checks across BOTH shared and isolated listeners.
	surfaces := []struct {
		name      string
		baseURL   string
		eventsURL string
		zipURL    string
		mountID   string
		isSPA     bool
	}{
		{
			name:      "shared",
			baseURL:   sharedBase + "/m/" + sharedRes.MountID + "/",
			eventsURL: sharedBase + "/m/" + sharedRes.MountID + "/__dserve_events",
			zipURL:    sharedBase + "/m/" + sharedRes.MountID + "/__zip",
			mountID:   sharedRes.MountID,
			isSPA:     false,
		},
		{
			name:      "isolated",
			baseURL:   isoRes.URL,
			eventsURL: strings.TrimRight(isoRes.URL, "/") + "/__dserve_events",
			zipURL:    strings.TrimRight(isoRes.URL, "/") + "/__zip",
			mountID:   isoRes.MountID,
			isSPA:     true,
		},
	}

	for _, surf := range surfaces {
		t.Run(surf.name, func(t *testing.T) {
			// Evil Host -> 421 Misdirected Request (even with X-Forwarded-Host).
			badReq, _ := http.NewRequest(http.MethodGet, surf.baseURL+"index.html", nil)
			badReq.Host = "evil.example.com"
			badReq.Header.Set("X-Forwarded-Host", "localhost")
			badResp, err := noRedirectClient.Do(badReq)
			if err != nil {
				t.Fatalf("evil Host GET: %v", err)
			}
			_ = badResp.Body.Close()
			if badResp.StatusCode != http.StatusMisdirectedRequest {
				t.Fatalf("evil Host status = %d, want 421", badResp.StatusCode)
			}

			// Allowed Host from config -> 200 OK + defensive headers + live-reload script.
			allowReq, _ := http.NewRequest(http.MethodGet, surf.baseURL+"index.html", nil)
			allowReq.Host = "preview.example.test"
			allowResp, err := noRedirectClient.Do(allowReq)
			if err != nil {
				t.Fatalf("allowed Host GET: %v", err)
			}
			allowBody, _ := io.ReadAll(allowResp.Body)
			_ = allowResp.Body.Close()
			if allowResp.StatusCode != http.StatusOK {
				t.Fatalf("allowed Host status = %d, want 200", allowResp.StatusCode)
			}
			assertDefensiveHeaders(t, allowResp, false)
			if !strings.Contains(string(allowBody), "__dserve_events") {
				t.Fatalf("expected live-reload script injection in HTML body")
			}

			// _dserve_nolive=1 suppresses script injection.
			noLiveResp, err := noRedirectClient.Get(surf.baseURL + "index.html?_dserve_nolive=1")
			if err != nil {
				t.Fatalf("nolive GET: %v", err)
			}
			noLiveBody, _ := io.ReadAll(noLiveResp.Body)
			_ = noLiveResp.Body.Close()
			if strings.Contains(string(noLiveBody), "__dserve_events") {
				t.Fatalf("expected _dserve_nolive=1 to suppress live-reload script")
			}

			// Markdown rendering.
			mdResp, err := noRedirectClient.Get(surf.baseURL + "notes.md")
			if err != nil {
				t.Fatalf("markdown GET: %v", err)
			}
			mdBody, _ := io.ReadAll(mdResp.Body)
			_ = mdResp.Body.Close()
			if mdResp.StatusCode != http.StatusOK || !strings.Contains(mdResp.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(mdBody), "<h1") {
				t.Fatalf("expected rendered Markdown HTML, got status=%d ct=%q", mdResp.StatusCode, mdResp.Header.Get("Content-Type"))
			}

			// PolicyFS blocks dotfiles, secrets, and escaping symlinks with 404.
			for _, denied := range []string{".env", "cert.pem", "leak.txt"} {
				if denied == "leak.txt" {
					// Only assert symlink test if symlink exists on host.
					checkDir := sharedDir
					if surf.isSPA {
						checkDir = isoDir
					}
					if _, lerr := os.Lstat(filepath.Join(checkDir, "leak.txt")); lerr != nil {
						continue
					}
				}
				dResp, err := noRedirectClient.Get(surf.baseURL + denied)
				if err != nil {
					t.Fatalf("GET %s: %v", denied, err)
				}
				_ = dResp.Body.Close()
				if dResp.StatusCode != http.StatusNotFound {
					t.Fatalf("GET %s = %d, want 404", denied, dResp.StatusCode)
				}
			}

			// Zip endpoint works when enabled.
			zipResp, err := noRedirectClient.Get(surf.zipURL)
			if err != nil {
				t.Fatalf("GET zip: %v", err)
			}
			_ = zipResp.Body.Close()
			if zipResp.StatusCode != http.StatusOK || zipResp.Header.Get("Content-Type") != "application/zip" {
				t.Fatalf("GET zip = %d ct=%q", zipResp.StatusCode, zipResp.Header.Get("Content-Type"))
			}

			// SPA fallback on isolated SPA mount vs 404 for missing static asset.
			if surf.isSPA {
				spaResp, err := noRedirectClient.Get(surf.baseURL + "users/42")
				if err != nil {
					t.Fatalf("SPA route GET: %v", err)
				}
				spaBody, _ := io.ReadAll(spaResp.Body)
				_ = spaResp.Body.Close()
				if spaResp.StatusCode != http.StatusOK || !strings.Contains(string(spaBody), "<h1>Hello</h1>") {
					t.Fatalf("SPA fallback failed: status=%d body=%q", spaResp.StatusCode, string(spaBody))
				}

				missAsset, err := noRedirectClient.Get(surf.baseURL + "missing.js")
				if err != nil {
					t.Fatalf("SPA missing asset GET: %v", err)
				}
				_ = missAsset.Body.Close()
				if missAsset.StatusCode != http.StatusNotFound {
					t.Fatalf("SPA missing .js = %d, want 404", missAsset.StatusCode)
				}
			}

			// Mount-scoped SSE: no gzip, no wildcard CORS, receives reload signal.
			sseCtx, sseCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer sseCancel()
			sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, surf.eventsURL, nil)
			sseReq.Header.Set("Accept-Encoding", "gzip")
			sseClient := &http.Client{}
			sseResp, err := sseClient.Do(sseReq)
			if err != nil {
				t.Fatalf("SSE connect: %v", err)
			}
			defer sseResp.Body.Close()

			if sseResp.StatusCode != http.StatusOK {
				t.Fatalf("SSE status = %d, want 200", sseResp.StatusCode)
			}
			if !strings.HasPrefix(sseResp.Header.Get("Content-Type"), "text/event-stream") {
				t.Fatalf("SSE Content-Type = %q", sseResp.Header.Get("Content-Type"))
			}
			if sseResp.Header.Get("Content-Encoding") != "" {
				t.Fatalf("SSE must not be gzipped, got Content-Encoding=%q", sseResp.Header.Get("Content-Encoding"))
			}
			if acao := sseResp.Header.Get("Access-Control-Allow-Origin"); acao != "" {
				t.Fatalf("SSE must have zero wildcard CORS, got Access-Control-Allow-Origin=%q", acao)
			}
			assertDefensiveHeaders(t, sseResp, true)

			reader := bufio.NewReader(sseResp.Body)
			// Read initial ": connected" comment.
			line, err := reader.ReadString('\n')
			if err != nil || !strings.HasPrefix(line, ": connected") {
				t.Fatalf("expected SSE connected comment, got %q err=%v", line, err)
			}

			notified, matched, err := reg.Reload(surf.mountID, false)
			if err != nil || matched != 1 || notified < 1 {
				t.Fatalf("Reload(%s) = (notified=%d, matched=%d, err=%v)", surf.mountID, notified, matched, err)
			}

			gotReload := false
			for i := 0; i < 6; i++ {
				l, rErr := reader.ReadString('\n')
				if rErr != nil {
					t.Fatalf("reading SSE reload: %v", rErr)
				}
				if strings.TrimSpace(l) == "data: reload" {
					gotReload = true
					break
				}
			}
			if !gotReload {
				t.Fatalf("did not receive 'data: reload' over SSE")
			}
		})
	}

	// Single-file mount serves target file and returns 404 for sibling file.
	sfResp, err := noRedirectClient.Get(sharedBase + "/m/" + fileRes.MountID + "/hello%20world.html")
	if err != nil {
		t.Fatalf("GET single file: %v", err)
	}
	_ = sfResp.Body.Close()
	if sfResp.StatusCode != http.StatusOK {
		t.Fatalf("GET single file = %d, want 200", sfResp.StatusCode)
	}
	sibResp, err := noRedirectClient.Get(sharedBase + "/m/" + fileRes.MountID + "/sibling.txt")
	if err != nil {
		t.Fatalf("GET single-file sibling: %v", err)
	}
	_ = sibResp.Body.Close()
	if sibResp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET single-file sibling = %d, want 404", sibResp.StatusCode)
	}

	// Turning Live off returns 404 on /__dserve_events on both shared and isolated mounts.
	if _, err := reg.Serve(ServeRequest{Path: sharedDir, Live: boolPtr(false)}); err != nil {
		t.Fatalf("disable live shared: %v", err)
	}
	if _, err := reg.Serve(ServeRequest{Path: isoDir, Isolated: boolPtr(true), Live: boolPtr(false)}); err != nil {
		t.Fatalf("disable live isolated: %v", err)
	}
	for _, evURL := range []string{
		sharedBase + "/m/" + sharedRes.MountID + "/__dserve_events",
		strings.TrimRight(isoRes.URL, "/") + "/__dserve_events",
	} {
		evResp, err := noRedirectClient.Get(evURL)
		if err != nil {
			t.Fatalf("GET disabled SSE %s: %v", evURL, err)
		}
		_ = evResp.Body.Close()
		if evResp.StatusCode != http.StatusNotFound {
			t.Fatalf("disabled SSE %s = %d, want 404", evURL, evResp.StatusCode)
		}
	}
}

func TestPublicBaseURLSubpathEventsAndNoForwardedTrust(t *testing.T) {
	root := t.TempDir()
	dir := makeMountFixtureDir(t, root, "proxied")
	writeFixtureFile(t, dir, "index.html", "<!doctype html><html><body>Proxy</body></html>")

	reg := NewRegistry(RegistryConfig{
		HMACSalt:     []byte("proxy-test-salt-1234567890123456"),
		PolicyOpts:   testPolicyOpts(t, root),
		AllowedHosts: []string{"proxy.example.com"},
		URLCfg: URLConfig{
			Scheme:        "http",
			Host:          "127.0.0.1",
			Port:          9012,
			PublicBaseURL: "https://proxy.example.com/dserve/",
		},
	})
	defer reg.Close(context.Background())

	res, err := reg.Serve(ServeRequest{Path: dir})
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	wantURL := "https://proxy.example.com/dserve/m/" + res.MountID + "/"
	if res.URL != wantURL {
		t.Fatalf("res.URL = %q, want %q", res.URL, wantURL)
	}

	h := NewSharedHandler(reg, 9012, []string{"proxy.example.com"})
	req := httptest.NewRequest(http.MethodGet, "/m/"+res.MountID+"/index.html", nil)
	req.Host = "proxy.example.com"
	req.Header.Set("X-Forwarded-Host", "attacker.example.com")
	req.Header.Set("X-Forwarded-Prefix", "/evil")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	wantEvents := `"/dserve/m/` + res.MountID + `/__dserve_events"`
	if !strings.Contains(rec.Body.String(), wantEvents) {
		t.Fatalf("expected subpath proxy events path %s in HTML, got %q", wantEvents, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "attacker.example.com") || strings.Contains(rec.Body.String(), "/evil") {
		t.Fatalf("X-Forwarded-* headers leaked into response: %q", rec.Body.String())
	}
}
