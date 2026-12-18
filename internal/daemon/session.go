package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/peteretelej/dserve/v3/internal/mount"
	"github.com/peteretelej/dserve/v3/internal/security"
	"github.com/peteretelej/dserve/v3/internal/watch"
)

const (
	sessionReadHeaderTimeout = 10 * time.Second
	sessionReadTimeout       = 30 * time.Second
	sessionIdleTimeout       = 120 * time.Second
	sessionMaxHeaderBytes    = 1 << 20
	sessionShutdownTimeout   = 5 * time.Second
)

// SessionRuntime provides a clean in-process lifetime="session" fallback when
// detached daemon auto-spawn is denied (for example by a Windows Job Object).
// It never reads or writes daemon.json, mounts.json, or daemon.lock.
type SessionRuntime struct {
	mu      sync.Mutex
	closed  bool
	reg     *mount.Registry
	hub     *watch.WatchHub
	srv     *http.Server
	wg      sync.WaitGroup
	dataURL string
}

// NewSessionRuntime starts an ephemeral 127.0.0.1:0 in-process HTTP server and mount registry.
// It reads optional config.json read-only (failing closed on invalid config), honoring allow_roots,
// allowed_hosts, and max_mounts while ignoring port, host, and public_base_url.
func NewSessionRuntime(stateDir string) (*SessionRuntime, error) {
	resolvedDir, err := resolveStateDir(stateDir)
	if err != nil {
		return nil, err
	}

	cfg, err := LoadConfig(resolvedDir, 0, false)
	if err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, security.WrapError(
			security.CodePortInUse,
			"failed to bind ephemeral loopback port for session runtime",
			"check local loopback availability",
			err,
		)
	}

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return nil, errors.New("unexpected non-TCP listener address for session runtime")
	}
	port := tcpAddr.Port

	salt, err := generateHMACSalt()
	if err != nil {
		_ = ln.Close()
		return nil, err
	}

	hub := watch.NewWatchHub()
	reg := mount.NewRegistry(mount.RegistryConfig{
		HMACSalt:     salt,
		MaxShared:    cfg.MaxMounts,
		PolicyOpts:   security.PolicyOptions{AllowRoots: cfg.AllowRoots, StateDir: resolvedDir},
		AllowedHosts: cfg.AllowedHosts,
		URLCfg: mount.URLConfig{
			Scheme:        "http",
			Host:          "127.0.0.1",
			Port:          port,
			PublicBaseURL: "",
		},
		Lifetime:     mount.LifetimeSession,
		PortFallback: false,
		WatchHub:     hub,
		TLSConfig:    nil,
	})

	handler := mount.NewSharedHandler(reg, port, cfg.AllowedHosts)
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: sessionReadHeaderTimeout,
		ReadTimeout:       sessionReadTimeout,
		IdleTimeout:       sessionIdleTimeout,
		MaxHeaderBytes:    sessionMaxHeaderBytes,
		// WriteTimeout stays 0 because long-lived SSE streams manage per-write deadlines.
		WriteTimeout: 0,
	}

	sr := &SessionRuntime{
		reg:     reg,
		hub:     hub,
		srv:     srv,
		dataURL: fmt.Sprintf("http://%s", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))),
	}

	sr.wg.Add(1)
	go func() {
		defer sr.wg.Done()
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Printf("session runtime server error on %s: %v", ln.Addr(), serveErr)
		}
	}()

	return sr, nil
}

// DataURL returns the session runtime's base HTTP URL (http://127.0.0.1:<port>).
func (s *SessionRuntime) DataURL() string {
	return s.dataURL
}

// Serve registers or reuses a mount inside the in-process session runtime.
func (s *SessionRuntime) Serve(req mount.ServeRequest) (mount.ServeResult, error) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return mount.ServeResult{}, security.NewError(security.CodeDaemonUnavailable, "session runtime is closed", "")
	}
	return s.reg.Serve(req)
}

// List returns active mounts served by this session runtime.
func (s *SessionRuntime) List() ListResponse {
	mounts := s.reg.List()
	if mounts == nil {
		mounts = []mount.MountRecord{}
	}
	return ListResponse{
		Mounts:   mounts,
		DataURL:  s.dataURL,
		Lifetime: mount.LifetimeSession,
	}
}

// Stop unregisters a mount or all mounts inside the session runtime.
func (s *SessionRuntime) Stop(target string, all bool) (StopResponse, error) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return StopResponse{}, security.NewError(security.CodeDaemonUnavailable, "session runtime is closed", "")
	}

	removed, err := s.reg.Remove(target, all)
	if err != nil {
		if security.CodeOf(err) == security.CodeNotFound {
			return StopResponse{
				Stopped: false,
				Removed: []mount.MountRecord{},
			}, nil
		}
		return StopResponse{}, err
	}
	if removed == nil {
		removed = []mount.MountRecord{}
	}
	return StopResponse{
		Stopped: len(removed) > 0,
		Removed: removed,
	}, nil
}

// Reload pushes a live-reload event to connected SSE clients for target or all mounts.
func (s *SessionRuntime) Reload(target string, all bool) (ReloadResponse, error) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return ReloadResponse{}, security.NewError(security.CodeDaemonUnavailable, "session runtime is closed", "")
	}

	notified, matched, err := s.reg.Reload(target, all)
	if err != nil {
		return ReloadResponse{}, err
	}
	return ReloadResponse{
		ClientsNotified: notified,
		Matched:         matched,
	}, nil
}

// Close shuts down the shared listener, all isolated mount listeners, and WatchHub cleanly.
func (s *SessionRuntime) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.wg.Wait()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), sessionShutdownTimeout)
		defer cancel()
	}

	// Close WatchHub before shutting down the shared HTTP server so SSE streams exit promptly.
	firstErr := s.hub.Close()

	if err := s.srv.Shutdown(ctx); err != nil {
		if firstErr == nil {
			firstErr = err
		}
		_ = s.srv.Close()
	}
	s.wg.Wait()

	if err := s.reg.Close(ctx); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}
