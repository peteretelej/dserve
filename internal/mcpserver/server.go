package mcpserver

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/peteretelej/dserve/v3/internal/daemon"
	"github.com/peteretelej/dserve/v3/internal/security"
)

const (
	sessionShutdownTimeout = 5 * time.Second
	servesResourceURI      = "dserve://serves"

	serverInstructions = `dserve serves local directories and files over HTTP via a persistent loopback daemon (with automatic session-only fallback when detached spawn is blocked).

Usage rules:
- Use nolive_url (or append ?_dserve_nolive=1) for headless Playwright or networkidle checks so live-reload SSE stays off without restarting mounts.
- Passing a single file path mounts strictly that file (scope: "file"); for multi-file HTML packets referencing sibling files or assets, pass the parent directory as path and the HTML file as entry.
- Use isolated: true (auto-implied by spa: true) for SPAs with root-relative /assets/ paths or untrusted third-party HTML/JS.
- Never call stop_serve on a reused: true mount or on links already delivered to the user.`
)

// Options configures the MCP stdio server.
type Options struct {
	StateDir    string
	Version     string
	OpenBrowser func(string) error
}

// Server wraps the official go-sdk MCP server and coordinates session-sticky fallback
// between the persistent background daemon and an in-process SessionRuntime.
type Server struct {
	opts      Options
	mcpServer *mcp.Server
	client    *daemon.Client

	ensureRunning func(ctx context.Context, opts daemon.EnsureOptions) (*daemon.DaemonState, *daemon.HealthResponse, string, error)

	resolveMu sync.Mutex
	mu        sync.Mutex
	closed    bool
	session   *daemon.SessionRuntime
}

// New constructs the MCP server and registers all tools and resources purely in memory.
// It performs zero filesystem reads, zero network dials, and zero daemon spawns so MCP
// initialize handshakes complete immediately.
func New(opts Options) *Server {
	implVersion := opts.Version
	if implVersion == "" {
		implVersion = "dev"
	}

	client := daemon.NewClient()
	s := &Server{
		opts: opts,
		mcpServer: mcp.NewServer(
			&mcp.Implementation{
				Name:    "dserve",
				Version: implVersion,
			},
			&mcp.ServerOptions{
				Instructions: serverInstructions,
			},
		),
		client:        client,
		ensureRunning: client.EnsureRunning,
	}

	s.registerTools()
	s.registerResources()
	return s
}

// Run serves the MCP protocol over transport until EOF or context cancellation,
// cleanly shutting down any in-process SessionRuntime before returning.
func (s *Server) Run(ctx context.Context, transport mcp.Transport) error {
	defer s.closeSession()
	return s.mcpServer.Run(ctx, transport)
}

func (s *Server) activeSession() *daemon.SessionRuntime {
	s.mu.Lock()
	sr := s.session
	s.mu.Unlock()
	return sr
}

// resolveRuntime returns either the sticky in-process SessionRuntime or a reachable
// persistent daemon state. SessionRuntime fallback activates strictly when detached
// process spawn fails (ErrBreakawayDenied or ErrSpawnFailed), never on fail-closed
// config, pinned-port, or security policy errors.
func (s *Server) resolveRuntime(ctx context.Context) (*daemon.SessionRuntime, *daemon.DaemonState, string, error) {
	if sr := s.activeSession(); sr != nil {
		return sr, nil, "", nil
	}

	s.resolveMu.Lock()
	defer s.resolveMu.Unlock()

	if sr := s.activeSession(); sr != nil {
		return sr, nil, "", nil
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, "", err
	}

	st, _, versionWarn, err := s.ensureRunning(ctx, daemon.EnsureOptions{
		StateDir: s.opts.StateDir,
		Version:  s.opts.Version,
	})
	if err == nil {
		return nil, st, versionWarn, nil
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, "", err
	}
	if !errors.Is(err, daemon.ErrBreakawayDenied) && !errors.Is(err, daemon.ErrSpawnFailed) {
		return nil, nil, "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, "", security.NewError(
			security.CodeDaemonUnavailable,
			"MCP server is shutting down",
			"",
		)
	}
	if s.session != nil {
		return s.session, nil, "", nil
	}

	sr, srErr := daemon.NewSessionRuntime(s.opts.StateDir)
	if srErr != nil {
		return nil, nil, "", srErr
	}
	s.session = sr
	return sr, nil, "", nil
}

func (s *Server) closeSession() {
	s.mu.Lock()
	s.closed = true
	sr := s.session
	s.session = nil
	s.mu.Unlock()

	if sr != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), sessionShutdownTimeout)
		defer cancel()
		_ = sr.Close(shutdownCtx)
	}
}
