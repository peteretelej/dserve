package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/peteretelej/dserve/v4/internal/daemon"
	"github.com/peteretelej/dserve/v4/internal/mount"
	"github.com/peteretelej/dserve/v4/internal/security"
)

// ServeInput defines the MCP input schema for the serve tool.
// Zip downloads are intentionally omitted from the MCP surface.
type ServeInput struct {
	Path     string `json:"path" jsonschema:"Absolute local filesystem path to a directory or single file to serve"`
	Entry    string `json:"entry,omitempty" jsonschema:"Optional relative subpath within a served directory to append to the returned URL (for example guide/walk-index.html)"`
	Name     string `json:"name,omitempty" jsonschema:"Optional unique friendly alias for the mount"`
	Live     *bool  `json:"live,omitempty" jsonschema:"Enable or disable live reload (default true on create; omit to preserve existing setting on reuse)"`
	SPA      *bool  `json:"spa,omitempty" jsonschema:"Enable SPA fallback mode (default false; implies isolated: true)"`
	Isolated *bool  `json:"isolated,omitempty" jsonschema:"Serve on a dedicated session-only loopback origin (default false)"`
	Open     bool   `json:"open,omitempty" jsonschema:"Open the returned URL in the default local browser (default false)"`
}

// ServeOutput defines the structured MCP output for the serve tool.
type ServeOutput struct {
	URL            string `json:"url"`
	NoLiveURL      string `json:"nolive_url"`
	MountID        string `json:"mount_id"`
	BasePath       string `json:"base_path"`
	Entry          string `json:"entry,omitempty"`
	Scope          string `json:"scope"`
	Isolated       bool   `json:"isolated"`
	SPA            bool   `json:"spa"`
	Live           bool   `json:"live"`
	Lifetime       string `json:"lifetime"`
	PortFallback   bool   `json:"port_fallback"`
	Reused         bool   `json:"reused"`
	Hint           string `json:"hint,omitempty"`
	SuggestedEntry string `json:"suggested_entry,omitempty"`
}

// ListServesInput is the empty input schema for list_serves.
type ListServesInput struct{}

// TargetInput defines the MCP input schema for stop_serve and reload.
type TargetInput struct {
	Target string `json:"target,omitempty" jsonschema:"Mount ID, friendly name, URL, or absolute path to target (mutually exclusive with all)"`
	All    bool   `json:"all,omitempty" jsonschema:"Apply to all active mounts (mutually exclusive with target)"`
}

func boolPtr(v bool) *bool {
	return &v
}

func (s *Server) registerTools() {
	mcp.AddTool(s.mcpServer, &mcp.Tool{
		Name:        "serve",
		Description: "Serve a local directory or single file over HTTP via the local dserve daemon and return its URL and nolive_url.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Serve directory or file",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleServe)

	mcp.AddTool(s.mcpServer, &mcp.Tool{
		Name:        "list_serves",
		Description: "List active local dserve mounts without spawning a daemon.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "List active serves",
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  true,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleListServes)

	mcp.AddTool(s.mcpServer, &mcp.Tool{
		Name:        "stop_serve",
		Description: "Unregister one active serve or all active serves without deleting any files on disk.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Stop active serve",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleStopServe)

	mcp.AddTool(s.mcpServer, &mcp.Tool{
		Name:        "reload",
		Description: "Push a live-reload event to connected SSE clients for one mount or all mounts without spawning a daemon.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Trigger live reload",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(false),
			IdempotentHint:  false,
			OpenWorldHint:   boolPtr(false),
		},
	}, s.handleReload)
}

func (s *Server) registerResources() {
	s.mcpServer.AddResource(&mcp.Resource{
		URI:         servesResourceURI,
		Name:        "serves",
		Title:       "Active dserve mounts",
		Description: "Read-only JSON snapshot of active local dserve mounts.",
		MIMEType:    "application/json",
	}, s.handleServesResource)
}

func (s *Server) handleServe(ctx context.Context, _ *mcp.CallToolRequest, input ServeInput) (*mcp.CallToolResult, ServeOutput, error) {
	if err := security.ValidatePreStatPath(input.Path); err != nil {
		return nil, ServeOutput{}, err
	}
	if !filepath.IsAbs(input.Path) {
		hint := `pass an absolute path such as /path/to/dir`
		if runtime.GOOS == "windows" {
			hint = `pass an absolute path such as D:\path\to\dir`
		}
		return nil, ServeOutput{}, security.NewError(
			security.CodeInvalidPath,
			fmt.Sprintf("MCP serve requires an absolute filesystem path, got %q", input.Path),
			hint,
		)
	}

	sr, st, versionWarn, err := s.resolveRuntime(ctx)
	if err != nil {
		return nil, ServeOutput{}, err
	}

	req := mount.ServeRequest{
		Path:     input.Path,
		Entry:    input.Entry,
		Name:     input.Name,
		Live:     input.Live,
		SPA:      input.SPA,
		Isolated: input.Isolated,
	}

	var res mount.ServeResult
	if sr != nil {
		res, err = sr.Serve(req)
	} else {
		res, err = s.client.Serve(ctx, st, req)
	}
	if err != nil {
		return nil, ServeOutput{}, err
	}

	out := ServeOutput{
		URL:            res.URL,
		NoLiveURL:      res.NoLiveURL,
		MountID:        res.MountID,
		BasePath:       res.BasePath,
		Entry:          res.Entry,
		Scope:          string(res.Scope),
		Isolated:       res.Isolated,
		SPA:            res.SPA,
		Live:           res.Live,
		Lifetime:       res.Lifetime,
		PortFallback:   res.PortFallback,
		Reused:         res.Reused,
		Hint:           res.Hint,
		SuggestedEntry: res.SuggestedEntry,
	}

	if input.Open && s.opts.OpenBrowser != nil {
		if openErr := s.opts.OpenBrowser(out.URL); openErr != nil {
			note := fmt.Sprintf("could not open browser: %v", openErr)
			if out.Hint == "" {
				out.Hint = note
			} else {
				out.Hint = out.Hint + "; " + note
			}
		}
	}

	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: formatServeText(out, versionWarn)},
		},
	}, out, nil
}

func (s *Server) handleListServes(ctx context.Context, _ *mcp.CallToolRequest, _ ListServesInput) (*mcp.CallToolResult, daemon.ListResponse, error) {
	resp, err := s.listServes(ctx)
	if err != nil {
		return nil, daemon.ListResponse{}, err
	}
	return nil, resp, nil
}

func (s *Server) handleServesResource(ctx context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	resp, err := s.listServes(ctx)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal serves resource: %w", err)
	}
	return &mcp.ReadResourceResult{
		Contents: []*mcp.ResourceContents{
			{
				URI:      servesResourceURI,
				MIMEType: "application/json",
				Text:     string(data),
			},
		},
	}, nil
}

func (s *Server) listServes(ctx context.Context) (daemon.ListResponse, error) {
	if sr := s.activeSession(); sr != nil {
		resp := sr.List()
		if resp.Mounts == nil {
			resp.Mounts = []mount.MountRecord{}
		}
		return resp, nil
	}

	resp, err := s.client.ListReadOnly(ctx, s.opts.StateDir)
	if err != nil {
		return daemon.ListResponse{}, err
	}
	if resp.Mounts == nil {
		resp.Mounts = []mount.MountRecord{}
	}
	return resp, nil
}

func (s *Server) handleStopServe(ctx context.Context, _ *mcp.CallToolRequest, input TargetInput) (*mcp.CallToolResult, daemon.StopResponse, error) {
	if err := validateTargetInput(input); err != nil {
		return nil, daemon.StopResponse{}, err
	}

	if sr := s.activeSession(); sr != nil {
		resp, err := sr.Stop(input.Target, input.All)
		if err != nil {
			return nil, daemon.StopResponse{}, err
		}
		if resp.Removed == nil {
			resp.Removed = []mount.MountRecord{}
		}
		return nil, resp, nil
	}

	_, st, probeErr := s.client.Probe(ctx, s.opts.StateDir)
	if probeErr != nil {
		if daemon.IsProbeErrorIndeterminate(probeErr) {
			return nil, daemon.StopResponse{}, probeErr
		}
		return nil, daemon.StopResponse{
			Stopped: false,
			Removed: []mount.MountRecord{},
		}, nil
	}

	resp, err := s.client.Stop(ctx, st, input.Target, input.All)
	if err != nil {
		return nil, daemon.StopResponse{}, err
	}
	if resp.Removed == nil {
		resp.Removed = []mount.MountRecord{}
	}
	return nil, resp, nil
}

func (s *Server) handleReload(ctx context.Context, _ *mcp.CallToolRequest, input TargetInput) (*mcp.CallToolResult, daemon.ReloadResponse, error) {
	if err := validateTargetInput(input); err != nil {
		return nil, daemon.ReloadResponse{}, err
	}

	if sr := s.activeSession(); sr != nil {
		resp, err := sr.Reload(input.Target, input.All)
		if err != nil {
			return nil, daemon.ReloadResponse{}, err
		}
		return nil, resp, nil
	}

	_, st, probeErr := s.client.Probe(ctx, s.opts.StateDir)
	if probeErr != nil {
		if daemon.IsProbeErrorIndeterminate(probeErr) {
			return nil, daemon.ReloadResponse{}, probeErr
		}
		return nil, daemon.ReloadResponse{
			ClientsNotified: 0,
			Matched:         0,
		}, nil
	}

	resp, err := s.client.Reload(ctx, st, input.Target, input.All)
	if err != nil {
		return nil, daemon.ReloadResponse{}, err
	}
	return nil, resp, nil
}

func validateTargetInput(input TargetInput) error {
	if input.Target != "" && input.All {
		return security.NewError(
			security.CodeInvalidArgs,
			"cannot specify both target and all",
			"provide either target or all: true, not both",
		)
	}
	if input.Target == "" && !input.All {
		return security.NewError(
			security.CodeInvalidArgs,
			"missing target or all",
			"provide a target (mount_id, name, URL, or path) or set all: true",
		)
	}
	return nil
}

func formatServeText(out ServeOutput, versionWarn string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", out.URL)
	fmt.Fprintf(&b, "nolive_url: %s\n", out.NoLiveURL)
	fmt.Fprintf(&b, "mount_id: %s\n", out.MountID)
	fmt.Fprintf(&b, "scope: %s\n", out.Scope)
	fmt.Fprintf(&b, "lifetime: %s\n", out.Lifetime)
	if out.SuggestedEntry != "" {
		fmt.Fprintf(&b, "suggested_entry: %s\n", out.SuggestedEntry)
	}
	if out.Hint != "" {
		fmt.Fprintf(&b, "hint: %s\n", out.Hint)
	}
	if versionWarn != "" {
		fmt.Fprintf(&b, "warning: %s\n", versionWarn)
	}
	return strings.TrimRight(b.String(), "\n")
}
