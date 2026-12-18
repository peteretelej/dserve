package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/peteretelej/dserve/v3/internal/daemon"
	"github.com/peteretelej/dserve/v3/internal/mount"
	"github.com/peteretelej/dserve/v3/internal/security"
)

func connectTestMCP(t *testing.T, srv *Server) (*mcp.ClientSession, <-chan error, context.CancelFunc) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	serverTransport, clientTransport := mcp.NewInMemoryTransports()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- srv.Run(ctx, serverTransport)
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	cs, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		cancel()
		t.Fatalf("mcp client Connect: %v", err)
	}

	t.Cleanup(func() {
		_ = cs.Close()
		cancel()
		select {
		case <-runErrCh:
		case <-time.After(5 * time.Second):
			t.Errorf("timed out waiting for MCP server Run to exit")
		}
	})

	return cs, runErrCh, cancel
}

func decodeStructured[T any](t *testing.T, res *mcp.CallToolResult) T {
	t.Helper()
	if res == nil {
		t.Fatalf("CallToolResult is nil")
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal StructuredContent: %v", err)
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal StructuredContent (%s): %v", string(raw), err)
	}
	return out
}

func firstTextContent(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if res == nil || len(res.Content) == 0 {
		t.Fatalf("CallToolResult has no content")
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected *mcp.TextContent, got %T", res.Content[0])
	}
	return tc.Text
}

func reserveFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startTestDaemon(t *testing.T, stateDir, version string) {
	t.Helper()

	port := reserveFreeLoopbackPort(t)
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)

	go func() {
		errCh <- daemon.RunServer(ctx, daemon.ServerOptions{
			StateDir:    stateDir,
			Version:     version,
			FlagPort:    port,
			FlagPortSet: true,
		})
	}()

	t.Cleanup(func() {
		cancel()
		select {
		case err := <-errCh:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("daemon RunServer returned unexpected error: %v", err)
			}
		case <-time.After(8 * time.Second):
			t.Errorf("timed out waiting for test daemon shutdown")
		}
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		probeClient := daemon.NewClient()
		if _, _, err := probeClient.Probe(context.Background(), stateDir); err == nil {
			return
		}
		select {
		case err := <-errCh:
			t.Fatalf("test daemon exited before ready: %v", err)
		default:
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("test daemon in %s did not become ready", stateDir)
}

func httpGetBody(t *testing.T, rawURL string) (int, string) {
	t.Helper()
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
		},
	}
	resp, err := client.Get(rawURL)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s: %v", rawURL, err)
	}
	return resp.StatusCode, string(body)
}

func TestZeroIOInitializeAnnotationsAndReadOnly(t *testing.T) {
	t.Parallel()

	stateDir := filepath.Join(t.TempDir(), "nonexistent-dserve-home")
	srv := New(Options{
		StateDir: stateDir,
		Version:  "4.0.0-test",
	})

	cs, _, _ := connectTestMCP(t, srv)

	// Zero-I/O initialize invariant: stateDir must not be created during initialize.
	if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stateDir %s not to exist after initialize, got err=%v", stateDir, err)
	}

	initRes := cs.InitializeResult()
	if initRes == nil {
		t.Fatalf("InitializeResult is nil")
	}
	for _, want := range []string{"nolive_url", "entry", "isolated", "stop_serve"} {
		if !strings.Contains(initRes.Instructions, want) {
			t.Errorf("Instructions missing %q: %s", want, initRes.Instructions)
		}
	}

	toolsRes, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(toolsRes.Tools) != 4 {
		t.Fatalf("got %d tools, want 4", len(toolsRes.Tools))
	}

	toolsByName := make(map[string]*mcp.Tool, len(toolsRes.Tools))
	for _, tool := range toolsRes.Tools {
		toolsByName[tool.Name] = tool
	}

	wantAnn := map[string]struct {
		readOnly   bool
		idempotent bool
	}{
		"serve":       {readOnly: false, idempotent: false},
		"list_serves": {readOnly: true, idempotent: true},
		"stop_serve":  {readOnly: false, idempotent: false},
		"reload":      {readOnly: false, idempotent: false},
	}
	for name, want := range wantAnn {
		tool, ok := toolsByName[name]
		if !ok {
			t.Fatalf("missing tool %q", name)
		}
		if tool.Annotations == nil {
			t.Fatalf("tool %q has nil Annotations", name)
		}
		if tool.Annotations.ReadOnlyHint != want.readOnly {
			t.Errorf("tool %q ReadOnlyHint = %v, want %v", name, tool.Annotations.ReadOnlyHint, want.readOnly)
		}
		if tool.Annotations.IdempotentHint != want.idempotent {
			t.Errorf("tool %q IdempotentHint = %v, want %v", name, tool.Annotations.IdempotentHint, want.idempotent)
		}
		if tool.Annotations.DestructiveHint == nil || *tool.Annotations.DestructiveHint {
			t.Errorf("tool %q DestructiveHint = %v, want non-nil false", name, tool.Annotations.DestructiveHint)
		}
		if tool.Annotations.OpenWorldHint == nil || *tool.Annotations.OpenWorldHint {
			t.Errorf("tool %q OpenWorldHint = %v, want non-nil false", name, tool.Annotations.OpenWorldHint)
		}
	}

	// Verify serve input schema omits zip completely.
	schemaMap, ok := toolsByName["serve"].InputSchema.(map[string]any)
	if !ok {
		t.Fatalf("serve InputSchema is %T, want map[string]any", toolsByName["serve"].InputSchema)
	}
	props, ok := schemaMap["properties"].(map[string]any)
	if !ok {
		t.Fatalf("serve InputSchema properties is %T, want map[string]any", schemaMap["properties"])
	}
	if _, hasZip := props["zip"]; hasZip {
		t.Fatalf("serve InputSchema must omit zip property, got %v", props)
	}
	for _, expectedProp := range []string{"path", "entry", "name", "live", "spa", "isolated", "open"} {
		if _, exists := props[expectedProp]; !exists {
			t.Errorf("serve InputSchema missing expected property %q", expectedProp)
		}
	}

	// Verify dserve://serves resource registration.
	resList, err := cs.ListResources(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListResources: %v", err)
	}
	if len(resList.Resources) != 1 || resList.Resources[0].URI != servesResourceURI || resList.Resources[0].MIMEType != "application/json" {
		t.Fatalf("unexpected resources: %+v", resList.Resources)
	}

	// Read-only list_serves without daemon returns empty mounts without creating stateDir.
	listCall, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "list_serves",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CallTool list_serves: %v", err)
	}
	if listCall.IsError {
		t.Fatalf("list_serves returned IsError: %s", firstTextContent(t, listCall))
	}
	listed := decodeStructured[daemon.ListResponse](t, listCall)
	if listed.Mounts == nil || len(listed.Mounts) != 0 {
		t.Fatalf("expected empty non-nil mounts, got %+v", listed)
	}

	// Read-only dserve://serves resource without daemon returns empty mounts JSON without spawning.
	readRes, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: servesResourceURI})
	if err != nil {
		t.Fatalf("ReadResource %s: %v", servesResourceURI, err)
	}
	if len(readRes.Contents) != 1 || readRes.Contents[0].MIMEType != "application/json" {
		t.Fatalf("unexpected ReadResource contents: %+v", readRes.Contents)
	}
	var resPayload daemon.ListResponse
	if err := json.Unmarshal([]byte(readRes.Contents[0].Text), &resPayload); err != nil {
		t.Fatalf("unmarshal resource JSON: %v", err)
	}
	if resPayload.Mounts == nil || len(resPayload.Mounts) != 0 {
		t.Fatalf("expected empty resource mounts, got %+v", resPayload)
	}

	// stop_serve and reload without daemon are forgiving no-ops without spawning.
	stopCall, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "stop_serve",
		Arguments: map[string]any{"all": true},
	})
	if err != nil {
		t.Fatalf("CallTool stop_serve: %v", err)
	}
	if stopCall.IsError {
		t.Fatalf("stop_serve without daemon returned IsError: %s", firstTextContent(t, stopCall))
	}
	stopped := decodeStructured[daemon.StopResponse](t, stopCall)
	if stopped.Stopped || len(stopped.Removed) != 0 {
		t.Fatalf("expected forgiving stopped:false, got %+v", stopped)
	}

	reloadCall, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "reload",
		Arguments: map[string]any{"all": true},
	})
	if err != nil {
		t.Fatalf("CallTool reload: %v", err)
	}
	if reloadCall.IsError {
		t.Fatalf("reload without daemon returned IsError: %s", firstTextContent(t, reloadCall))
	}
	reloaded := decodeStructured[daemon.ReloadResponse](t, reloadCall)
	if reloaded.ClientsNotified != 0 || reloaded.Matched != 0 {
		t.Fatalf("expected zero reload counts without daemon, got %+v", reloaded)
	}

	// TargetInput validation errors.
	for _, toolName := range []string{"stop_serve", "reload"} {
		for _, badArgs := range []map[string]any{
			{},
			{"target": "abc", "all": true},
		} {
			res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
				Name:      toolName,
				Arguments: badArgs,
			})
			if err != nil {
				t.Fatalf("CallTool %s(%v): %v", toolName, badArgs, err)
			}
			if !res.IsError || !strings.Contains(firstTextContent(t, res), security.CodeInvalidArgs) {
				t.Errorf("%s(%v): got IsError=%v text=%q, want [%s]", toolName, badArgs, res.IsError, firstTextContent(t, res), security.CodeInvalidArgs)
			}
		}
	}

	if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only and no-op calls must not create stateDir %s, got err=%v", stateDir, err)
	}
}

func TestServeValidationDaemonWorkflowAndOpenBrowser(t *testing.T) {
	t.Parallel()

	stateDir := filepath.Join(t.TempDir(), "state")
	startTestDaemon(t, stateDir, "4.0.0-test")

	siteDir := filepath.Join(t.TempDir(), "site")
	guideDir := filepath.Join(siteDir, "guide")
	if err := os.MkdirAll(guideDir, 0o755); err != nil {
		t.Fatalf("mkdir guide: %v", err)
	}
	fileA := filepath.Join(guideDir, "a.html")
	fileB := filepath.Join(guideDir, "b.html")
	if err := os.WriteFile(fileA, []byte("<html><body>Page A</body></html>"), 0o644); err != nil {
		t.Fatalf("write a.html: %v", err)
	}
	if err := os.WriteFile(fileB, []byte("<html><body>Page B</body></html>"), 0o644); err != nil {
		t.Fatalf("write b.html: %v", err)
	}

	suggestDir := filepath.Join(t.TempDir(), "report")
	if err := os.MkdirAll(suggestDir, 0o755); err != nil {
		t.Fatalf("mkdir report: %v", err)
	}
	if err := os.WriteFile(filepath.Join(suggestDir, "summary.html"), []byte("<html><body>Summary</body></html>"), 0o644); err != nil {
		t.Fatalf("write summary.html: %v", err)
	}

	var (
		openMu    sync.Mutex
		opened    []string
		openFail  bool
	)
	srv := New(Options{
		StateDir: stateDir,
		Version:  "4.0.0-test",
		OpenBrowser: func(u string) error {
			openMu.Lock()
			defer openMu.Unlock()
			opened = append(opened, u)
			if openFail {
				return errors.New("headless display unavailable")
			}
			return nil
		},
	})

	cs, _, _ := connectTestMCP(t, srv)
	ctx := context.Background()

	// 1. Pre-stat & absolute-path validation before touching daemon.
	invalidPaths := []string{
		"./dist",
		"dist",
		"file:///tmp/index.html",
		`\\server\share\dir`,
	}
	if runtime.GOOS == "windows" {
		invalidPaths = append(invalidPaths, `C:relative\dir`)
	}
	for _, bad := range invalidPaths {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{
			Name:      "serve",
			Arguments: map[string]any{"path": bad},
		})
		if err != nil {
			t.Fatalf("CallTool serve(%q): %v", bad, err)
		}
		text := firstTextContent(t, res)
		if !res.IsError || !strings.Contains(text, security.CodeInvalidPath) {
			t.Errorf("serve(%q): got IsError=%v text=%q, want [%s]", bad, res.IsError, text, security.CodeInvalidPath)
		}
	}

	// 2. Reject spa:true + isolated:false and single-file + entry.
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{
			name: "spa_with_isolated_false",
			args: map[string]any{"path": siteDir, "spa": true, "isolated": false},
		},
		{
			name: "file_with_entry",
			args: map[string]any{"path": fileA, "entry": "other.html"},
		},
	} {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{
			Name:      "serve",
			Arguments: tc.args,
		})
		if err != nil {
			t.Fatalf("CallTool %s: %v", tc.name, err)
		}
		if !res.IsError || !strings.Contains(firstTextContent(t, res), security.CodeInvalidArgs) {
			t.Errorf("%s: got IsError=%v text=%q, want [%s]", tc.name, res.IsError, firstTextContent(t, res), security.CodeInvalidArgs)
		}
	}

	// 3. First serve with entry#fragment and open:true.
	call1, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "serve",
		Arguments: map[string]any{
			"path":  siteDir,
			"entry": "guide/a.html#sec1",
			"open":  true,
		},
	})
	if err != nil {
		t.Fatalf("CallTool serve #1: %v", err)
	}
	if call1.IsError {
		t.Fatalf("serve #1 failed: %s", firstTextContent(t, call1))
	}
	out1 := decodeStructured[ServeOutput](t, call1)
	text1 := firstTextContent(t, call1)
	lines1 := strings.Split(text1, "\n")
	if lines1[0] != out1.URL {
		t.Errorf("line 1 of serve text = %q, want primary URL %q", lines1[0], out1.URL)
	}
	if out1.Reused || out1.Scope != string(security.ScopeDir) || out1.Lifetime != mount.LifetimeDaemon {
		t.Errorf("unexpected serve #1 metadata: %+v", out1)
	}
	if !strings.HasSuffix(out1.URL, "/guide/a.html#sec1") {
		t.Errorf("serve #1 URL = %q, want /guide/a.html#sec1 suffix", out1.URL)
	}
	if !strings.Contains(out1.NoLiveURL, "?_dserve_nolive=1#sec1") {
		t.Errorf("serve #1 NoLiveURL = %q, want ?_dserve_nolive=1 before #sec1", out1.NoLiveURL)
	}

	urlA := strings.Split(out1.URL, "#")[0]
	if status, body := httpGetBody(t, urlA); status != http.StatusOK || !strings.Contains(body, "Page A") {
		t.Fatalf("GET %s = %d %q", urlA, status, body)
	}

	openMu.Lock()
	if len(opened) != 1 || opened[0] != out1.URL {
		t.Errorf("OpenBrowser calls = %v, want [%s]", opened, out1.URL)
	}
	openFail = true
	openMu.Unlock()

	// 4. Same-dir reuse with sibling entry + fail-open OpenBrowser error.
	call2, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "serve",
		Arguments: map[string]any{
			"path":  siteDir,
			"entry": "guide/b.html",
			"open":  true,
		},
	})
	if err != nil {
		t.Fatalf("CallTool serve #2: %v", err)
	}
	if call2.IsError {
		t.Fatalf("serve #2 failed despite fail-open browser error: %s", firstTextContent(t, call2))
	}
	out2 := decodeStructured[ServeOutput](t, call2)
	if !out2.Reused || out2.MountID != out1.MountID {
		t.Errorf("expected reuse of mount %s, got %+v", out1.MountID, out2)
	}
	if !strings.HasSuffix(out2.URL, "/guide/b.html") {
		t.Errorf("serve #2 URL = %q, want /guide/b.html", out2.URL)
	}
	if !strings.Contains(out2.Hint, "headless display unavailable") {
		t.Errorf("expected fail-open browser note in hint, got %q", out2.Hint)
	}
	// Sibling entry URL from call #1 must remain valid (non-clobbering).
	if status, body := httpGetBody(t, urlA); status != http.StatusOK || !strings.Contains(body, "Page A") {
		t.Fatalf("sibling entry %s clobbered: status=%d body=%q", urlA, status, body)
	}
	if status, body := httpGetBody(t, out2.URL); status != http.StatusOK || !strings.Contains(body, "Page B") {
		t.Fatalf("GET %s = %d %q", out2.URL, status, body)
	}

	// 5. Directory without index.html surfaces suggested_entry and hint.
	callSuggest, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "serve",
		Arguments: map[string]any{"path": suggestDir},
	})
	if err != nil {
		t.Fatalf("CallTool serve suggestDir: %v", err)
	}
	if callSuggest.IsError {
		t.Fatalf("serve suggestDir failed: %s", firstTextContent(t, callSuggest))
	}
	outSuggest := decodeStructured[ServeOutput](t, callSuggest)
	if outSuggest.SuggestedEntry != "summary.html" || outSuggest.Hint == "" {
		t.Errorf("expected suggested_entry=summary.html and hint, got %+v", outSuggest)
	}
	if !strings.Contains(firstTextContent(t, callSuggest), "suggested_entry: summary.html") {
		t.Errorf("expected suggested_entry in text output, got %q", firstTextContent(t, callSuggest))
	}

	// 6. Real SSE client receives reload notification via MCP reload tool.
	sseBase := strings.TrimRight(strings.Split(out1.URL, "/guide/")[0], "/")
	sseURL := sseBase + "/__dserve_events"
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, sseURL, nil)
	if err != nil {
		t.Fatalf("build SSE request: %v", err)
	}
	sseClient := &http.Client{Transport: &http.Transport{Proxy: nil}}
	sseResp, err := sseClient.Do(sseReq)
	if err != nil {
		t.Fatalf("connect SSE %s: %v", sseURL, err)
	}
	defer sseResp.Body.Close()

	// Wait until the SSE handshake comment/line arrives so subscriber is registered.
	sseReader := bufio.NewReader(sseResp.Body)
	if _, err := sseReader.ReadString('\n'); err != nil {
		t.Fatalf("read initial SSE handshake: %v", err)
	}

	reloadCall, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "reload",
		Arguments: map[string]any{"target": out1.MountID},
	})
	if err != nil {
		t.Fatalf("CallTool reload: %v", err)
	}
	if reloadCall.IsError {
		t.Fatalf("reload failed: %s", firstTextContent(t, reloadCall))
	}
	reloaded := decodeStructured[daemon.ReloadResponse](t, reloadCall)
	if reloaded.Matched != 1 || reloaded.ClientsNotified < 1 {
		t.Errorf("reload = %+v, want matched=1 clients_notified>=1", reloaded)
	}
	sseCancel()

	// 7. Isolated mount on the same dir makes path-targeted stop_serve ambiguous.
	callIso, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "serve",
		Arguments: map[string]any{
			"path":     siteDir,
			"isolated": true,
		},
	})
	if err != nil {
		t.Fatalf("CallTool serve isolated: %v", err)
	}
	if callIso.IsError {
		t.Fatalf("serve isolated failed: %s", firstTextContent(t, callIso))
	}
	outIso := decodeStructured[ServeOutput](t, callIso)
	if !outIso.Isolated || outIso.Lifetime != mount.LifetimeSession {
		t.Errorf("expected isolated session mount, got %+v", outIso)
	}

	ambigCall, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "stop_serve",
		Arguments: map[string]any{"target": siteDir},
	})
	if err != nil {
		t.Fatalf("CallTool stop_serve ambiguous: %v", err)
	}
	if !ambigCall.IsError || !strings.Contains(firstTextContent(t, ambigCall), security.CodeAmbiguousTarget) {
		t.Errorf("ambiguous stop_serve: got IsError=%v text=%q, want [%s]", ambigCall.IsError, firstTextContent(t, ambigCall), security.CodeAmbiguousTarget)
	}

	// 8. Forgiving stop_serve on nonexistent target, then stop all without deleting files.
	absentCall, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "stop_serve",
		Arguments: map[string]any{"target": "does-not-exist"},
	})
	if err != nil {
		t.Fatalf("CallTool stop_serve absent: %v", err)
	}
	if absentCall.IsError {
		t.Fatalf("stop_serve absent should be forgiving, got error: %s", firstTextContent(t, absentCall))
	}
	absentResp := decodeStructured[daemon.StopResponse](t, absentCall)
	if absentResp.Stopped || len(absentResp.Removed) != 0 {
		t.Errorf("expected stopped:false for absent target, got %+v", absentResp)
	}

	stopAllCall, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "stop_serve",
		Arguments: map[string]any{"all": true},
	})
	if err != nil {
		t.Fatalf("CallTool stop_serve all: %v", err)
	}
	if stopAllCall.IsError {
		t.Fatalf("stop_serve all failed: %s", firstTextContent(t, stopAllCall))
	}
	stopAllResp := decodeStructured[daemon.StopResponse](t, stopAllCall)
	if !stopAllResp.Stopped || len(stopAllResp.Removed) != 3 {
		t.Errorf("expected 3 removed mounts, got %+v", stopAllResp)
	}
	if _, err := os.Stat(fileA); err != nil {
		t.Errorf("stop_serve must never delete files on disk: %v", err)
	}
}

func TestSessionRuntimeStickyFallbackAndFailClosedErrors(t *testing.T) {
	t.Parallel()

	siteDir := filepath.Join(t.TempDir(), "site")
	if err := os.MkdirAll(siteDir, 0o755); err != nil {
		t.Fatalf("mkdir site: %v", err)
	}
	if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("<html><body>Session Home</body></html>"), 0o644); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(siteDir, "second.html"), []byte("<html><body>Session Second</body></html>"), 0o644); err != nil {
		t.Fatalf("write second.html: %v", err)
	}

	// 1. Fail-closed config error must NEVER trigger SessionRuntime fallback.
	t.Run("no_fallback_on_config_invalid", func(t *testing.T) {
		t.Parallel()
		badState := filepath.Join(t.TempDir(), "bad-config")
		if err := os.MkdirAll(badState, 0o700); err != nil {
			t.Fatalf("mkdir badState: %v", err)
		}
		if err := os.WriteFile(filepath.Join(badState, "config.json"), []byte(`{"unknown_field": true}`), 0o600); err != nil {
			t.Fatalf("write config.json: %v", err)
		}

		srv := New(Options{StateDir: badState, Version: "4.0.0-test"})
		cs, _, _ := connectTestMCP(t, srv)

		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "serve",
			Arguments: map[string]any{"path": siteDir},
		})
		if err != nil {
			t.Fatalf("CallTool serve: %v", err)
		}
		if !res.IsError || !strings.Contains(firstTextContent(t, res), security.CodeConfigInvalid) {
			t.Errorf("expected [%s], got IsError=%v text=%q", security.CodeConfigInvalid, res.IsError, firstTextContent(t, res))
		}
		if srv.activeSession() != nil {
			t.Fatalf("SessionRuntime must NOT activate on %s", security.CodeConfigInvalid)
		}
	})

	// 2. Pinned-port conflict must NEVER trigger SessionRuntime fallback.
	t.Run("no_fallback_on_port_in_use", func(t *testing.T) {
		t.Parallel()
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen busy port: %v", err)
		}
		defer ln.Close()
		busyPort := ln.Addr().(*net.TCPAddr).Port

		busyState := filepath.Join(t.TempDir(), "busy-port")
		if err := os.MkdirAll(busyState, 0o700); err != nil {
			t.Fatalf("mkdir busyState: %v", err)
		}
		if err := os.WriteFile(filepath.Join(busyState, "config.json"), []byte(fmt.Sprintf(`{"port": %d}`, busyPort)), 0o600); err != nil {
			t.Fatalf("write config.json: %v", err)
		}

		srv := New(Options{StateDir: busyState, Version: "4.0.0-test"})
		cs, _, _ := connectTestMCP(t, srv)

		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
			Name:      "serve",
			Arguments: map[string]any{"path": siteDir},
		})
		if err != nil {
			t.Fatalf("CallTool serve: %v", err)
		}
		if !res.IsError || !strings.Contains(firstTextContent(t, res), security.CodePortInUse) {
			t.Errorf("expected [%s], got IsError=%v text=%q", security.CodePortInUse, res.IsError, firstTextContent(t, res))
		}
		if srv.activeSession() != nil {
			t.Fatalf("SessionRuntime must NOT activate on %s", security.CodePortInUse)
		}
	})

	// 3. Sticky SessionRuntime fallback on ErrBreakawayDenied and ErrSpawnFailed.
	for _, tc := range []struct {
		name     string
		spawnErr error
	}{
		{name: "breakaway_denied", spawnErr: daemon.ErrBreakawayDenied},
		{name: "spawn_failed", spawnErr: daemon.ErrSpawnFailed},
	} {
		t.Run("sticky_fallback_"+tc.name, func(t *testing.T) {
			t.Parallel()

			emptyState := filepath.Join(t.TempDir(), "fallback-state")
			srv := New(Options{StateDir: emptyState, Version: "4.0.0-test"})

			var ensureCalls atomic.Int32
			srv.ensureRunning = func(context.Context, daemon.EnsureOptions) (*daemon.DaemonState, *daemon.HealthResponse, string, error) {
				ensureCalls.Add(1)
				return nil, nil, "", fmt.Errorf("simulated spawn error: %w", tc.spawnErr)
			}

			ctx, cancel := context.WithCancel(context.Background())
			serverTransport, clientTransport := mcp.NewInMemoryTransports()
			runErrCh := make(chan error, 1)
			go func() {
				runErrCh <- srv.Run(ctx, serverTransport)
			}()

			client := mcp.NewClient(&mcp.Implementation{Name: "fallback-client", Version: "1.0.0"}, nil)
			cs, err := client.Connect(ctx, clientTransport, nil)
			if err != nil {
				cancel()
				t.Fatalf("Connect: %v", err)
			}

			// serve -> activates sticky SessionRuntime.
			serveCall, err := cs.CallTool(ctx, &mcp.CallToolParams{
				Name:      "serve",
				Arguments: map[string]any{"path": siteDir},
			})
			if err != nil {
				t.Fatalf("serve #1: %v", err)
			}
			if serveCall.IsError {
				t.Fatalf("serve #1 returned error: %s", firstTextContent(t, serveCall))
			}
			out1 := decodeStructured[ServeOutput](t, serveCall)
			if out1.Lifetime != mount.LifetimeSession {
				t.Errorf("lifetime = %q, want %q", out1.Lifetime, mount.LifetimeSession)
			}
			if status, body := httpGetBody(t, out1.URL); status != http.StatusOK || !strings.Contains(body, "Session Home") {
				t.Fatalf("GET %s = %d %q", out1.URL, status, body)
			}

			// Second serve routes directly to sticky SessionRuntime without calling ensureRunning again.
			serveCall2, err := cs.CallTool(ctx, &mcp.CallToolParams{
				Name:      "serve",
				Arguments: map[string]any{"path": siteDir, "entry": "second.html"},
			})
			if err != nil {
				t.Fatalf("serve #2: %v", err)
			}
			if serveCall2.IsError {
				t.Fatalf("serve #2 returned error: %s", firstTextContent(t, serveCall2))
			}
			out2 := decodeStructured[ServeOutput](t, serveCall2)
			if !out2.Reused || out2.MountID != out1.MountID {
				t.Errorf("expected sticky session reuse, got %+v", out2)
			}
			if got := ensureCalls.Load(); got != 1 {
				t.Errorf("ensureRunning called %d times, want 1 (sticky session must bypass daemon probe)", got)
			}

			// list_serves routes to sticky SessionRuntime.
			listCall, err := cs.CallTool(ctx, &mcp.CallToolParams{
				Name:      "list_serves",
				Arguments: map[string]any{},
			})
			if err != nil {
				t.Fatalf("list_serves: %v", err)
			}
			listed := decodeStructured[daemon.ListResponse](t, listCall)
			if listed.Lifetime != mount.LifetimeSession || len(listed.Mounts) != 1 || listed.Mounts[0].ID != out1.MountID {
				t.Fatalf("unexpected sticky list_serves response: %+v", listed)
			}

			// dserve://serves resource routes to sticky SessionRuntime.
			resRead, err := cs.ReadResource(ctx, &mcp.ReadResourceParams{URI: servesResourceURI})
			if err != nil {
				t.Fatalf("ReadResource: %v", err)
			}
			var resListed daemon.ListResponse
			if err := json.Unmarshal([]byte(resRead.Contents[0].Text), &resListed); err != nil {
				t.Fatalf("unmarshal resource: %v", err)
			}
			if len(resListed.Mounts) != 1 || resListed.Mounts[0].ID != out1.MountID {
				t.Fatalf("unexpected sticky resource mounts: %+v", resListed)
			}

			// reload routes to sticky SessionRuntime.
			reloadCall, err := cs.CallTool(ctx, &mcp.CallToolParams{
				Name:      "reload",
				Arguments: map[string]any{"target": out1.MountID},
			})
			if err != nil {
				t.Fatalf("reload: %v", err)
			}
			reloaded := decodeStructured[daemon.ReloadResponse](t, reloadCall)
			if reloaded.Matched != 1 {
				t.Errorf("sticky reload matched = %d, want 1", reloaded.Matched)
			}

			// stop_serve routes to sticky SessionRuntime.
			stopCall, err := cs.CallTool(ctx, &mcp.CallToolParams{
				Name:      "stop_serve",
				Arguments: map[string]any{"target": out1.MountID},
			})
			if err != nil {
				t.Fatalf("stop_serve: %v", err)
			}
			stopped := decodeStructured[daemon.StopResponse](t, stopCall)
			if !stopped.Stopped || len(stopped.Removed) != 1 {
				t.Errorf("sticky stop_serve = %+v, want stopped:true with 1 removed", stopped)
			}

			// Verify SessionRuntime never wrote daemon.json, mounts.json, or daemon.lock.
			for _, forbidden := range []string{"daemon.json", "mounts.json", "daemon.lock"} {
				if _, err := os.Stat(filepath.Join(emptyState, forbidden)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("SessionRuntime created forbidden state file %s (err=%v)", forbidden, err)
				}
			}

			// Closing the client transport must cleanly exit Run and shut down the session listener.
			sessionURL := out1.URL
			if err := cs.Close(); err != nil {
				t.Fatalf("close client session: %v", err)
			}
			select {
			case err := <-runErrCh:
				if err != nil && !errors.Is(err, context.Canceled) {
					t.Fatalf("srv.Run returned error on transport close: %v", err)
				}
			case <-time.After(5 * time.Second):
				cancel()
				t.Fatalf("timed out waiting for srv.Run after transport close")
			}
			cancel()

			probeHTTP := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil}}
			if resp, err := probeHTTP.Get(sessionURL); err == nil {
				_ = resp.Body.Close()
				t.Fatalf("expected session listener %s to be closed after MCP transport EOF", sessionURL)
			}
		})
	}
}

func TestStopServeAndReloadRejectPreStatTargetsWithoutBlocking(t *testing.T) {
	t.Parallel()

	stateDir := filepath.Join(t.TempDir(), "state")
	startTestDaemon(t, stateDir, "4.0.0-test")

	siteDir := filepath.Join(t.TempDir(), "site")
	if err := os.MkdirAll(siteDir, 0o755); err != nil {
		t.Fatalf("mkdir site: %v", err)
	}
	if err := os.WriteFile(filepath.Join(siteDir, "index.html"), []byte("<html><body>OK</body></html>"), 0o644); err != nil {
		t.Fatalf("write index.html: %v", err)
	}

	srv := New(Options{StateDir: stateDir, Version: "4.0.0-test"})
	cs, _, _ := connectTestMCP(t, srv)

	serveCall, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "serve",
		Arguments: map[string]any{"path": siteDir},
	})
	if err != nil {
		t.Fatalf("CallTool serve: %v", err)
	}
	if serveCall.IsError {
		t.Fatalf("serve failed: %s", firstTextContent(t, serveCall))
	}
	served := decodeStructured[ServeOutput](t, serveCall)

	unsafeTargets := []string{
		`\\192.0.2.1\share\dir`,
		`//192.0.2.1/share/dir`,
		`\\?\UNC\192.0.2.1\share`,
		`\\.\pipe\dserve`,
	}
	if runtime.GOOS == "windows" {
		unsafeTargets = append(unsafeTargets, `\\?\`+siteDir)
	}

	start := time.Now()
	for _, target := range unsafeTargets {
		callCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)

		stopCall, err := cs.CallTool(callCtx, &mcp.CallToolParams{
			Name:      "stop_serve",
			Arguments: map[string]any{"target": target},
		})
		if err != nil {
			cancel()
			t.Fatalf("CallTool stop_serve(%q): %v", target, err)
		}
		if stopCall.IsError {
			cancel()
			t.Fatalf("stop_serve(%q) returned unexpected error: %s", target, firstTextContent(t, stopCall))
		}
		stopped := decodeStructured[daemon.StopResponse](t, stopCall)
		if stopped.Stopped || len(stopped.Removed) != 0 {
			cancel()
			t.Fatalf("stop_serve(%q) = %+v, want stopped:false with no removed mounts", target, stopped)
		}

		reloadCall, err := cs.CallTool(callCtx, &mcp.CallToolParams{
			Name:      "reload",
			Arguments: map[string]any{"target": target},
		})
		cancel()
		if err != nil {
			t.Fatalf("CallTool reload(%q): %v", target, err)
		}
		if !reloadCall.IsError || !strings.Contains(firstTextContent(t, reloadCall), security.CodeNotFound) {
			t.Fatalf("reload(%q): got IsError=%v text=%q, want [%s]", target, reloadCall.IsError, firstTextContent(t, reloadCall), security.CodeNotFound)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("unsafe MCP stop_serve/reload targets took %v, expected immediate pre-stat rejection without SMB/device stalls", elapsed)
	}

	// Verify active mount remained intact.
	listCall, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "list_serves",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CallTool list_serves: %v", err)
	}
	listed := decodeStructured[daemon.ListResponse](t, listCall)
	if len(listed.Mounts) != 1 || listed.Mounts[0].ID != served.MountID {
		t.Fatalf("expected active mount %q to remain intact, got %+v", served.MountID, listed.Mounts)
	}
}
