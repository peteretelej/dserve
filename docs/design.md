# dserve Design Document

This document covers the technical design and implementation details of dserve v4.

## Architecture

dserve is a single-binary HTTP file server, persistent multi-mount daemon, and stdio MCP server written in Go 1.27. A thin `main.go` delegates to `internal/cli`, which dispatches v4 subcommands (`up`, `ls`, `down`, `reload`, `daemon`, `mcp`, `version`) before legacy v3 flag normalization (`dserve [flags]` on port `9011`).

### HTTP Request Middleware Chain

Shared daemon mounts (`/m/<mount_id>/`) and isolated session mounts (`127.0.0.1:<ephemeral>`) route through the full hardened security and rendering stack:

```
Request -> Host/Headers -> Gzip -> Live Inject -> SPA -> policyFS/Renderers -> Response
```

Legacy foreground mode (`dserve [flags]` on `:9011`, optional `-local` and `-basicauth`) shares the same `Gzip -> Live Inject -> SPA -> policyFS/Renderers` content chain and Stage 2 `os.OpenRoot` confinement (blocking dotfiles and secret filenames at all depths unless `-dotfiles` is passed), while omitting the loopback-only `Host` gate, daemon data-plane headers, and Stage 0/1 mount denylist to preserve v3 LAN foreground ergonomics.

- **Host/Headers (v4 daemon/isolated/session data plane):** Loopback `Host` header validation (`localhost`, `127.0.0.1`, `[::1]`, plus configured `allowed_hosts`) prevents DNS rebinding. Sets `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, and `Cache-Control: no-store`.
- **Auth (legacy):** Constant-time HTTP Basic Authentication (`-basicauth`) in legacy foreground mode.
- **Gzip:** Streaming gzip compression for text/JSON/SVG/JS responses (skipping SSE streams, range requests, and already-compressed formats).
- **Live Inject:** Bounded HTML live-reload script injection (`Content-Type: text/html`, skipping `?_dserve_nolive=1`, non-GET requests, and range requests).
- **SPA:** Client-side routing fallback for missing extensionless routes while returning real `404` responses for missing static assets (`.js`, `.css`, `.png`, etc.).
- **policyFS/Renderers:** Symlink-safe per-request `os.OpenRoot` filesystem layer backing static files, Goldmark Markdown rendering, embedded Web UI, and ZIP downloads (legacy uploads write through `os.OpenRoot` with filename sanitization and CSRF checks).

### Package Layout

| Path | Responsibility |
|------|----------------|
| `main.go` | Thin binary entry point (`version` injected via GoReleaser `ldflags`) |
| `web/` | Embedded static UI assets (`ui.html`, `markdown.css`) via `//go:embed` |
| `internal/security/` | Three-stage path policy, `os.OpenRoot` `policyFS`, `StateDir`/ACL enforcement, `CodedError`, `Host`/header/CSRF/BasicAuth middleware |
| `internal/tlsutil/` | Self-signed and custom TLS certificate management under `~/.dserve/certs/` (with legacy cert migration) |
| `internal/watch/` | Lazy `fsnotify` `WatchHub` (starts watching on first SSE subscriber, unsubscribes/tears down when idle), mount-scoped SSE without wildcard CORS, and bounded HTML live-reload middleware |
| `internal/render/` | Goldmark server-side Markdown renderer, hardened Web UI, SPA fallback, MIME/gzip, ZIP streaming (backed by `policyFS`), and legacy upload handler (backed by `os.OpenRoot`) |
| `internal/mount/` | 100-mount LRU (by last serve/registration time) shared mount registry, deterministic 128-bit HMAC mount IDs, dual-stack `9012..9029` (plus ephemeral fallback) listener binding, session-only isolated `127.0.0.1:0` listeners, and mount routing |
| `internal/daemon/` | Atomic state persistence (`daemon.json`, `mounts.json` with quarantine and policy re-validation), strict fail-closed `config.json` loader, secret-scrubbing 5MB rotating `daemon.log`, OS file locking (`Flock`/`LockFileEx`), authenticated loopback control plane, detached cross-OS auto-spawn, and in-process `SessionRuntime` fallback |
| `internal/cli/` | Subcommand dispatch (`up`, `ls`/`list`, `down`/`stop`, `reload`, `daemon`, `mcp`, `version`), exit codes `0..5`, `--json`/`-q`/`--open`, and legacy v3 foreground CLI compatibility (with stricter all-depth dotfile/secret hiding by default unless `-dotfiles` is set) |
| `internal/mcpserver/` | Official `go-sdk` stdio MCP server (`serve`, `list_serves`, `stop_serve`, `reload`, `dserve://serves`), zero-I/O `initialize`, and session-sticky `SessionRuntime` fallback |

## State Layout (`~/.dserve/`)

Default state directory is `~/.dserve` (overridable via `DSERVE_HOME`), created with owner-only permissions (`0700` on Unix, owner-only DACL on Windows):

| File / Directory | Purpose |
|------------------|---------|
| `config.json` | Optional human-edited daemon configuration (strictly parsed fail-closed) |
| `daemon.json` | Active daemon runtime metadata (`pid`, `instance_id`, `version`, `control_addr`, `data_url`, `token`) |
| `mounts.json` | Persisted shared mounts (`<= 100` LRU) plus HMAC salt; corrupt files are quarantined and mounts are re-validated against current path policy on startup |
| `daemon.lock` | Cross-process OS advisory/mandatory lock (`flock` on Unix, `LockFileEx` on Windows) enforcing single daemon instance |
| `daemon.log` | Structured 5MB rotating audit log with bearer-token and secret scrubbing |
| `certs/` | Auto-generated self-signed TLS certificates (`cert.pem`, `key.pem`) |

In-process `SessionRuntime` fallback (used by `dserve mcp` when detached spawn is blocked by an OS sandbox or Windows Job Object) binds an ephemeral `127.0.0.1:0` listener, reads `config.json` read-only, and never writes `daemon.json`, `mounts.json`, or `daemon.lock`.

## Control-Plane IPC

The daemon serves a private loopback control plane on `127.0.0.1:0` protected by four gates:

1. Exact loopback `Host` header match (`127.0.0.1:<port>`).
2. Rejection of browser-originated headers (`Origin`, `Referer`, `Sec-Fetch-*`).
3. Constant-time `Authorization: Bearer <token>` verification against the owner-only `daemon.json` token.
4. Strict `Content-Type: application/json` and 64 KiB body limit on mutations (`POST`/`DELETE`), plus a 32 in-flight request concurrency cap enforced after authentication.

Control clients construct `http.Transport{Proxy: nil}` so `HTTP_PROXY`/`HTTPS_PROXY` can never intercept loopback bearer tokens.

### Control Endpoints

| Endpoint | Purpose |
|----------|---------|
| `GET /_control/health` | Daemon liveness, `instance_id`, `version`, `data_url`, and active mount count |
| `GET /_control/mounts` | Snapshot of active mounts (`daemon` and `session` lifetimes) |
| `POST /_control/mounts` | Create or reuse a shared or isolated mount |
| `DELETE /_control/mounts` | Unregister a target mount or all mounts |
| `POST /_control/reload` | Push an SSE reload event to matching mount(s) |
| `POST /_control/shutdown` | Graceful daemon shutdown (supports `only_if_idle` for safe version upgrades) |

## Three-Stage Path Security

Every v4 daemon, MCP, or isolated mount passes three fail-closed validation stages before any handler exposes it:

1. **Stage 0 (Pre-stat syntactic validation):** Rejects empty paths, NUL bytes, `file://` URIs, UNC/Win32 device prefixes (`\\server\share`, `\\?\`, `\\.\`), NTFS alternate data streams (`:`), and Windows reserved device names (`CON`, `NUL`, `COM1`, `LPT1`, etc.) before touching the filesystem.
2. **Stage 1 (Canonicalization & policy check):** Resolves symlinks (`filepath.EvalSymlinks`), enforces the built-in denylist (filesystem roots, home directory root and its ancestors, `~/.dserve` and `DSERVE_HOME` and their enclosing ancestors, OS sensitive directories, and secret paths such as `.git`, `.ssh`, `.aws`, `.kube`, `.gnupg`, browser credential stores, and agent credential dirs), and when `allow_roots` is configured, additionally restricts serving strictly to those canonical roots (additive narrowing, never overriding the denylist).
3. **Stage 2 (Per-request containment via `os.OpenRoot` + no-follow opens):** Every HTTP read verifies the opened root handle against the canonical mount directory, opens validated segments without following symlinks, and enforces both hidden/secret-filename rules and Stage 1 protected-path exclusions on full canonical paths (preventing parent-directory bypasses, symlink escapes, and TOCTOU swaps).

## Feature Details

### Markdown Rendering

`.md` and `.markdown` files are rendered server-side via `github.com/yuin/goldmark` with GitHub Flavored Markdown extensions and embedded `web/markdown.css`. Appending `?raw=1` (or sending `Accept: text/markdown` without `text/html`) returns the raw Markdown source with `text/markdown; charset=utf-8`.

### Lazy Watch Hub & Mount-Scoped SSE

- `internal/watch.WatchHub` attaches `fsnotify` watchers lazily only while at least one browser holds an open SSE stream on `/m/<mount_id>/__dserve_events` (or `/__dserve_events` on isolated mounts; `/__livereload` in legacy mode).
- Events are debounced (`100ms`) and broadcast without wildcard CORS (`Access-Control-Allow-Origin` is omitted).
- Injected reload scripts reconnect with exponential backoff and issue a lightweight `HEAD` check inside `es.onerror` before reconnecting (stopping retries on `404`/`410`).
- Passing `?_dserve_nolive=1` (built into every mount's `nolive_url`) disables script injection for deterministic headless checks.
- Ignored directories during recursive watches: `.git`, `node_modules`, `vendor`, and dotfiles.

### Web UI, SPA, Compression, ZIP & Uploads

- **Web UI (`web/ui.html`):** Embedded directory listing with sortable columns, search filtering, dark/light theme, media preview, and `Accept: application/json` API.
- **SPA Mode (`--spa` / `-spa`):** Serves fallback HTML for missing routes while preserving `404` for missing files with extensions. In daemon/MCP mode, `spa: true` automatically implies `isolated: true` so root-relative `/assets/` paths resolve on their own `127.0.0.1:<port>` origin.
- **Compression:** Gzip for text/JSON/JS/CSS/SVG; skips SSE, range requests, and already-compressed formats.
- **ZIP Download (`--zip` / `-zip`):** Streams directory archives directly without temp files, excluding dotfiles and confined via `policyFS` (CLI/legacy only; intentionally omitted from MCP `serve`).
- **Uploads (`-upload`, legacy foreground mode):** Multipart `POST /__upload` with filename sanitization, size cap (`-max-size`, default `100MB`), and unique target naming.

## Dependencies

dserve keeps strictly three direct third-party dependencies:

| Package | Purpose |
|---------|---------|
| `github.com/fsnotify/fsnotify` | Cross-platform filesystem watching for lazy live reload |
| `github.com/yuin/goldmark` | Server-side CommonMark/GFM Markdown rendering |
| `github.com/modelcontextprotocol/go-sdk` | Official MCP Go SDK for `dserve mcp` stdio transport and schemas |

All other functionality uses the Go 1.27 standard library.

## Building & Testing

```bash
# Development build
CGO_ENABLED=0 go build -o dserve .

# Static analysis and race-tested suite
go vet ./...
go test -v -race ./...

# Release (via GoReleaser with -X main.version={{.Version}})
goreleaser release
```
