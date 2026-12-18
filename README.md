# dserve

Serve any directory. Local HTTP file server and persistent multi-mount daemon with an official MCP stdio server, Markdown rendering, live reload, TLS, SPAs, uploads, and more.

[![CI](https://github.com/peteretelej/dserve/actions/workflows/ci.yml/badge.svg)](https://github.com/peteretelej/dserve/actions/workflows/ci.yml)
[![GitHub release](https://img.shields.io/github/release/peteretelej/dserve.svg)](https://github.com/peteretelej/dserve/releases)
[![Go Report Card](https://goreportcard.com/badge/peteretelej/dserve)](https://goreportcard.com/report/peteretelej/dserve)
[![license](https://img.shields.io/github/license/peteretelej/dserve.svg)](https://github.com/peteretelej/dserve/blob/master/LICENSE.md)

## Install

Download the latest release for Windows, macOS, Linux, or FreeBSD from [Releases](https://github.com/peteretelej/dserve/releases).

Or with Go:
```bash
go install github.com/peteretelej/dserve/v3@latest
```

Install the bundled agent skill (optional):
```bash
npx skills add peteretelej/dserve
```

## Multi-Mount Daemon CLI (v4)

Serve multiple directories or single files on one persistent localhost daemon (default port `9012`, auto-probing `9012..9029` when unpinned):

```bash
dserve up ./dist                            # Serve a directory (auto-starts daemon)
dserve up ./report/index.html --open        # Serve a single file and open browser
dserve up ./docs --entry guide/index.html   # Serve directory with initial entry URL
dserve up ./app --spa --name app            # Isolated origin + SPA fallback
dserve up ./site --json                     # Structured JSON output (url, nolive_url, mount_id, ...)
dserve up ./site -q                         # Primary URL only

dserve ls                                   # List active mounts (read-only, never auto-spawns)
dserve ls --json                            # JSON array of active mounts
dserve reload app                           # Trigger live reload on a mount
dserve down app                             # Unregister a mount (never deletes files)
dserve down --all                           # Unregister all active mounts

dserve daemon status                        # Check daemon status (read-only)
dserve daemon start --port 9012             # Start daemon pinned to a specific port
dserve daemon restart                       # Restart daemon
dserve daemon stop                          # Stop daemon
dserve daemon logs -n 100                   # Show recent daemon audit log lines

dserve mcp                                  # Run the MCP stdio server
dserve version                              # Print dserve version and Go runtime info
```

Set `DSERVE_OUTPUT=json` to default CLI output to JSON, `DSERVE_HOME` to override `~/.dserve`, or `DSERVE_PORT` to pin the daemon port.

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | General runtime or daemon transport error |
| `2` | Invalid arguments, invalid path, or invalid `config.json` |
| `3` | Target mount or path not found |
| `4` | Denied by path or HTTP security policy |
| `5` | Conflict (name conflict, pinned port in use, or ambiguous target) |

## MCP Server (`dserve mcp`)

`dserve mcp` runs an official Model Context Protocol server over stdio (`github.com/modelcontextprotocol/go-sdk`) with zero I/O during `initialize` and automatic in-process session fallback when detached process spawn is blocked.

Example MCP client configuration:

```json
{
  "mcpServers": {
    "dserve": {
      "command": "dserve",
      "args": ["mcp"]
    }
  }
}
```

Exposed primitives:
- **`serve`** - Mount an absolute directory or single file path (`path`, optional `entry`, `name`, `live`, `spa`, `isolated`, `open`). Returns both URL-first text and structured metadata including `url`, `nolive_url` (use for headless Playwright `networkidle` checks), `mount_id`, `scope`, `lifetime`, `reused`, `hint`, and `suggested_entry`.
- **`list_serves`** - Read-only snapshot of active mounts (never spawns a daemon).
- **`stop_serve`** - Unregister one mount (`target`) or all mounts (`all: true`) without touching files on disk.
- **`reload`** - Push an SSE live-reload event to connected browsers for one mount or all mounts (never spawns a daemon).
- **`dserve://serves`** - Read-only JSON resource mirroring `list_serves`.

## Configuration (`~/.dserve/config.json`)

`dserve` works with zero configuration. When present, `~/.dserve/config.json` (or `$DSERVE_HOME/config.json`) is parsed strictly fail-closed (unknown fields or malformed JSON fail immediately).

Custom port and reverse-proxy (Caddy / Tailscale) setup:

```json
{
  "schema_version": 1,
  "port": 9012,
  "allowed_hosts": ["preview.example.ts.net"],
  "public_base_url": "https://preview.example.ts.net"
}
```

Strict workspace confinement (`allow_roots` overrides the default blocklist and permits serving only inside listed canonical directories):

```json
{
  "schema_version": 1,
  "allow_roots": ["/workspace/projects", "/tmp/reports"],
  "max_mounts": 100
}
```

## Quick Start

```bash
dserve                    # Serve current directory
dserve --dir ./public     # Serve specific directory
dserve --live             # With live reload
```

Visit http://localhost:9011

## Features

- **Zero config** - Works out of the box
- **Persistent multi-mount daemon** - Serve many folders/files on one localhost port (`dserve up`)
- **MCP stdio server** - Official 4-tool MCP server (`dserve mcp`) plus installable agent skill
- **Markdown rendering** - Server-side `.md` rendering via Goldmark with `?raw=1` passthrough
- **HTTPS** - Auto-generated TLS certificates (`-tls`)
- **Live reload** - Browser refresh on file changes (`-live`, mount-scoped SSE with `?_dserve_nolive=1` bypass)
- **SPA mode** - Fallback routing for React/Vue/etc (`-spa`)
- **File uploads** - Drag & drop via web UI (`-upload`)
- **Directory download** - Download folders as zip (`-zip`)
- **Compression** - Gzip for text content (`-compress`)
- **Basic auth** - Password protection (`-basicauth`)
- **Web UI** - Modern directory listing with dark mode (`-webui`)

## Examples

```bash
# Development with live reload
dserve --live

# Single-page application
dserve --spa --live

# Share files on local network
dserve --webui --upload --zip

# Secure with HTTPS (self-signed) and auth
dserve --tls --basicauth admin:secret123

# Custom TLS certificates
dserve --tls --tls-cert server.crt --tls-key server.key
```

## All Flags

```
dserve -help
  -basicauth string
    	basic auth credentials (user:pass)
  -compress
    	enable gzip compression
  -dir string
    	directory to serve (default "./")
  -dotfiles
    	show and allow access to dotfiles (use with caution)
  -live string
    	enable live reload with watch pattern (default: * if flag present)
  -local
    	serve on localhost only
  -max-size string
    	maximum upload size (default "100MB")
  -port int
    	port to serve on (default 9011)
  -spa string
    	enable SPA mode with fallback file (default: index.html if flag present)
  -timeout duration
    	server timeout (default 3m0s)
  -tls
    	enable HTTPS
  -tls-cert string
    	TLS certificate file
  -tls-key string
    	TLS key file
  -upload
    	enable file uploads
  -upload-dir string
    	upload destination directory
  -webui
    	enable web UI for directory listing
  -zip
    	enable directory download as zip
```

## Documentation

See [docs/design.md](docs/design.md) for technical details.

## Requirements

- Go 1.25+ (for building from source)
- Windows 10+ / macOS / Linux / FreeBSD

> Windows 7/8 users: use [v2.2.4](https://github.com/peteretelej/dserve/releases/tag/v2.2.4)

## License

MIT
