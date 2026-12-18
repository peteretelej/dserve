# How dserve works

A background server (daemon) keeps previews available after a terminal command or agent turn ends. A *mount* is one file or directory registered for preview.

## How does a preview start?

```text
Terminal: dserve up ─┐
                     ├─> control port ─> register or reuse a mount
Agent: MCP serve ────┘                            │
                                                  ▼
Browser ───────────────> preview port ───> look up the mount ─> read files
```

The [command line](../internal/cli/commands.go) and [Model Context Protocol (MCP) server](../internal/mcpserver/server.go) find or start the daemon on a serve request. Listing, stopping and reloading previews never start it.

Without a subcommand, [foreground mode](../internal/cli/legacy.go) serves one directory directly. It supports network sharing, uploads and basic authentication independently of the daemon.

## Why can two links share one preview?

The [registry](../internal/mount/registry.go) derives a mount ID from the resolved path, isolation mode and a secret held by the server. A name is an alias. Reusing a mount preserves settings such as live reload unless explicitly changed.

The opening page (`entry`) belongs to the link. Requesting `summary.html` and `details.html` from the same folder gives two links, one listing and one mount to remove.

Shared mounts use `/m/<mount_id>/` on one browser origin and share browser storage. An isolated mount gets a separate loopback port with its root at `/`. Single-page app mode adds a fallback to `index.html` for client-side routes. Missing known assets still return 404.

## What can a browser access?

- [Control requests](../internal/daemon/control.go) use a separate loopback port, exact host and bearer token. The listener rejects browser-originated headers and limits JSON request sizes. Control clients bypass HTTP proxies.
- [Registration](../internal/security/policy.go) checks path syntax, resolves symlinks and blocks sensitive locations. Configured roots can further restrict access.
- [File reads](../internal/security/policyfs.go) verify the directory handle, enforce path restrictions and block symlink traversal. Foreground mode retains directory confinement and default hidden-file filtering but skips the daemon's registration and host checks.

The [router](../internal/mount/router.go) checks the host and handles event streams and ZIP downloads separately. Other requests pass through compression, live reload and optional client-side routing to the [renderer](../internal/render/static.go).

With live reload enabled, dserve injects a script into eligible HTML responses. The first event subscriber starts a [file watcher](../internal/watch/hub.go) for that mount. It sends refreshes over server-sent events and stops 15 seconds after the last subscriber disconnects.

## What survives a restart?

The daemon locks `daemon.lock` in its [state directory](reference/config.md). Keep `daemon.json` private. It contains the control address and token.

| Preview | Lifetime |
|---|---|
| Shared | The daemon saves registrations to `mounts.json` and rechecks them at startup. The port may change. |
| Isolated | The dedicated listener ends with the server process. |
| Hosted inside MCP | All previews expire when the MCP process exits. |

The daemon serializes shared changes, rolls back failed saves and sets aside corrupt registration files.

If detached startup fails, MCP can run a [temporary HTTP server](../internal/daemon/session.go) in memory on a local port. Invalid configuration, denied paths and pinned-port conflicts still fail.

## Development

Build from the repository root with Go 1.27 or newer.

```bash
# Build and run the continuous integration checks
go build .
go vet ./...
go test -race ./...
```
