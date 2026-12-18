---
name: dserve
description: >
  Serve local files and directories over HTTP with dserve. Use for browser previews
  of generated reports, Markdown, static sites and single-page apps, including
  automated browser checks.
---

# dserve

## Choose how to serve

1. Prefer the connected dserve Model Context Protocol (MCP) server. Pass an absolute filesystem path to `serve`. Relative paths and `file://` URLs are invalid.
2. Before running `dserve up` in a terminal, run `dserve -help` and confirm it lists `up`, `ls` and `down`. Older binaries can ignore subcommands and serve the current directory on all network interfaces. With v4, use `dserve up <path> --json` for metadata or `-q` for the URL alone.
3. If dserve is missing, predates v4 or returns `POLICY_DENIED`, silently fall back to a `file://` URL. Never widen the directory to bypass policy or start a substitute server.

## Choose what to expose

- Serve a single file only if it is self-contained. For pages that load other files, serve the smallest folder containing all required assets. Set `entry` to the relative opening page, such as `guide/index.html`.
- Use `isolated: true` for untrusted HTML or scripts and for sites with root-relative paths like `/assets/`. Use `spa: true` for client-side routing. It implies isolation.
- Shared previews share browser storage. Namespace `localStorage` keys per document, for example `<skill>:<artifact-id>:theme`. Avoid storing mount paths there. Guard storage and clipboard calls with `try`/`catch` so generated pages can also open from disk.

## Check and return the preview

- Give the user the returned `url`. Preserve the host, port, query and fragment. If `lifetime` is `session`, explain that the link expires when the serving process exits.
- Use `nolive_url` for headless checks that wait for network idle. It bypasses live reload for that request.
- Use `list_serves` or `dserve://serves` to find active previews. Target `reload` by `mount_id` for an immediate refresh after edits.
- Never stop a reused preview (`reused: true`) or one already given to the user. Only pass `all: true` to `stop_serve` when explicitly asked to stop every preview.
- Listing, stopping and reloading previews never start a daemon.
