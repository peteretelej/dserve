---
name: dserve
description: >
  Serve local directories, generated HTML reports, Markdown docs, or SPAs over
  HTTP using the dserve MCP server or v4 CLI. Use when opening or sharing local
  files over localhost instead of file:// URLs.
---

# dserve

Serve local directories and files over HTTP through the persistent `dserve` daemon so browsers, Markdown previews, and headless checks get real HTTP semantics without ad-hoc servers.

## Tool Selection & Fallback Safety

1. **Prefer MCP tools** (`serve`, `list_serves`, `stop_serve`, `reload`) and the read-only `dserve://serves` resource whenever the `dserve` MCP server is connected.
   - Pass an **absolute filesystem path** to MCP `serve` (for example `/path/to/dir` or `D:\path\to\dir`). Relative paths and `file://` URIs are rejected with `[INVALID_PATH]`.
2. **CLI fallback gate:** Before running `dserve up` from a shell, ALWAYS run `dserve -help` first and confirm v4 subcommands (`up`, `ls`, `down`) appear in the help output. Legacy v3 binaries ignore positional arguments and serve `./` on `0.0.0.0:9011`.
   - Use `dserve up <path> --json` for structured metadata or `dserve up <path> -q` for the primary URL only.
3. **Graceful fallback:** If `dserve` is not installed, is a legacy v3 binary, or refuses a path under security policy (`[POLICY_DENIED]`), fall back silently to a `file://` URL. Never widen the mounted directory to bypass policy and never spawn `python -m http.server` or other temporary servers.

## Choosing Mount Scope & Origin

- **Single file vs. directory + `entry`:**
  - Passing a file path mounts strictly that single file (`scope: "file"`). Use this only for self-contained single-file artifacts.
  - For multi-file HTML packets referencing sibling files, stylesheets, scripts, or images, pass the parent directory as `path` and the target HTML file's relative path as `entry` (for example `guide/index.html`).
- **Origin isolation:**
  - Set `isolated: true` for untrusted third-party HTML/JS or content that requires its own dedicated `127.0.0.1:<port>` origin.
  - Set `spa: true` for single-page applications with client-side routing or root-relative `/assets/` paths (`spa: true` automatically implies `isolated: true`).

## Headless Verification

- Pass `nolive_url` (or append `?_dserve_nolive=1`) to Playwright or other headless browser checks that wait on `networkidle`. This disables the live-reload SSE stream for that request without disabling live reload on the mount.
- Call `reload` with a mount target (or `all: true`) to push an immediate browser refresh after writing updated files.

## Generated HTML Conventions

- Shared mounts share the `http://localhost:9012` origin under `/m/<mount_id>/`. Namespace `localStorage` keys per document as `<skill>:<artifact-id>` instead of bare keys like `"theme"`, and avoid writing raw `/m/<mount_id>/` paths into shared-origin `localStorage`.
- Wrap `localStorage` and `navigator.clipboard` calls in `try { ... } catch {}` so pages degrade cleanly if a user opens them directly over `file://`.

## Lifecycle Etiquette

- Never call `stop_serve` on a mount returned with `reused: true`.
- Never call `stop_serve` on a URL that has already been given to the user; shared mounts are meant to stay reachable across turns.
- Do not pass `all: true` to `stop_serve` unless the user explicitly asks to stop every active serve.
- `list_serves`, `dserve://serves`, `stop_serve`, and `reload` never spawn a daemon when none is running.
