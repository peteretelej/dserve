# dserve

**Serve files and directories over HTTP with one command.**

[![CI](https://github.com/peteretelej/dserve/actions/workflows/ci.yml/badge.svg)](https://github.com/peteretelej/dserve/actions/workflows/ci.yml) [![GitHub release](https://img.shields.io/github/v/release/peteretelej/dserve)](https://github.com/peteretelej/dserve/releases) [![License](https://img.shields.io/github/license/peteretelej/dserve)](LICENSE)

Browse a directory, preview a website, or share files on your local network without any configuration.

Your AI agent can serve an interactive report or prototype and verify it with browser tools. The preview updates live as you work together.

## Quick Start

[Download dserve](https://github.com/peteretelej/dserve/releases) for Windows, macOS, Linux, or FreeBSD. You can also install it with Go 1.27 or newer.

```bash
# Install dserve v4
go install github.com/peteretelej/dserve/v4@latest
```

### Serve the current directory

```bash
# Listen on all network interfaces
dserve
```

Open [localhost:9011](http://localhost:9011). Other devices on your network may also reach this directory. Use `-local` to restrict access to your computer. Press Ctrl+C to stop.

### Serve multiple projects

Each preview gets its own link on a background server that listens only on this computer. If you already have dserve installed, [check for v4 commands](docs/troubleshooting.md#the-wrong-folder-opens) first.

```bash
# Open a site, browse documentation, and serve a standalone report
dserve up ./website --open
dserve up ./docs
dserve up ./report.html
```

```bash
# List previews and stop just the website
dserve ls
dserve down ./website
```

### Use with AI agents

```bash
# Add the dserve skill to your agent
npx skills add peteretelej/dserve
```

> Build an interactive dashboard from these test results. Serve it with dserve, verify it in the browser, and give me the link.

Keep the tab open while you request changes. Your agent can use the command line or the [built-in Model Context Protocol (MCP) server](docs/ai-agents.md).

## Why dserve?

You can open a self-contained HTML file directly. A dashboard that fetches `results.json` or imports JavaScript modules can fail when opened from disk. Serving the folder over HTTP lets the browser load those files together.

You and your agent can reuse the same server across projects without choosing a port or keeping a terminal open for each one.

## Documentation

[Terminal guide](docs/cli.md) · [AI agents](docs/ai-agents.md) · [Configuration](docs/reference/config.md) · [Troubleshooting](docs/troubleshooting.md) · [Design](docs/design.md)

[All guides on GitHub](https://github.com/peteretelej/dserve/tree/main/docs) · [MIT license](LICENSE)
