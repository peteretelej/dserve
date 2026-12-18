# Use dserve with an AI agent

[Install dserve v4](https://github.com/peteretelej/dserve/releases) where the agent runs. The skill teaches it to use the terminal or a connected Model Context Protocol (MCP) server.

```bash
# Add the skill to your agent
npx skills add peteretelej/dserve
```

## Review a dashboard together

> Build a test dashboard in `report/summary.html` that loads `results.json` from the same folder. Serve it with dserve, check the charts in a browser, and send me the link.

The agent serves the folder so the page can fetch the data. With browser tools, it can check the charts before sending the link. If the agent runs remotely, forward the preview port to open it locally.

> Group failures by package and put the slowest tests first.

The open tab refreshes as the agent saves changes. The background server keeps running between turns.

## Connect the MCP server

Configure your client to launch `dserve` with the `mcp` argument over standard input and output. For clients that use `mcpServers`, add this entry.

```json
{
  "mcpServers": {
    "dserve": { "command": "dserve", "args": ["mcp"] }
  }
}
```

Check the connection with `list_serves` or the `dserve://serves` resource. An empty `mounts` array means the call succeeded with no active previews.

Call `serve` with an absolute path. For a folder, `entry` selects the opening page.

```json
{ "path": "/workspace/report", "entry": "summary.html" }
```

```bash
# The equivalent terminal command accepts relative paths
dserve up ./report --entry summary.html --json
```

For [sites that need their own address](README.md), set `isolated: true`. Use `spa: true` for client-side routing and isolation.

## Use the returned links

- Send `url` to the user. For browser checks that wait for network idle, use `nolive_url` to skip live reload on that request only.
- A [session preview](design.md#what-survives-a-restart) expires with its server process. Check `lifetime` before promising a lasting link.
- Use `mount_id` as the `target` for `reload` or `stop_serve`. Preserve previews already shared with the user or marked `reused: true`.
