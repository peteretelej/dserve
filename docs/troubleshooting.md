# Troubleshooting

## The wrong folder opens

```bash
# Check that help lists up, ls and down
dserve -help
```

If they're missing, [install v4](https://github.com/peteretelej/dserve/releases). Older versions can ignore subcommands and serve the current directory on all network interfaces.

## Preview problems

| Symptom | What to check |
|---|---|
| Missing styles, images or data | [Serve the folder](cli.md#keep-previews-running) with `--entry`. Use `--isolated` for paths starting with `/`. |
| Broken link after restart | [List previews](cli.md#keep-previews-running) for the current port. [Session previews](design.md#what-survives-a-restart) need to be served again. |
| Agent returned a `file://` link | The skill falls back to opening files directly if v4 is unavailable or the path is denied. Live reload requires HTTP. |
| Edits don't appear | Watchers skip hidden folders, `node_modules` and `vendor`. Serve a smaller folder if you exceed 500 watched directories. |
| Large page opens without reload or formatting | Above 10 MiB, HTML skips script injection and Markdown streams as source. |
| Automated browser waits indefinitely | Use [`nolive_url`](ai-agents.md#use-the-returned-links) to avoid an open reload connection. |

## Startup errors

- `POLICY_DENIED` means the path is protected or outside [allowed folders](reference/config.md). Choose a permitted project subfolder.
- `PORT_IN_USE` means the pinned port is unavailable. Change it or remove the pin.
- `CONFIG_INVALID` means dserve rejected the configuration. Check the reported field and file location.
