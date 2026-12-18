# Serve files from the terminal

## Serve one directory

```bash
# Preview locally with live reload until you press Ctrl+C
dserve -local -dir ./public -live
```

Open [localhost:9011](http://localhost:9011). Change the port with `-port`. Without `-local`, foreground mode listens on all network interfaces.

```bash
# Share a folder on your network with a file browser and ZIP downloads
dserve -dir ./shared -webui -zip
```

Visit `/__browse/` on the server. Add `-upload` to let visitors write to the shared folder. Change the destination with `-upload-dir` and the `100MB` limit with `-max-size`.

For HTTPS, `-tls` generates a self-signed certificate. Add `-tls-cert` and `-tls-key` to use your own. Use `-basicauth` with HTTPS for password protection. Command-line credentials can appear in shell history.

Foreground mode hides dotfiles and common secret filenames at every depth. Use `-dotfiles` only if you intend to expose them.

## Keep previews running

In [dserve v4](troubleshooting.md#the-wrong-folder-opens), the first `up` starts a local background server (daemon). Use the printed link because the port can vary.

```bash
# Serve the report folder and open its summary
dserve up ./report --entry summary.html --name results --open
```

Changing `--entry` creates another link to the same [folder preview](README.md). All its allowed files remain accessible.

```bash
# List previews and refresh connected browsers
dserve ls
dserve reload results
```

```bash
# Remove the folder's links without deleting files
dserve down results
```

Target a preview by name, ID, URL or path. Use its ID when a path is ambiguous. `down --all` removes every active preview.

New previews reload automatically unless you specify `--live=false`. Markdown renders as HTML. Append `?raw=1` for source. In foreground mode, the file browser renders Markdown and direct file links serve the source.

## Manage the daemon

```bash
# Check status and recent logs
dserve daemon status
dserve daemon logs -n 100
```

```bash
# Stop the daemon, then start it on a specific port
dserve daemon stop
dserve daemon start --port 9012
```

The daemon restores eligible shared previews on restart. Isolated ones expire. To remove a preview permanently, use `down` before stopping the daemon.

## Use in scripts

```bash
# Print only the URL, or get JSON for one preview or all previews
dserve up ./site -q
dserve up ./site --json
dserve ls --json
```

| Exit | Meaning |
|---|---|
| 0 | Success, including `down` with no matching preview |
| 1 | Runtime or daemon communication error |
| 2 | Invalid arguments, path or configuration |
| 3 | Missing path or preview |
| 4 | Policy denial |
| 5 | Name conflict, pinned port in use or ambiguous target |

```bash
# Show foreground flags and command-specific options
dserve -help
dserve up --help
dserve daemon --help
```
