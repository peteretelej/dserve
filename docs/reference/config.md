# Configure the background server

The daemon reads `~/.dserve/config.json` at startup. All fields are optional. Unknown fields and malformed JSON prevent startup. Foreground mode uses its own flags.

## Limit access

```json
{
  "schema_version": 1,
  "allow_roots": ["/workspace/projects", "/tmp/reports"],
  "max_mounts": 100
}
```

Use absolute paths to existing directories. A nonempty `allow_roots` list restricts background previews to these folders, including previews served by [AI agents](../ai-agents.md). Protected paths remain blocked.

`max_mounts` allows 1 to 1,000 shared previews (default 100). At capacity, dserve removes the least recently registered or reused preview. Browser visits don't count. Up to 32 isolated previews can run separately.

## Ports and reverse proxies

The daemon tries ports 9012 through 9029, then asks the operating system for a free port. Pinning a port disables fallback. The first explicit choice wins, in order of `--port` on daemon start or restart, `DSERVE_PORT`, then `port`.

```json
{
  "port": 9012,
  "allowed_hosts": ["preview.example.com"],
  "public_base_url": "https://preview.example.com"
}
```

Configure the proxy separately to forward requests to the local port. `allowed_hosts` permits additional HTTP host names. `public_base_url` sets the prefix for shared links and requires a local or allowed host. The daemon still listens only on loopback.

For local links, `host` accepts `localhost` (default) or `127.0.0.1`. For HTTPS, add a `tls` object with `enabled` set to `true`. Supply both `cert` and `key` paths or omit both for a self-signed certificate.

## Environment and restart

`DSERVE_HOME` changes the directory for configuration, state and logs. `DSERVE_OUTPUT=json` requests JSON on supported commands unless an output flag overrides it.

```bash
# Apply changes. This ends isolated previews.
dserve daemon restart
```
