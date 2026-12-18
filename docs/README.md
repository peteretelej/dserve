# Using dserve

Choose the smallest path that contains everything the browser needs.

| Preview | Serve |
|---|---|
| Self-contained HTML or Markdown | The file alone. This excludes neighboring files. |
| A page with local images, links or data | The folder. Use `--entry` to select the opening page. |
| A site with paths like `/assets/app.js` | The folder with `--isolated` so the site starts at `/`. |
| A single-page app with browser routes like `/settings` | The folder with `--spa` for isolation and an `index.html` fallback. |

## Guides

[Serve from the terminal](cli.md) · [Work with an AI agent](ai-agents.md) · [Troubleshoot a preview](troubleshooting.md)

## Reference

[Configure the daemon](reference/config.md) · [Understand the design](design.md) · [Build and test](design.md#development)
