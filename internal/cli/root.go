package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/peteretelej/dserve/v3/internal/mcpserver"
	"github.com/peteretelej/dserve/v3/internal/security"
)

// Run dispatches v4 subcommands or legacy v3 foreground mode and returns the process exit code.
func Run(args []string, version string, stdin io.Reader, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	if len(args) == 0 {
		return runLegacy(nil, stdout, stderr)
	}

	switch args[0] {
	case "-h", "-help", "--help", "help":
		printCombinedUsage(stdout)
		return 0
	}

	if strings.HasPrefix(args[0], "-") {
		return runLegacy(args, stdout, stderr)
	}

	switch args[0] {
	case "up":
		return runUp(args[1:], version, stdout, stderr)
	case "ls", "list":
		return runList(args[1:], stdout, stderr)
	case "down", "stop":
		return runDown(args[1:], stdout, stderr)
	case "reload":
		return runReload(args[1:], stdout, stderr)
	case "daemon":
		return runDaemon(args[1:], version, stdout, stderr)
	case "mcp":
		return runMCP(args[1:], version, stdin, stdout, stderr)
	case "version":
		return runVersion(args[1:], version, stdout, stderr)
	default:
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unknown subcommand %q", args[0]),
			`run "dserve -help" for commands and legacy flags`,
		))
	}
}

type nopWriteCloser struct {
	io.Writer
}

func (nopWriteCloser) Close() error { return nil }

func runMCP(args []string, version string, stdin io.Reader, stdout, stderr io.Writer) int {
	const usage = `Usage: dserve mcp

Start the dserve Model Context Protocol (MCP) server over stdio.

Tools: serve, list_serves, stop_serve, reload
Resource: dserve://serves
`
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	if code, done := parseSubcommandFlags("mcp", fs, args, nil, usage, stdout, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unexpected arguments: %s", strings.Join(fs.Args(), " ")),
			`usage: dserve mcp`,
		))
	}

	var transport mcp.Transport
	if (stdin == nil || stdin == os.Stdin) && stdout == os.Stdout {
		transport = &mcp.StdioTransport{}
	} else {
		r := stdin
		if r == nil {
			r = strings.NewReader("")
		}
		transport = &mcp.IOTransport{
			Reader: io.NopCloser(r),
			Writer: nopWriteCloser{Writer: stdout},
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := mcpserver.New(mcpserver.Options{
		Version:     version,
		OpenBrowser: OpenBrowser,
	})
	if err := srv.Run(ctx, transport); err != nil && !errors.Is(err, context.Canceled) {
		return writeError(stderr, err)
	}
	return 0
}

func printCombinedUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `dserve - local HTTP file server and persistent multi-mount daemon

Commands:
  up [path] [flags]        Serve a directory or file on the local daemon (default: .)
  ls, list [flags]         List active daemon mounts (read-only)
  down, stop <target|--all> Stop one mount or all active mounts
  reload <target|--all>    Trigger live reload on one mount or all active mounts
  daemon <subcommand>      Manage the background daemon (start|stop|status|restart|logs)
  mcp                      Start the stdio MCP server (serve, list_serves, stop_serve, reload)
  version [--json]         Print dserve version and Go runtime information

Run "dserve <command> --help" for command-specific flags.

Legacy foreground mode (port 9011):
  dserve [flags]           Serve a single directory in the foreground

Legacy flags:
  -dir string              directory to serve (default "./")
  -port int                port to serve on (default 9011)
  -local                   serve on localhost only
  -basicauth string        basic auth credentials (user:pass)
  -timeout duration        server timeout (default 3m0s)
  -tls                     enable HTTPS
  -tls-cert string         TLS certificate file
  -tls-key string          TLS key file
  -compress                enable gzip compression
  -spa [file]              enable SPA mode with fallback file (default index.html)
  -live [pattern]          enable live reload with watch pattern (default *)
  -upload                  enable file uploads
  -upload-dir string       upload destination directory
  -max-size string         maximum upload size (default "100MB")
  -zip                     enable directory download as zip
  -webui                   enable web UI for directory listing
  -dotfiles                show and allow access to dotfiles (use with caution)
`)
}
