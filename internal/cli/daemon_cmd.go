package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/peteretelej/dserve/v3/internal/daemon"
	"github.com/peteretelej/dserve/v3/internal/security"
)

const daemonStopWaitDeadline = 5 * time.Second

type daemonStatusOutput struct {
	Running      bool       `json:"running"`
	PID          int        `json:"pid,omitempty"`
	Version      string     `json:"version,omitempty"`
	DataURL      string     `json:"data_url,omitempty"`
	ControlAddr  string     `json:"control_addr,omitempty"`
	PortFallback bool       `json:"port_fallback,omitempty"`
	MountCount   int        `json:"mount_count"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
}

type daemonStopOutput struct {
	Stopped bool `json:"stopped"`
	Running bool `json:"running"`
	PID     int  `json:"pid,omitempty"`
}

func runDaemon(args []string, version string, stdout, stderr io.Writer) int {
	const usage = `Usage: dserve daemon <subcommand> [flags]

Subcommands:
  start [--port N] [--foreground] [--json]   Start the background or foreground daemon
  stop [--json]                              Stop the running daemon
  status [--json]                            Show daemon status (read-only)
  restart [--port N] [--json]                Restart the daemon
  logs [-n lines]                            Show the last N lines of daemon.log (default: 50)
`
	if len(args) == 0 {
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			"missing daemon subcommand",
			`expected one of: start, stop, status, restart, logs (run "dserve daemon --help")`,
		))
	}

	switch args[0] {
	case "-h", "-help", "--help", "help":
		_, _ = fmt.Fprint(stdout, usage)
		return 0
	case "--internal-autospawn":
		return runDaemonInternalAutospawn(args[1:], version, stdout, stderr)
	case "start":
		return runDaemonStart(args[1:], version, stdout, stderr)
	case "stop":
		return runDaemonStop(args[1:], stdout, stderr)
	case "status":
		return runDaemonStatus(args[1:], stdout, stderr)
	case "restart":
		return runDaemonRestart(args[1:], version, stdout, stderr)
	case "logs":
		return runDaemonLogs(args[1:], stdout, stderr)
	default:
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unknown daemon subcommand %q", args[0]),
			`expected one of: start, stop, status, restart, logs (run "dserve daemon --help")`,
		))
	}
}

func runDaemonInternalAutospawn(args []string, version string, stdout, stderr io.Writer) int {
	const usage = "Usage: dserve daemon --internal-autospawn [--port N]\n"
	fs := flag.NewFlagSet("daemon --internal-autospawn", flag.ContinueOnError)
	var port int
	fs.IntVar(&port, "port", 0, "pinned data plane port")

	if code, done := parseSubcommandFlags("daemon", fs, args, map[string]bool{"port": true}, usage, stdout, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unexpected arguments: %s", strings.Join(fs.Args(), " ")),
			usage,
		))
	}

	portSet := flagWasSet(fs, "port")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := daemon.RunServer(ctx, daemon.ServerOptions{
		Version:        version,
		FlagPort:       port,
		FlagPortSet:    portSet,
		ExitOnLockHeld: true,
	})
	if err != nil {
		return writeError(stderr, err)
	}
	return 0
}

func runDaemonStart(args []string, version string, stdout, stderr io.Writer) int {
	const usage = `Usage: dserve daemon start [--port N] [--foreground] [--json]

Start the dserve daemon in the background (default) or foreground.

Flags:
  --port int      Pin the daemon data-plane port (fails with PORT_IN_USE on conflict)
  --foreground    Run the daemon in the foreground until interrupted
  --json          Emit structured JSON output
`
	fs := flag.NewFlagSet("daemon start", flag.ContinueOnError)
	var (
		port       int
		foreground bool
		jsonFlag   bool
	)
	fs.IntVar(&port, "port", 0, "pinned port")
	fs.BoolVar(&foreground, "foreground", false, "run in foreground")
	fs.BoolVar(&jsonFlag, "json", false, "JSON output")

	if code, done := parseSubcommandFlags("daemon start", fs, args, map[string]bool{"port": true}, usage, stdout, stderr); done {
		return code
	}

	mode, err := resolveOutputMode(jsonFlag, false)
	if err != nil {
		return writeError(stderr, err)
	}
	if fs.NArg() > 0 {
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unexpected arguments: %s", strings.Join(fs.Args(), " ")),
			`usage: dserve daemon start [--port N] [--foreground] [--json]`,
		))
	}

	portSet := flagWasSet(fs, "port")
	if foreground {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		err := daemon.RunServer(ctx, daemon.ServerOptions{
			Version:        version,
			FlagPort:       port,
			FlagPortSet:    portSet,
			ExitOnLockHeld: false,
		})
		if err != nil {
			if errors.Is(err, daemon.ErrLockHeld) {
				return writeError(stderr, security.WrapError(
					security.CodeDaemonUnavailable,
					"another dserve daemon is already running",
					`run "dserve daemon status" to inspect it or "dserve daemon restart" to replace it`,
					err,
				))
			}
			return writeError(stderr, err)
		}
		return 0
	}

	client := daemon.NewClient()
	_, health, versionWarn, err := client.EnsureRunning(context.Background(), daemon.EnsureOptions{
		Version:     version,
		FlagPort:    port,
		FlagPortSet: portSet,
	})
	if err != nil {
		return writeError(stderr, mapDaemonError(err))
	}
	if versionWarn != "" {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", versionWarn)
	}
	return writeDaemonStatus(stdout, stderr, mode, statusFromHealth(health))
}

func runDaemonStop(args []string, stdout, stderr io.Writer) int {
	const usage = `Usage: dserve daemon stop [--json]

Stop the running dserve daemon cleanly (preserving config.json and mounts.json).

Flags:
  --json    Emit structured JSON output
`
	fs := flag.NewFlagSet("daemon stop", flag.ContinueOnError)
	var jsonFlag bool
	fs.BoolVar(&jsonFlag, "json", false, "JSON output")

	if code, done := parseSubcommandFlags("daemon stop", fs, args, nil, usage, stdout, stderr); done {
		return code
	}

	mode, err := resolveOutputMode(jsonFlag, false)
	if err != nil {
		return writeError(stderr, err)
	}
	if fs.NArg() > 0 {
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unexpected arguments: %s", strings.Join(fs.Args(), " ")),
			`usage: dserve daemon stop [--json]`,
		))
	}

	ctx := context.Background()
	client := daemon.NewClient()
	_, st, probeErr := client.Probe(ctx, "")
	if probeErr != nil {
		if daemon.IsProbeErrorIndeterminate(probeErr) {
			return writeError(stderr, mapDaemonError(probeErr))
		}
		return writeDaemonStopOutput(stdout, stderr, mode, daemonStopOutput{Stopped: false, Running: false})
	}

	if err := client.Shutdown(ctx, st, false); err != nil {
		// If the daemon exited concurrently before responding, treat as stopped.
		if _, _, reErr := client.Probe(ctx, ""); reErr != nil && !daemon.IsProbeErrorIndeterminate(reErr) {
			return writeDaemonStopOutput(stdout, stderr, mode, daemonStopOutput{Stopped: true, Running: false, PID: st.PID})
		}
		return writeError(stderr, err)
	}

	stateDir, err := security.StateDir()
	if err != nil {
		return writeError(stderr, err)
	}
	if err := waitForDaemonStopped(ctx, stateDir, daemonStopWaitDeadline); err != nil {
		return writeError(stderr, err)
	}

	return writeDaemonStopOutput(stdout, stderr, mode, daemonStopOutput{
		Stopped: true,
		Running: false,
		PID:     st.PID,
	})
}

func runDaemonStatus(args []string, stdout, stderr io.Writer) int {
	const usage = `Usage: dserve daemon status [--json]

Show current daemon status without spawning a daemon.

Flags:
  --json    Emit structured JSON output
`
	fs := flag.NewFlagSet("daemon status", flag.ContinueOnError)
	var jsonFlag bool
	fs.BoolVar(&jsonFlag, "json", false, "JSON output")

	if code, done := parseSubcommandFlags("daemon status", fs, args, nil, usage, stdout, stderr); done {
		return code
	}

	mode, err := resolveOutputMode(jsonFlag, false)
	if err != nil {
		return writeError(stderr, err)
	}
	if fs.NArg() > 0 {
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unexpected arguments: %s", strings.Join(fs.Args(), " ")),
			`usage: dserve daemon status [--json]`,
		))
	}

	client := daemon.NewClient()
	health, _, err := client.Probe(context.Background(), "")
	if err != nil {
		if daemon.IsProbeErrorIndeterminate(err) {
			return writeError(stderr, mapDaemonError(err))
		}
		return writeDaemonStatus(stdout, stderr, mode, daemonStatusOutput{Running: false})
	}
	return writeDaemonStatus(stdout, stderr, mode, statusFromHealth(health))
}

func runDaemonRestart(args []string, version string, stdout, stderr io.Writer) int {
	const usage = `Usage: dserve daemon restart [--port N] [--json]

Stop any running daemon and start a fresh background daemon.

Flags:
  --port int    Pin the replacement daemon's data-plane port
  --json        Emit structured JSON output
`
	fs := flag.NewFlagSet("daemon restart", flag.ContinueOnError)
	var (
		port     int
		jsonFlag bool
	)
	fs.IntVar(&port, "port", 0, "pinned port")
	fs.BoolVar(&jsonFlag, "json", false, "JSON output")

	if code, done := parseSubcommandFlags("daemon restart", fs, args, map[string]bool{"port": true}, usage, stdout, stderr); done {
		return code
	}

	mode, err := resolveOutputMode(jsonFlag, false)
	if err != nil {
		return writeError(stderr, err)
	}
	if fs.NArg() > 0 {
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unexpected arguments: %s", strings.Join(fs.Args(), " ")),
			`usage: dserve daemon restart [--port N] [--json]`,
		))
	}

	portSet := flagWasSet(fs, "port")
	stateDir, err := security.StateDir()
	if err != nil {
		return writeError(stderr, err)
	}
	if _, err := daemon.LoadConfig(stateDir, port, portSet); err != nil {
		return writeError(stderr, mapDaemonError(err))
	}

	ctx := context.Background()
	client := daemon.NewClient()
	_, st, probeErr := client.Probe(ctx, stateDir)
	if probeErr != nil {
		if daemon.IsProbeErrorIndeterminate(probeErr) {
			return writeError(stderr, mapDaemonError(probeErr))
		}
	} else {
		if err := client.Shutdown(ctx, st, false); err != nil {
			if _, _, reErr := client.Probe(ctx, stateDir); reErr == nil || daemon.IsProbeErrorIndeterminate(reErr) {
				return writeError(stderr, err)
			}
		}
		if err := waitForDaemonStopped(ctx, stateDir, daemonStopWaitDeadline); err != nil {
			return writeError(stderr, err)
		}
	}

	_, health, versionWarn, err := client.EnsureRunning(ctx, daemon.EnsureOptions{
		StateDir:    stateDir,
		Version:     version,
		FlagPort:    port,
		FlagPortSet: portSet,
	})
	if err != nil {
		return writeError(stderr, mapDaemonError(err))
	}
	if versionWarn != "" {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", versionWarn)
	}
	return writeDaemonStatus(stdout, stderr, mode, statusFromHealth(health))
}

func runDaemonLogs(args []string, stdout, stderr io.Writer) int {
	const usage = `Usage: dserve daemon logs [-n lines]

Print the last N lines of daemon.log (default: 50).

Flags:
  -n int    Number of trailing lines to show (must be > 0, default 50)
`
	fs := flag.NewFlagSet("daemon logs", flag.ContinueOnError)
	var linesCount int
	fs.IntVar(&linesCount, "n", 50, "number of lines")

	if code, done := parseSubcommandFlags("daemon logs", fs, args, map[string]bool{"n": true}, usage, stdout, stderr); done {
		return code
	}
	if fs.NArg() > 0 {
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unexpected arguments: %s", strings.Join(fs.Args(), " ")),
			`usage: dserve daemon logs [-n lines]`,
		))
	}
	if linesCount <= 0 {
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("invalid -n value %d: must be greater than 0", linesCount),
			"pass a positive integer such as -n 50",
		))
	}

	stateDir, err := security.StateDir()
	if err != nil {
		return writeError(stderr, err)
	}
	logPath := filepath.Join(stateDir, "daemon.log")
	data, err := os.ReadFile(logPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			_, _ = fmt.Fprintln(stdout, "No daemon log yet.")
			return 0
		}
		return writeError(stderr, err)
	}
	if len(data) == 0 {
		return 0
	}

	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")
	lines := strings.Split(text, "\n")
	if linesCount < len(lines) {
		lines = lines[len(lines)-linesCount:]
	}
	for _, line := range lines {
		_, _ = fmt.Fprintln(stdout, line)
	}
	return 0
}

func waitForDaemonStopped(ctx context.Context, stateDir string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	backoffs := []time.Duration{
		25 * time.Millisecond,
		50 * time.Millisecond,
		100 * time.Millisecond,
		200 * time.Millisecond,
	}

	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return security.NewError(
				security.CodeDaemonUnavailable,
				fmt.Sprintf("daemon did not stop within %s", timeout),
				"check daemon.log in the state directory",
			)
		}

		probeTimeout := 500 * time.Millisecond
		if remaining < probeTimeout {
			probeTimeout = remaining
		}
		probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		// Use a fresh client per probe so keep-alive connections from Shutdown
		// are never reused to starve the server's graceful Shutdown poll.
		_, _, probeErr := daemon.NewClient().Probe(probeCtx, stateDir)
		cancel()

		if probeErr != nil {
			_, readErr := daemon.ReadDaemonState(stateDir)
			if errors.Is(readErr, os.ErrNotExist) {
				return nil
			}
		}

		wait := backoffs[min(attempt, len(backoffs)-1)]
		if rem := time.Until(deadline); rem < wait {
			wait = rem
		}
		if wait <= 0 {
			continue
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

func statusFromHealth(health *daemon.HealthResponse) daemonStatusOutput {
	if health == nil {
		return daemonStatusOutput{Running: false}
	}
	started := health.StartedAt
	return daemonStatusOutput{
		Running:      true,
		PID:          health.PID,
		Version:      health.Version,
		DataURL:      health.DataURL,
		ControlAddr:  health.ControlAddr,
		PortFallback: health.PortFallback,
		MountCount:   health.MountCount,
		StartedAt:    &started,
	}
}

func writeDaemonStatus(stdout, stderr io.Writer, mode outputMode, status daemonStatusOutput) int {
	if mode == outputJSON {
		if err := writeJSON(stdout, status); err != nil {
			return writeError(stderr, err)
		}
		return 0
	}
	if !status.Running {
		_, _ = fmt.Fprintln(stdout, "Daemon is stopped.")
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "Daemon is running\n")
	_, _ = fmt.Fprintf(stdout, "  data_url: %s\n", status.DataURL)
	_, _ = fmt.Fprintf(stdout, "  control_addr: %s\n", status.ControlAddr)
	_, _ = fmt.Fprintf(stdout, "  pid: %d\n", status.PID)
	_, _ = fmt.Fprintf(stdout, "  version: %s\n", status.Version)
	_, _ = fmt.Fprintf(stdout, "  mounts: %d\n", status.MountCount)
	if status.StartedAt != nil {
		_, _ = fmt.Fprintf(stdout, "  started_at: %s\n", status.StartedAt.Format(time.RFC3339))
	}
	return 0
}

func writeDaemonStopOutput(stdout, stderr io.Writer, mode outputMode, out daemonStopOutput) int {
	if mode == outputJSON {
		if err := writeJSON(stdout, out); err != nil {
			return writeError(stderr, err)
		}
		return 0
	}
	if !out.Stopped {
		_, _ = fmt.Fprintln(stdout, "Daemon is not running.")
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "Daemon stopped (pid %d).\n", out.PID)
	return 0
}
