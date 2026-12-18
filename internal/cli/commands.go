package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/peteretelej/dserve/v3/internal/daemon"
	"github.com/peteretelej/dserve/v3/internal/mount"
	"github.com/peteretelej/dserve/v3/internal/security"
)

type triBoolFlag struct {
	val *bool
}

func (f *triBoolFlag) String() string {
	if f == nil || f.val == nil {
		return ""
	}
	return strconv.FormatBool(*f.val)
}

func (f *triBoolFlag) IsBoolFlag() bool { return true }

func (f *triBoolFlag) Set(s string) error {
	b, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	f.val = &b
	return nil
}

// reorderSubcommandArgs moves flags before positional arguments while respecting
// each subcommand's value-taking flags and honoring the "--" separator.
func reorderSubcommandArgs(args []string, valueFlags map[string]bool) ([]string, error) {
	flags := make([]string, 0, len(args))
	positionals := make([]string, 0)
	var afterDash []string
	hasDashDash := false

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			hasDashDash = true
			afterDash = args[i+1:]
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}
		if strings.Contains(arg, "=") {
			flags = append(flags, arg)
			continue
		}
		name := strings.TrimPrefix(arg, "--")
		if name == arg {
			name = strings.TrimPrefix(arg, "-")
		}
		flags = append(flags, arg)
		if valueFlags[name] {
			if i+1 >= len(args) {
				return nil, security.NewError(
					security.CodeInvalidArgs,
					fmt.Sprintf("flag %s requires a value", arg),
					"provide a value after the flag or run with --help",
				)
			}
			i++
			flags = append(flags, args[i])
		}
	}

	out := make([]string, 0, len(args))
	out = append(out, flags...)
	if hasDashDash {
		out = append(out, "--")
	}
	out = append(out, positionals...)
	out = append(out, afterDash...)
	return out, nil
}

func parseSubcommandFlags(cmdName string, fs *flag.FlagSet, args []string, valueFlags map[string]bool, usage string, stdout, stderr io.Writer) (exitCode int, done bool) {
	fs.SetOutput(io.Discard)
	reordered, err := reorderSubcommandArgs(args, valueFlags)
	if err != nil {
		return writeError(stderr, err), true
	}
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprint(stdout, usage)
			return 0, true
		}
		return writeError(stderr, security.WrapError(
			security.CodeInvalidArgs,
			err.Error(),
			fmt.Sprintf(`run "dserve %s --help" for usage`, cmdName),
			err,
		)), true
	}
	return 0, false
}

func runUp(args []string, version string, stdout, stderr io.Writer) int {
	const usage = `Usage: dserve up [path] [flags]

Serve a directory or file via the local dserve daemon (default path: .).

Flags:
  --entry string      Initial file or subpath to append to the returned URL
  --name string       Unique friendly alias for the mount
  --live[=bool]       Enable or disable live reload (default: true on create, preserves on reuse)
  --spa[=bool]        Enable SPA fallback mode (implies --isolated)
  --isolated[=bool]   Serve on a dedicated session-only loopback port
  --zip[=bool]        Enable directory download as ZIP (CLI-only)
  --open              Open the returned URL in the default browser
  --json              Emit structured JSON output
  -q                  Print only the primary URL
`
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	var (
		entry    string
		name     string
		live     triBoolFlag
		spa      triBoolFlag
		isolated triBoolFlag
		zip      triBoolFlag
		openFlag bool
		jsonFlag bool
		quiet    bool
	)
	fs.StringVar(&entry, "entry", "", "entry path")
	fs.StringVar(&name, "name", "", "mount alias")
	fs.Var(&live, "live", "live reload")
	fs.Var(&spa, "spa", "SPA fallback")
	fs.Var(&isolated, "isolated", "isolated port")
	fs.Var(&zip, "zip", "zip download")
	fs.BoolVar(&openFlag, "open", false, "open browser")
	fs.BoolVar(&jsonFlag, "json", false, "JSON output")
	fs.BoolVar(&quiet, "q", false, "quiet URL output")

	valueFlags := map[string]bool{
		"entry": true,
		"name":  true,
	}
	if code, done := parseSubcommandFlags("up", fs, args, valueFlags, usage, stdout, stderr); done {
		return code
	}

	mode, err := resolveOutputMode(jsonFlag, quiet)
	if err != nil {
		return writeError(stderr, err)
	}

	if fs.NArg() > 1 {
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unexpected extra arguments: %s", strings.Join(fs.Args()[1:], " ")),
			`usage: dserve up [path] [flags]`,
		))
	}

	targetPath := "."
	if fs.NArg() == 1 {
		targetPath = fs.Arg(0)
	}
	if err := security.ValidatePreStatPath(targetPath); err != nil {
		return writeError(stderr, err)
	}
	absPath, err := filepath.Abs(targetPath)
	if err != nil {
		return writeError(stderr, security.WrapError(
			security.CodeInvalidPath,
			fmt.Sprintf("resolve path %q: %v", targetPath, err),
			"check the working directory and target path",
			err,
		))
	}

	ctx := context.Background()
	client := daemon.NewClient()
	st, _, versionWarn, err := client.EnsureRunning(ctx, daemon.EnsureOptions{
		Version: version,
	})
	if err != nil {
		return writeError(stderr, mapDaemonError(err))
	}
	if versionWarn != "" {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", versionWarn)
	}

	res, err := client.Serve(ctx, st, mount.ServeRequest{
		Path:     absPath,
		Entry:    entry,
		Name:     name,
		Live:     live.val,
		SPA:      spa.val,
		Isolated: isolated.val,
		Zip:      zip.val,
	})
	if err != nil {
		return writeError(stderr, err)
	}

	if openFlag {
		if openErr := OpenBrowser(res.URL); openErr != nil {
			_, _ = fmt.Fprintf(stderr, "warning: could not open browser: %v\n", openErr)
		}
	}

	if err := writeServeResult(stdout, mode, res); err != nil {
		return writeError(stderr, err)
	}
	return 0
}

func runList(args []string, stdout, stderr io.Writer) int {
	const usage = `Usage: dserve ls [flags]
       dserve list [flags]

List active daemon mounts without spawning a daemon.

Flags:
  --json    Emit JSON array of active mounts
  -q        Print one URL per line
`
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	var (
		jsonFlag bool
		quiet    bool
	)
	fs.BoolVar(&jsonFlag, "json", false, "JSON output")
	fs.BoolVar(&quiet, "q", false, "quiet URL output")

	if code, done := parseSubcommandFlags("ls", fs, args, nil, usage, stdout, stderr); done {
		return code
	}

	mode, err := resolveOutputMode(jsonFlag, quiet)
	if err != nil {
		return writeError(stderr, err)
	}

	if fs.NArg() > 0 {
		return writeError(stderr, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unexpected arguments: %s", strings.Join(fs.Args(), " ")),
			`usage: dserve ls [--json|-q]`,
		))
	}

	client := daemon.NewClient()
	resp, err := client.ListReadOnly(context.Background(), "")
	if err != nil {
		return writeError(stderr, err)
	}
	mounts := resp.Mounts
	if mounts == nil {
		mounts = []mount.MountRecord{}
	}

	switch mode {
	case outputJSON:
		if err := writeJSON(stdout, mounts); err != nil {
			return writeError(stderr, err)
		}
	case outputQuiet:
		for _, m := range mounts {
			_, _ = fmt.Fprintln(stdout, m.URL)
		}
	default:
		if len(mounts) == 0 {
			_, _ = fmt.Fprintln(stdout, "No active serves.")
			return 0
		}
		for _, m := range mounts {
			namePart := ""
			if m.Name != "" {
				namePart = fmt.Sprintf(" name=%s", m.Name)
			}
			_, _ = fmt.Fprintf(stdout, "%s  id=%s%s scope=%s path=%s\n", m.URL, m.ID, namePart, m.Scope, m.CanonicalPath)
		}
	}
	return 0
}

func runDown(args []string, stdout, stderr io.Writer) int {
	const usage = `Usage: dserve down <target> [--json]
       dserve down --all [--json]
       dserve stop <target|--all> [--json]

Stop one active mount (by mount_id, name, URL, or path) or all mounts.

Flags:
  --all     Stop all active mounts
  --json    Emit structured JSON output
`
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	var (
		allFlag  bool
		jsonFlag bool
	)
	fs.BoolVar(&allFlag, "all", false, "stop all mounts")
	fs.BoolVar(&jsonFlag, "json", false, "JSON output")

	if code, done := parseSubcommandFlags("down", fs, args, nil, usage, stdout, stderr); done {
		return code
	}

	mode, err := resolveOutputMode(jsonFlag, false)
	if err != nil {
		return writeError(stderr, err)
	}

	if err := validateTargetOrAll(allFlag, fs.Args(), "down"); err != nil {
		return writeError(stderr, err)
	}

	ctx := context.Background()
	client := daemon.NewClient()
	_, st, probeErr := client.Probe(ctx, "")
	if probeErr != nil {
		if daemon.IsProbeErrorIndeterminate(probeErr) {
			return writeError(stderr, mapDaemonError(probeErr))
		}
		empty := daemon.StopResponse{
			Stopped: false,
			Removed: []mount.MountRecord{},
		}
		return writeStopResponse(stdout, stderr, mode, empty)
	}

	var resp daemon.StopResponse
	if allFlag {
		resp, err = client.Stop(ctx, st, "", true)
		if err != nil {
			return writeError(stderr, err)
		}
	} else {
		rawTarget := fs.Arg(0)
		primary, allowAbsRetry, resolveErr := resolveInitialTarget(rawTarget)
		if resolveErr != nil {
			return writeError(stderr, resolveErr)
		}
		resp, err = client.Stop(ctx, st, primary, false)
		if err != nil {
			return writeError(stderr, err)
		}
		if !resp.Stopped && allowAbsRetry {
			if abs, absErr := filepath.Abs(rawTarget); absErr == nil && abs != primary {
				resp, err = client.Stop(ctx, st, abs, false)
				if err != nil {
					return writeError(stderr, err)
				}
			}
		}
	}

	return writeStopResponse(stdout, stderr, mode, resp)
}

func writeStopResponse(stdout, stderr io.Writer, mode outputMode, resp daemon.StopResponse) int {
	if resp.Removed == nil {
		resp.Removed = []mount.MountRecord{}
	}
	if mode == outputJSON {
		if err := writeJSON(stdout, resp); err != nil {
			return writeError(stderr, err)
		}
		return 0
	}
	if !resp.Stopped {
		_, _ = fmt.Fprintln(stdout, "No matching active serve.")
		return 0
	}
	for _, m := range resp.Removed {
		_, _ = fmt.Fprintf(stdout, "Stopped %s (%s)\n", m.URL, m.ID)
	}
	return 0
}

func runReload(args []string, stdout, stderr io.Writer) int {
	const usage = `Usage: dserve reload <target> [--json]
       dserve reload --all [--json]

Push a live-reload event to connected SSE clients for a mount or all mounts.

Flags:
  --all     Reload all active mounts
  --json    Emit structured JSON output
`
	fs := flag.NewFlagSet("reload", flag.ContinueOnError)
	var (
		allFlag  bool
		jsonFlag bool
	)
	fs.BoolVar(&allFlag, "all", false, "reload all mounts")
	fs.BoolVar(&jsonFlag, "json", false, "JSON output")

	if code, done := parseSubcommandFlags("reload", fs, args, nil, usage, stdout, stderr); done {
		return code
	}

	mode, err := resolveOutputMode(jsonFlag, false)
	if err != nil {
		return writeError(stderr, err)
	}

	if err := validateTargetOrAll(allFlag, fs.Args(), "reload"); err != nil {
		return writeError(stderr, err)
	}

	ctx := context.Background()
	client := daemon.NewClient()
	_, st, probeErr := client.Probe(ctx, "")
	if probeErr != nil {
		if daemon.IsProbeErrorIndeterminate(probeErr) {
			return writeError(stderr, mapDaemonError(probeErr))
		}
		empty := daemon.ReloadResponse{ClientsNotified: 0, Matched: 0}
		return writeReloadResponse(stdout, stderr, mode, empty)
	}

	var resp daemon.ReloadResponse
	if allFlag {
		resp, err = client.Reload(ctx, st, "", true)
		if err != nil {
			return writeError(stderr, err)
		}
	} else {
		rawTarget := fs.Arg(0)
		primary, allowAbsRetry, resolveErr := resolveInitialTarget(rawTarget)
		if resolveErr != nil {
			return writeError(stderr, resolveErr)
		}
		resp, err = client.Reload(ctx, st, primary, false)
		if err != nil && security.CodeOf(err) == security.CodeNotFound && allowAbsRetry {
			if abs, absErr := filepath.Abs(rawTarget); absErr == nil && abs != primary {
				resp, err = client.Reload(ctx, st, abs, false)
			}
		}
		if err != nil {
			return writeError(stderr, err)
		}
	}

	return writeReloadResponse(stdout, stderr, mode, resp)
}

func writeReloadResponse(stdout, stderr io.Writer, mode outputMode, resp daemon.ReloadResponse) int {
	if mode == outputJSON {
		if err := writeJSON(stdout, resp); err != nil {
			return writeError(stderr, err)
		}
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "clients_notified: %d\n", resp.ClientsNotified)
	return 0
}

type versionOutput struct {
	Version   string `json:"version"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

func runVersion(args []string, version string, stdout, stderr io.Writer) int {
	const usage = `Usage: dserve version [--json]

Print dserve version and Go runtime information.

Flags:
  --json    Emit structured JSON output
`
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	var jsonFlag bool
	fs.BoolVar(&jsonFlag, "json", false, "JSON output")

	if code, done := parseSubcommandFlags("version", fs, args, nil, usage, stdout, stderr); done {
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
			`usage: dserve version [--json]`,
		))
	}

	if version == "" {
		version = "dev"
	}
	out := versionOutput{
		Version:   version,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}
	if mode == outputJSON {
		if err := writeJSON(stdout, out); err != nil {
			return writeError(stderr, err)
		}
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "dserve %s (%s %s/%s)\n", out.Version, out.GoVersion, out.OS, out.Arch)
	return 0
}

func validateTargetOrAll(allFlag bool, posArgs []string, cmdName string) error {
	if allFlag && len(posArgs) > 0 {
		return security.NewError(
			security.CodeInvalidArgs,
			"cannot specify both a target and --all",
			fmt.Sprintf(`usage: dserve %s <target> OR dserve %s --all`, cmdName, cmdName),
		)
	}
	if !allFlag && len(posArgs) == 0 {
		return security.NewError(
			security.CodeInvalidArgs,
			"missing target or --all",
			fmt.Sprintf(`usage: dserve %s <target> OR dserve %s --all`, cmdName, cmdName),
		)
	}
	if !allFlag && len(posArgs) > 1 {
		return security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unexpected extra arguments: %s", strings.Join(posArgs[1:], " ")),
			fmt.Sprintf(`usage: dserve %s <target> OR dserve %s --all`, cmdName, cmdName),
		)
	}
	return nil
}

func isExplicitRelativePath(target string) bool {
	return target == "." ||
		target == ".." ||
		strings.HasPrefix(target, "./") ||
		strings.HasPrefix(target, "../") ||
		strings.HasPrefix(target, `.\`) ||
		strings.HasPrefix(target, `..\`)
}

func resolveInitialTarget(target string) (primary string, allowAbsRetry bool, err error) {
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return target, false, nil
	}
	if isExplicitRelativePath(target) {
		abs, absErr := filepath.Abs(target)
		if absErr != nil {
			return "", false, security.WrapError(
				security.CodeInvalidPath,
				fmt.Sprintf("resolve target path %q: %v", target, absErr),
				"check the working directory and target path",
				absErr,
			)
		}
		return abs, false, nil
	}
	if filepath.IsAbs(target) {
		return filepath.Clean(target), false, nil
	}
	return target, true, nil
}

func mapDaemonError(err error) error {
	if errors.Is(err, daemon.ErrBreakawayDenied) {
		return security.WrapError(
			security.CodeDaemonUnavailable,
			"cannot auto-spawn background daemon in this restricted Windows job",
			`start the daemon manually in a regular terminal with "dserve daemon start"`,
			err,
		)
	}
	if errors.Is(err, daemon.ErrSpawnFailed) {
		return security.WrapError(
			security.CodeDaemonUnavailable,
			fmt.Sprintf("failed to spawn background daemon: %v", err),
			`run "dserve daemon start --foreground" to inspect startup errors`,
			err,
		)
	}
	return err
}
