package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/peteretelej/dserve/v4/internal/mount"
	"github.com/peteretelej/dserve/v4/internal/security"
)

type outputMode int

const (
	outputText outputMode = iota
	outputJSON
	outputQuiet
)

func resolveOutputMode(jsonFlag, quietFlag bool) (outputMode, error) {
	if jsonFlag && quietFlag {
		return outputText, security.NewError(
			security.CodeInvalidArgs,
			"--json and -q cannot be used together",
			"pass either --json or -q, not both",
		)
	}
	if jsonFlag {
		return outputJSON, nil
	}
	if quietFlag {
		return outputQuiet, nil
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("DSERVE_OUTPUT")), "json") {
		return outputJSON, nil
	}
	return outputText, nil
}

// ExitCodeForError maps structured dserve errors to deterministic CLI exit codes (0..5).
func ExitCodeForError(err error) int {
	if err == nil {
		return 0
	}
	switch security.CodeOf(err) {
	case security.CodeInvalidArgs, security.CodeInvalidPath, security.CodeConfigInvalid:
		return 2
	case security.CodeNotFound:
		return 3
	case security.CodePolicyDenied:
		return 4
	case security.CodeNameConflict, security.CodePortInUse, security.CodeAmbiguousTarget:
		return 5
	default:
		return 1
	}
}

func writeError(stderr io.Writer, err error) int {
	if err == nil {
		return 0
	}
	var ce *security.CodedError
	if errors.As(err, &ce) {
		_, _ = fmt.Fprintln(stderr, ce.Error())
		return ExitCodeForError(err)
	}
	_, _ = fmt.Fprintf(stderr, "[RUNTIME_ERROR] %v\n", err)
	return ExitCodeForError(err)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeServeResult(stdout io.Writer, mode outputMode, res mount.ServeResult) error {
	switch mode {
	case outputJSON:
		return writeJSON(stdout, res)
	case outputQuiet:
		_, err := fmt.Fprintln(stdout, res.URL)
		return err
	default:
		if _, err := fmt.Fprintln(stdout, res.URL); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(stdout, "  nolive_url: %s\n", res.NoLiveURL); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(stdout, "  mount_id: %s\n", res.MountID); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(stdout, "  scope: %s\n", res.Scope); err != nil {
			return err
		}
		if res.SuggestedEntry != "" {
			if _, err := fmt.Fprintf(stdout, "  suggested_entry: %s\n", res.SuggestedEntry); err != nil {
				return err
			}
		}
		if res.Hint != "" {
			if _, err := fmt.Fprintf(stdout, "  hint: %s\n", res.Hint); err != nil {
				return err
			}
		}
		return nil
	}
}
