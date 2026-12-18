package cli

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"unicode"

	"github.com/peteretelej/dserve/v3/internal/security"
)

// OpenBrowser opens an http:// or https:// URL in the OS default browser using fixed-binary
// argv execution without shell interpolation.
func OpenBrowser(rawURL string) error {
	clean, err := validateBrowserURL(rawURL)
	if err != nil {
		return err
	}

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", clean)
	case "darwin":
		cmd = exec.Command("open", clean)
	case "linux", "freebsd":
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return fmt.Errorf("no display environment (DISPLAY and WAYLAND_DISPLAY are unset); open %s manually", clean)
		}
		cmd = exec.Command("xdg-open", clean)
	default:
		return fmt.Errorf("browser launch is not supported on %s; open %s manually", runtime.GOOS, clean)
	}

	_, err = startAndReap(cmd)
	return err
}

func startAndReap(cmd *exec.Cmd) (<-chan struct{}, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = cmd.Wait()
	}()
	return done, nil
}

func validateBrowserURL(rawURL string) (string, error) {
	if rawURL == "" || hasUnsafeBrowserURLChar(rawURL) {
		return "", security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("invalid browser URL %q", rawURL),
			"provide a valid http:// or https:// URL without quotes, whitespace, or control characters",
		)
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("refusing to open non-http(s) URL %q", rawURL),
			"only http:// and https:// URLs with a host can be opened",
		)
	}
	clean := u.String()
	if hasUnsafeBrowserURLChar(clean) {
		return "", security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("invalid browser URL %q", rawURL),
			"provide a valid http:// or https:// URL without quotes, whitespace, or control characters",
		)
	}
	return clean, nil
}

func hasUnsafeBrowserURLChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '"' || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}
