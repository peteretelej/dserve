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

	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", clean).Start()
	case "darwin":
		return exec.Command("open", clean).Start()
	case "linux", "freebsd":
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return fmt.Errorf("no display environment (DISPLAY and WAYLAND_DISPLAY are unset); open %s manually", clean)
		}
		return exec.Command("xdg-open", clean).Start()
	default:
		return fmt.Errorf("browser launch is not supported on %s; open %s manually", runtime.GOOS, clean)
	}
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
