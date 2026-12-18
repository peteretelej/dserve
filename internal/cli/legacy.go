package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/peteretelej/dserve/v3/internal/render"
	"github.com/peteretelej/dserve/v3/internal/security"
	"github.com/peteretelej/dserve/v3/internal/tlsutil"
	"github.com/peteretelej/dserve/v3/internal/watch"
)

// Config holds runtime configuration for the legacy v3 foreground HTTP server.
type Config struct {
	Dir        string // directory to serve (default ".")
	Addr       string
	Timeout    time.Duration
	TLS        *TLSConfig
	Auth       *security.AuthCreds
	Compress   bool
	SPA        string // empty = disabled, otherwise fallback file
	LiveReload *watch.LegacyLiveReload
	Upload     *UploadConfig
	Zip        bool
	WebUI      bool
	Dotfiles   bool // show and allow access to dotfiles
}

// TLSConfig holds optional TLS certificate and key file paths for legacy mode.
type TLSConfig struct {
	Cert string
	Key  string
}

// UploadConfig holds upload directory and size limit settings for legacy mode.
type UploadConfig struct {
	Dir      string
	MaxBytes int64
}

type optStringFlag struct {
	defaultVal string
	val        string
	set        bool
}

func (f *optStringFlag) String() string { return f.val }

func (f *optStringFlag) IsBoolFlag() bool { return true }

func (f *optStringFlag) Set(s string) error {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "true":
		f.set = true
		f.val = f.defaultVal
	case "false":
		f.set = false
		f.val = ""
	default:
		f.set = true
		f.val = s
	}
	return nil
}

type cliOptions struct {
	dir       string
	port      int
	local     bool
	basicauth string
	timeout   time.Duration

	tlsEnabled bool
	certFile   string
	keyFile    string

	compress  bool
	spa       optStringFlag
	live      optStringFlag
	upload    bool
	uploadDir string
	maxSize   string
	zipDl     bool
	webUI     bool
	dotfiles  bool
}

func parseFlags(args []string) (*cliOptions, error) {
	return parseFlagsTo(args, io.Discard)
}

func parseFlagsTo(args []string, errOut io.Writer) (*cliOptions, error) {
	opts := &cliOptions{
		spa:  optStringFlag{defaultVal: "index.html"},
		live: optStringFlag{defaultVal: "*"},
	}

	fs := flag.NewFlagSet("dserve", flag.ContinueOnError)
	if errOut != nil {
		fs.SetOutput(errOut)
	}
	fs.StringVar(&opts.dir, "dir", "./", "directory to serve")
	fs.IntVar(&opts.port, "port", 9011, "port to serve on")
	fs.BoolVar(&opts.local, "local", false, "serve on localhost only")
	fs.StringVar(&opts.basicauth, "basicauth", "", "basic auth credentials (user:pass)")
	fs.DurationVar(&opts.timeout, "timeout", time.Minute*3, "server timeout")

	fs.BoolVar(&opts.tlsEnabled, "tls", false, "enable HTTPS")
	fs.StringVar(&opts.certFile, "tls-cert", "", "TLS certificate file")
	fs.StringVar(&opts.keyFile, "tls-key", "", "TLS key file")

	fs.BoolVar(&opts.compress, "compress", false, "enable gzip compression")
	fs.Var(&opts.spa, "spa", "enable SPA mode with fallback file (default: index.html if flag present)")
	fs.Var(&opts.live, "live", "enable live reload with watch pattern (default: * if flag present)")
	fs.BoolVar(&opts.upload, "upload", false, "enable file uploads")
	fs.StringVar(&opts.uploadDir, "upload-dir", "", "upload destination directory")
	fs.StringVar(&opts.maxSize, "max-size", "100MB", "maximum upload size")
	fs.BoolVar(&opts.zipDl, "zip", false, "enable directory download as zip")
	fs.BoolVar(&opts.webUI, "webui", false, "enable web UI for directory listing")
	fs.BoolVar(&opts.dotfiles, "dotfiles", false, "show and allow access to dotfiles (use with caution)")

	if err := fs.Parse(normalizeOptionalValueArgs(args)); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("unexpected trailing arguments: %s", strings.Join(fs.Args(), " ")),
			`use -dir <path> in legacy mode or "dserve up <path>" for v4 mode`,
		)
	}
	return opts, nil
}

// normalizeOptionalValueArgs folds space-separated values after --spa/--live
// into --flag=value form so IsBoolFlag supports both bare flags and legacy
// space-separated values without dropping trailing flags.
func normalizeOptionalValueArgs(args []string) []string {
	valueFlags := map[string]bool{
		"dir":        true,
		"port":       true,
		"basicauth":  true,
		"timeout":    true,
		"tls-cert":   true,
		"tls-key":    true,
		"upload-dir": true,
		"max-size":   true,
	}

	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			out = append(out, args[i:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" || strings.Contains(arg, "=") {
			out = append(out, arg)
			continue
		}

		name := strings.TrimPrefix(arg, "--")
		if name == arg {
			name = strings.TrimPrefix(arg, "-")
		}

		if valueFlags[name] {
			out = append(out, arg)
			if i+1 < len(args) {
				i++
				out = append(out, args[i])
			}
			continue
		}

		if (name == "spa" || name == "live") && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			out = append(out, arg+"="+args[i+1])
			i++
			continue
		}

		out = append(out, arg)
	}
	return out
}

func runLegacy(args []string, stdout, stderr io.Writer) int {
	opts, err := parseFlagsTo(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		var ce *security.CodedError
		if errors.As(err, &ce) {
			return writeError(stderr, err)
		}
		return 2
	}

	dirInfo, err := os.Stat(opts.dir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "dserve: %v\n", err)
		return 1
	}
	if !dirInfo.IsDir() {
		_, _ = fmt.Fprintf(stderr, "dserve: %s is not a directory\n", opts.dir)
		return 1
	}

	var addr string
	if opts.local {
		addr = "localhost"
	}

	authCreds, err := security.ParseBasicAuth(opts.basicauth)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}

	cfg := &Config{
		Dir:      opts.dir,
		Addr:     fmt.Sprintf("%s:%d", addr, opts.port),
		Timeout:  opts.timeout,
		Auth:     authCreds,
		Compress: opts.compress,
		Zip:      opts.zipDl,
		WebUI:    opts.webUI,
		Dotfiles: opts.dotfiles,
	}

	if cfg.Dotfiles {
		_, _ = fmt.Fprintln(stderr, "dserve: WARNING: dotfiles are visible and accessible - ensure no sensitive files are exposed")
	}

	if opts.tlsEnabled {
		cfg.TLS = &TLSConfig{Cert: opts.certFile, Key: opts.keyFile}
	}

	if opts.spa.set {
		cfg.SPA = opts.spa.val
	}

	if opts.live.set {
		lr, err := watch.NewLegacy(opts.live.val)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "dserve: Failed to initialize live reload: %v\n", err)
			return 1
		}
		if err := lr.Watch(cfg.Dir); err != nil {
			_ = lr.Close()
			_, _ = fmt.Fprintf(stderr, "dserve: Failed to watch directory: %v\n", err)
			return 1
		}
		lr.Start()
		defer func() { _ = lr.Close() }()
		cfg.LiveReload = lr
	}

	if opts.upload {
		maxBytes, err := render.ParseSize(opts.maxSize)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "dserve: invalid max-size: %v\n", err)
			return 1
		}
		dest := opts.uploadDir
		if dest == "" {
			dest = cfg.Dir
		}
		cfg.Upload = &UploadConfig{Dir: dest, MaxBytes: maxBytes}
	}

	protocol := "http"
	if cfg.TLS != nil {
		protocol = "https"
	}
	displayAddr := cfg.Addr
	allInterfaces := strings.HasPrefix(displayAddr, ":")
	if allInterfaces {
		displayAddr = "localhost" + displayAddr
	}
	if allInterfaces {
		_, _ = fmt.Fprintf(stdout, "Serving %s at %s://%s (all network interfaces; use -local for localhost only)\n", opts.dir, protocol, displayAddr)
	} else {
		_, _ = fmt.Fprintf(stdout, "Serving %s at %s://%s\n", opts.dir, protocol, displayAddr)
	}
	if cfg.LiveReload != nil {
		_, _ = fmt.Fprintf(stdout, "Live reload enabled, watching: %s\n", opts.live.val)
	}
	if cfg.Upload != nil {
		_, _ = fmt.Fprintf(stdout, "Uploads enabled (max: %s, dest: %s)\n", opts.maxSize, cfg.Upload.Dir)
	}
	if cfg.WebUI {
		_, _ = fmt.Fprintf(stdout, "Browse files: %s://%s/__browse/\n", protocol, displayAddr)
	}

	if err := Serve(cfg); err != nil {
		_, _ = fmt.Fprintf(stderr, "dserve: Server crashed: %v\n", err)
		return 1
	}
	return 0
}

// NewLegacyHandler builds the legacy v3 HTTP handler backed by policyFS and internal/render.
func NewLegacyHandler(cfg *Config) http.Handler {
	rootDir := cfg.Dir
	if rootDir == "" {
		rootDir = "."
	}

	pfs, err := security.NewLegacyPolicyFS(rootDir, cfg.Dotfiles)
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "invalid root directory", http.StatusInternalServerError)
		})
	}

	mux := http.NewServeMux()

	if cfg.LiveReload != nil {
		mux.Handle("/__livereload", cfg.LiveReload)
	}

	uploadEnabled := cfg.Upload != nil
	if uploadEnabled {
		mux.Handle("/__upload", render.UploadHandler(cfg.Upload.Dir, cfg.Upload.MaxBytes))
	}

	if cfg.Zip {
		mux.Handle("/__zip", render.ZipHandler(pfs))
	}

	if cfg.WebUI {
		browseHandler := http.StripPrefix("/__browse", render.UIHandler(pfs, render.UIOptions{
			BasePath:       "/__browse",
			ActionBase:     "",
			UploadEnabled:  uploadEnabled,
			ZipEnabled:     cfg.Zip,
			RenderMarkdown: false,
		}))
		if cfg.LiveReload != nil {
			browseHandler = watch.Middleware(browseHandler, "/__livereload", true)
		}
		mux.Handle("/__browse/", browseHandler)
	}

	fsHandler := render.NewMountHandler(render.MountHandlerConfig{
		PolicyFS:       pfs,
		RenderMarkdown: false,
		WebUIAtRoot:    false,
		Compress:       cfg.Compress,
		Live:           cfg.LiveReload != nil,
		EventsPath:     "/__livereload",
		SPAFallback:    cfg.SPA,
	})
	mux.Handle("/", fsHandler)

	// BasicAuth wraps the entire mux so every endpoint requires authentication.
	var handler http.Handler = mux
	if cfg.Auth != nil {
		handler = security.BasicAuthMiddleware(handler, cfg.Auth)
	}
	return handler
}

// Serve starts the legacy v3 foreground HTTP/HTTPS server.
func Serve(cfg *Config) error {
	svr := &http.Server{
		Addr:           cfg.Addr,
		Handler:        NewLegacyHandler(cfg),
		ReadTimeout:    cfg.Timeout,
		WriteTimeout:   cfg.Timeout * 2,
		IdleTimeout:    cfg.Timeout * 10,
		MaxHeaderBytes: 1 << 20,
	}

	if cfg.TLS != nil {
		cert, key := cfg.TLS.Cert, cfg.TLS.Key
		if cert == "" || key == "" {
			var err error
			cert, key, err = tlsutil.LoadOrGenerateCert()
			if err != nil {
				return fmt.Errorf("TLS setup failed: %w", err)
			}
		}
		return svr.ListenAndServeTLS(cert, key)
	}
	return svr.ListenAndServe()
}
