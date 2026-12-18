package main

import (
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/peteretelej/dserve/v3/internal/tlsutil"
	"github.com/peteretelej/dserve/v3/internal/watch"
)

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
	opts := &cliOptions{
		spa:  optStringFlag{defaultVal: "index.html"},
		live: optStringFlag{defaultVal: "*"},
	}

	fs := flag.NewFlagSet("dserve", flag.ContinueOnError)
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

func main() {
	opts, err := parseFlags(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	log.SetPrefix("dserve: ")

	dirInfo, err := os.Stat(opts.dir)
	if err != nil {
		log.Fatal(err)
	}
	if !dirInfo.IsDir() {
		log.Fatalf("%s is not a directory", opts.dir)
	}

	var addr string
	if opts.local {
		addr = "localhost"
	}

	authCreds, err := parseBasicAuth(opts.basicauth)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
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
		log.Println("WARNING: dotfiles are visible and accessible - ensure no sensitive files are exposed")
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
			log.Fatalf("Failed to initialize live reload: %v", err)
		}
		if err := lr.Watch(cfg.Dir); err != nil {
			_ = lr.Close()
			log.Fatalf("Failed to watch directory: %v", err)
		}
		lr.Start()
		defer lr.Close()
		cfg.LiveReload = lr
	}

	if opts.upload {
		maxBytes, err := parseSize(opts.maxSize)
		if err != nil {
			log.Fatalf("invalid max-size: %v", err)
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
		fmt.Printf("Serving %s at %s://%s (all network interfaces; use -local for localhost only)\n", opts.dir, protocol, displayAddr)
	} else {
		fmt.Printf("Serving %s at %s://%s\n", opts.dir, protocol, displayAddr)
	}
	if cfg.LiveReload != nil {
		fmt.Printf("Live reload enabled, watching: %s\n", opts.live.val)
	}
	if cfg.Upload != nil {
		fmt.Printf("Uploads enabled (max: %s, dest: %s)\n", opts.maxSize, cfg.Upload.Dir)
	}
	if cfg.WebUI {
		fmt.Printf("Browse files: %s://%s/__browse/\n", protocol, displayAddr)
	}

	if err := Serve(cfg); err != nil {
		log.Fatalf("Server crashed: %v", err)
	}
}

func newHandler(cfg *Config) http.Handler {
	rootDir := cfg.Dir
	if rootDir == "" {
		rootDir = "."
	}

	mux := http.NewServeMux()

	if cfg.LiveReload != nil {
		mux.Handle("/__livereload", cfg.LiveReload)
	}

	uploadEnabled := cfg.Upload != nil
	if uploadEnabled {
		mux.Handle("/__upload", uploadHandler(cfg.Upload.Dir, cfg.Upload.MaxBytes))
	}

	if cfg.Zip {
		mux.Handle("/__zip", zipHandler(rootDir, cfg.Dotfiles))
	}

	if cfg.WebUI {
		browseHandler := http.StripPrefix("/__browse", uiHandler(rootDir, "/__browse", uploadEnabled, cfg.Zip, cfg.Dotfiles))
		if cfg.LiveReload != nil {
			browseHandler = watch.Middleware(browseHandler, "/__livereload", true)
		}
		mux.Handle("/__browse/", browseHandler)
	}

	var fsHandler http.Handler
	if cfg.Dotfiles {
		fsHandler = http.FileServer(http.Dir(rootDir))
	} else {
		fsHandler = hideRootDotfiles(http.FileServer(dotfileHidingFS{http.Dir(rootDir)}))
	}

	// Static chain from innermost to outermost:
	// fileServer -> spaMiddleware -> watch.Middleware -> gzipMiddleware.
	if cfg.SPA != "" {
		fsHandler = spaMiddleware(fsHandler, rootDir, cfg.SPA, cfg.Dotfiles)
	}

	if cfg.LiveReload != nil {
		fsHandler = watch.Middleware(fsHandler, "/__livereload", true)
	}

	if cfg.Compress {
		fsHandler = gzipMiddleware(fsHandler)
	}

	mux.Handle("/", fsHandler)

	// BasicAuth wraps the entire mux so every endpoint requires authentication.
	var handler http.Handler = mux
	if cfg.Auth != nil {
		handler = basicAuthMiddleware(handler, cfg.Auth)
	}
	return handler
}

func Serve(cfg *Config) error {
	svr := &http.Server{
		Addr:           cfg.Addr,
		Handler:        newHandler(cfg),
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

func basicAuthMiddleware(next http.Handler, creds *AuthCreds) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !validBasicAuth(r, creds) {
			w.Header().Set("WWW-Authenticate", `Basic realm="dserve Basic Authentication"`)
			http.Error(w, "Not Authorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func hideRootDotfiles(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.ContainsAny(r.URL.Path, "\\\x00") {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
		if strings.HasPrefix(path.Clean("/"+r.URL.Path), "/.") {
			http.Error(w, "access to dotfiles in root directory is forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// dotfileHidingFS wraps http.FileSystem to hide dotfiles from root directory listings
type dotfileHidingFS struct {
	fs http.FileSystem
}

func (dfs dotfileHidingFS) Open(name string) (http.File, error) {
	f, err := dfs.fs.Open(name)
	if err != nil {
		return nil, err
	}
	return dotfileHidingFile{f, name == "/" || name == ""}, nil
}

type dotfileHidingFile struct {
	http.File
	isRoot bool
}

func (f dotfileHidingFile) Readdir(n int) ([]os.FileInfo, error) {
	files, err := f.File.Readdir(n)
	if err != nil || !f.isRoot {
		return files, err
	}
	filtered := files[:0]
	for _, fi := range files {
		if !strings.HasPrefix(fi.Name(), ".") {
			filtered = append(filtered, fi)
		}
	}
	return filtered, nil
}

type AuthCreds struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func parseBasicAuth(bAuth string) (*AuthCreds, error) {
	if bAuth == "" {
		return nil, nil
	}
	i := strings.Index(bAuth, ":")
	if i < 3 || i >= len(bAuth)-1 {
		return nil, errors.New("invalid basicauth flag value: value should be USERNAME:PASSWORD, e.g. dserve -basicauth admin:passw0rd")
	}
	return &AuthCreds{
		Username: bAuth[:i],
		Password: bAuth[i+1:],
	}, nil
}

func validBasicAuth(r *http.Request, creds *AuthCreds) bool {
	if creds == nil {
		return false
	}
	u, p, ok := r.BasicAuth()
	if !ok {
		return false
	}
	userMatch := subtle.ConstantTimeCompare([]byte(u), []byte(creds.Username))
	passMatch := subtle.ConstantTimeCompare([]byte(p), []byte(creds.Password))
	return (userMatch & passMatch) == 1
}
