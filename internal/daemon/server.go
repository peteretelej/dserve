package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/peteretelej/dserve/v3/internal/mount"
	"github.com/peteretelej/dserve/v3/internal/security"
	"github.com/peteretelej/dserve/v3/internal/tlsutil"
	"github.com/peteretelej/dserve/v3/internal/watch"
)

const (
	controlReadHeaderTimeout = 10 * time.Second
	controlReadTimeout       = 10 * time.Second
	controlWriteTimeout      = 10 * time.Second
	controlIdleTimeout       = 60 * time.Second
	controlMaxHeaderBytes    = 1 << 20
	daemonShutdownTimeout    = 5 * time.Second
)

// ServerOptions configures the persistent background daemon server.
type ServerOptions struct {
	StateDir       string
	Version        string
	FlagPort       int
	FlagPortSet    bool
	ExitOnLockHeld bool
}

// RunServer executes the continuous dserve daemon lifecycle until ctx is canceled
// or an authenticated POST /_control/shutdown request is received.
func RunServer(ctx context.Context, opts ServerOptions) error {
	stateDir, err := resolveStateDir(opts.StateDir)
	if err != nil {
		return err
	}
	if err := security.EnsurePrivateDir(stateDir); err != nil {
		return err
	}

	logger, err := NewAuditLogger(stateDir)
	if err != nil {
		return err
	}
	defer func() { _ = logger.Close() }()

	lock, err := AcquireDaemonLock(stateDir)
	if err != nil {
		if errors.Is(err, ErrLockHeld) {
			if opts.ExitOnLockHeld {
				logger.Log("INFO", "daemon_lock_held", "message", "daemon already running; exiting")
				return nil
			}
			logger.Log("WARN", "daemon_lock_held", "message", "daemon already running")
			return ErrLockHeld
		}
		logger.Log("ERROR", "daemon_lock_failed", "error", err.Error())
		return err
	}
	defer func() { _ = lock.Close() }()

	cfg, err := LoadConfig(stateDir, opts.FlagPort, opts.FlagPortSet)
	if err != nil {
		logger.Log("ERROR", "config_load_failed", "error", err.Error())
		return err
	}

	scheme := "http"
	var tlsCfg *tls.Config
	if cfg.TLS.Enabled {
		certPath, keyPath := cfg.TLS.Cert, cfg.TLS.Key
		if certPath == "" && keyPath == "" {
			if opts.StateDir != "" {
				certPath, keyPath, err = tlsutil.LoadOrGenerateCertIn(filepath.Join(stateDir, "certs"))
			} else {
				certPath, keyPath, err = tlsutil.LoadOrGenerateCert()
			}
			if err != nil {
				logger.Log("ERROR", "tls_cert_init_failed", "error", err.Error())
				return fmt.Errorf("load or generate TLS certificate: %w", err)
			}
		}
		pair, pairErr := tls.LoadX509KeyPair(certPath, keyPath)
		if pairErr != nil {
			logger.Log("ERROR", "tls_keypair_failed", "cert", certPath, "key", keyPath, "error", pairErr.Error())
			return security.WrapError(
				security.CodeConfigInvalid,
				fmt.Sprintf("load TLS certificate/key: %v", pairErr),
				"verify tls.cert and tls.key point to a valid PEM certificate and private key",
				pairErr,
			)
		}
		tlsCfg = &tls.Config{
			Certificates: []tls.Certificate{pair},
			MinVersion:   tls.VersionTLS12,
		}
		scheme = "https"
	}

	salt, persistedMounts, quarantinedPath, err := LoadMountsFile(stateDir)
	if err != nil {
		logger.Log("ERROR", "mounts_load_failed", "error", err.Error())
		return err
	}
	if quarantinedPath != "" {
		logger.Log("WARN", "mounts_quarantined", "quarantined_path", quarantinedPath)
	}

	token, err := randomHex(32)
	if err != nil {
		logger.Log("ERROR", "token_gen_failed", "error", err.Error())
		return err
	}
	logger.RegisterSecret(token)

	instanceID, err := randomHex(16)
	if err != nil {
		logger.Log("ERROR", "instance_id_gen_failed", "error", err.Error())
		return err
	}

	ipv4Ln, ipv6Ln, boundPort, portFallback, err := mount.BindDualStack(cfg.Port, cfg.PortPinned)
	if err != nil {
		logger.Log("ERROR", "dataplane_bind_failed", "port", cfg.Port, "pinned", cfg.PortPinned, "error", err.Error())
		return err
	}

	ctrlLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = ipv4Ln.Close()
		if ipv6Ln != nil {
			_ = ipv6Ln.Close()
		}
		logger.Log("ERROR", "control_bind_failed", "error", err.Error())
		return fmt.Errorf("bind control plane listener: %w", err)
	}

	listenersOwned := false
	defer func() {
		if !listenersOwned {
			_ = ctrlLn.Close()
			_ = ipv4Ln.Close()
			if ipv6Ln != nil {
				_ = ipv6Ln.Close()
			}
		}
	}()

	controlAddr := ctrlLn.Addr().String()
	dataURL := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(cfg.Host, strconv.Itoa(boundPort)))
	logger.Log("INFO", "daemon_bound",
		"data_url", dataURL,
		"control_addr", controlAddr,
		"port_fallback", portFallback,
		"tls", cfg.TLS.Enabled,
	)

	hub := watch.NewWatchHub()
	hub.OnWarn = func(mountID, msg string) {
		logger.Log("WARN", "watch_cap", "mount_id", mountID, "message", msg)
	}

	reg := mount.NewRegistry(mount.RegistryConfig{
		HMACSalt:     salt,
		MaxShared:    cfg.MaxMounts,
		PolicyOpts:   security.PolicyOptions{AllowRoots: cfg.AllowRoots, StateDir: stateDir},
		AllowedHosts: cfg.AllowedHosts,
		URLCfg: mount.URLConfig{
			Scheme:        scheme,
			Host:          cfg.Host,
			Port:          boundPort,
			PublicBaseURL: cfg.PublicBaseURL,
		},
		Lifetime:     mount.LifetimeDaemon,
		PortFallback: portFallback,
		WatchHub:     hub,
		TLSConfig:    tlsCfg,
	})

	var persistMu sync.Mutex
	restored, pruned := reg.RestoreShared(persistedMounts)
	logger.Log("INFO", "mounts_restored", "restored", restored, "pruned", pruned)
	if pruned > 0 || quarantinedPath != "" {
		persistMu.Lock()
		saveErr := SaveMountsFile(stateDir, salt, reg.ExportShared())
		persistMu.Unlock()
		if saveErr != nil {
			logger.Log("ERROR", "mounts_cleanup_save_failed", "error", saveErr.Error())
			_ = reg.Close(context.Background())
			return saveErr
		}
	}

	startedAt := time.Now().UTC()
	shutdownCh := make(chan struct{}, 1)

	sharedHandler := mount.NewSharedHandler(reg, boundPort, cfg.AllowedHosts)
	dataPlane := mount.NewDataPlaneServer(ipv4Ln, ipv6Ln, boundPort, portFallback, sharedHandler, tlsCfg)

	ctrlHandler := newControlHandler(controlHandlerConfig{
		registry:     reg,
		stateDir:     stateDir,
		hmacSalt:     salt,
		persistMu:    &persistMu,
		logger:       logger,
		expectedHost: controlAddr,
		token:        token,
		pid:          os.Getpid(),
		instanceID:   instanceID,
		version:      opts.Version,
		dataURL:      dataURL,
		portFallback: portFallback,
		startedAt:    startedAt,
		shutdownCh:   shutdownCh,
	})
	ctrlSrv := &http.Server{
		Handler:           ctrlHandler,
		ReadHeaderTimeout: controlReadHeaderTimeout,
		ReadTimeout:       controlReadTimeout,
		WriteTimeout:      controlWriteTimeout,
		IdleTimeout:       controlIdleTimeout,
		MaxHeaderBytes:    controlMaxHeaderBytes,
	}

	listenersOwned = true
	dataPlane.Start()

	var ctrlWG sync.WaitGroup
	ctrlWG.Add(1)
	go func() {
		defer ctrlWG.Done()
		if serveErr := ctrlSrv.Serve(ctrlLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			logger.Log("ERROR", "control_server_error", "error", serveErr.Error())
			select {
			case shutdownCh <- struct{}{}:
			default:
			}
		}
	}()

	shutdownServers := func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), daemonShutdownTimeout)
		defer cancel()

		if err := ctrlSrv.Shutdown(shutdownCtx); err != nil {
			_ = ctrlSrv.Close()
		}
		ctrlWG.Wait()

		// Close WatchHub before dataPlane.Shutdown so active SSE streams exit immediately.
		_ = hub.Close()
		_ = dataPlane.Shutdown(shutdownCtx)
		_ = reg.Close(shutdownCtx)
	}

	state := DaemonState{
		PID:          os.Getpid(),
		InstanceID:   instanceID,
		Version:      opts.Version,
		ControlAddr:  controlAddr,
		DataURL:      dataURL,
		PortFallback: portFallback,
		Token:        token,
		StartedAt:    startedAt,
	}
	if err := WriteDaemonState(stateDir, state); err != nil {
		logger.Log("ERROR", "daemon_state_write_failed", "error", err.Error())
		shutdownServers()
		return err
	}

	logger.Log("INFO", "daemon_started",
		"pid", state.PID,
		"instance_id", instanceID,
		"version", opts.Version,
		"data_url", dataURL,
	)

	select {
	case <-ctx.Done():
	case <-shutdownCh:
	}

	shutdownServers()
	logger.Log("INFO", "daemon_stopped", "pid", state.PID, "instance_id", instanceID)

	if err := RemoveDaemonStateIfOwned(stateDir, state.PID); err != nil {
		logger.Log("WARN", "daemon_state_remove_failed", "error", err.Error())
	}
	_ = lock.Close()
	_ = logger.Close()
	return nil
}

func resolveStateDir(override string) (string, error) {
	if override != "" {
		return filepath.Abs(filepath.Clean(override))
	}
	return security.StateDir()
}
