package mount

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/peteretelej/dserve/v4/internal/security"
)

const (
	serverReadHeaderTimeout = 10 * time.Second
	serverReadTimeout       = 30 * time.Second
	serverIdleTimeout       = 120 * time.Second
	serverMaxHeaderBytes    = 1 << 20

	ephemeralBindRetries = 5

	wsaeProtoNoSupport = syscall.Errno(10043)
	wsaeAFNoSupport    = syscall.Errno(10047)
	wsaeAddrNotAvail   = syscall.Errno(10049)
)

// DataPlaneServer runs a shared fixed-port HTTP server across dual-stack loopback listeners.
type DataPlaneServer struct {
	ipv4Ln       net.Listener
	ipv6Ln       net.Listener
	Port         int
	PortFallback bool
	srv          *http.Server
	wg           sync.WaitGroup

	mu      sync.Mutex
	started bool
	closed  bool
}

func newHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: serverReadHeaderTimeout,
		ReadTimeout:       serverReadTimeout,
		IdleTimeout:       serverIdleTimeout,
		MaxHeaderBytes:    serverMaxHeaderBytes,
		// WriteTimeout stays 0 because long-lived SSE streams manage deadlines via http.ResponseController.
		WriteTimeout: 0,
	}
}

// NewDataPlaneServer constructs a DataPlaneServer wrapping optional TLS on active listeners.
func NewDataPlaneServer(ipv4Ln, ipv6Ln net.Listener, boundPort int, portFallback bool, handler http.Handler, tlsCfg *tls.Config) *DataPlaneServer {
	if tlsCfg != nil {
		if ipv4Ln != nil {
			ipv4Ln = tls.NewListener(ipv4Ln, tlsCfg.Clone())
		}
		if ipv6Ln != nil {
			ipv6Ln = tls.NewListener(ipv6Ln, tlsCfg.Clone())
		}
	}
	return &DataPlaneServer{
		ipv4Ln:       ipv4Ln,
		ipv6Ln:       ipv6Ln,
		Port:         boundPort,
		PortFallback: portFallback,
		srv:          newHTTPServer(handler),
	}
}

// Start launches tracked serve goroutines for each bound loopback listener.
func (s *DataPlaneServer) Start() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.closed {
		return
	}
	s.started = true

	for _, ln := range []net.Listener{s.ipv4Ln, s.ipv6Ln} {
		if ln == nil {
			continue
		}
		s.wg.Add(1)
		go func(l net.Listener) {
			defer s.wg.Done()
			if err := s.srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("data plane server error on %s: %v", l.Addr(), err)
			}
		}(ln)
	}
}

// Shutdown gracefully drains the HTTP server and waits until all serve goroutines exit.
func (s *DataPlaneServer) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	wasStarted := s.started
	wasClosed := s.closed
	s.closed = true
	if !wasStarted {
		var firstErr error
		if !wasClosed {
			for _, ln := range []net.Listener{s.ipv4Ln, s.ipv6Ln} {
				if ln != nil {
					if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) && firstErr == nil {
						firstErr = err
					}
				}
			}
		}
		s.mu.Unlock()
		return firstErr
	}
	s.mu.Unlock()

	err := s.srv.Shutdown(ctx)
	if err != nil {
		_ = s.srv.Close()
	}
	s.wg.Wait()
	return err
}

// BindDualStack binds 127.0.0.1 and [::1] on the exact same port.
// When pinned is false, it probes port (defaulting to DefaultPort) through the fallback range,
// then falls back to an OS-chosen ephemeral port.
func BindDualStack(port int, pinned bool) (ipv4Ln, ipv6Ln net.Listener, boundPort int, fallback bool, err error) {
	if port < 0 || port > 65535 {
		return nil, nil, 0, false, security.NewError(
			security.CodeInvalidArgs,
			fmt.Sprintf("invalid port %d", port),
			"specify a port between 1 and 65535",
		)
	}

	if pinned {
		ln4, ln6, actual, bindErr := tryBindBoth(port)
		if bindErr != nil {
			return nil, nil, 0, false, security.WrapError(
				security.CodePortInUse,
				fmt.Sprintf("port %d is unavailable", port),
				"choose a different port or stop the conflicting process",
				bindErr,
			)
		}
		return ln4, ln6, actual, false, nil
	}

	basePort := port
	if basePort == 0 {
		basePort = DefaultPort
	}
	maxProbe := basePort + (FallbackPortMax - DefaultPort)
	if maxProbe > 65535 {
		maxProbe = 65535
	}

	var lastErr error
	for p := basePort; p <= maxProbe; p++ {
		ln4, ln6, actual, bindErr := tryBindBoth(p)
		if bindErr == nil {
			return ln4, ln6, actual, actual != basePort, nil
		}
		lastErr = bindErr
	}

	for range ephemeralBindRetries {
		ln4, ln6, actual, bindErr := tryBindBoth(0)
		if bindErr == nil {
			return ln4, ln6, actual, actual != basePort, nil
		}
		lastErr = bindErr
	}

	return nil, nil, 0, false, security.WrapError(
		security.CodePortInUse,
		"unable to bind any loopback port for data plane",
		"check local firewall or ephemeral port availability",
		lastErr,
	)
}

func tryBindBoth(p int) (net.Listener, net.Listener, int, error) {
	ln4, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(p)))
	if err != nil {
		return nil, nil, 0, err
	}

	tcpAddr, ok := ln4.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln4.Close()
		return nil, nil, 0, errors.New("unexpected non-TCP listener address")
	}
	actualPort := tcpAddr.Port

	ln6, err := net.Listen("tcp6", net.JoinHostPort("::1", strconv.Itoa(actualPort)))
	if err == nil {
		return ln4, ln6, actualPort, nil
	}
	if isIPv6Unavailable(err) {
		return ln4, nil, actualPort, nil
	}
	// Close IPv4 immediately on IPv6 address collision or unexpected error so both
	// available loopbacks always bind the exact same port.
	_ = ln4.Close()
	return nil, nil, 0, err
}

func isIPv6Unavailable(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	if runtime.GOOS == "windows" {
		return errno == wsaeAFNoSupport || errno == wsaeProtoNoSupport || errno == wsaeAddrNotAvail
	}
	return errno == syscall.EAFNOSUPPORT || errno == syscall.EPROTONOSUPPORT || errno == syscall.EADDRNOTAVAIL
}

// BindIsolated binds an ephemeral IPv4 loopback listener for a session-only isolated mount.
func BindIsolated() (net.Listener, int, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, 0, err
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return nil, 0, errors.New("unexpected non-TCP isolated listener address")
	}
	return ln, tcpAddr.Port, nil
}
