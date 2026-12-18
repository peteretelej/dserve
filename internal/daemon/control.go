package daemon

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/peteretelej/dserve/v3/internal/mount"
	"github.com/peteretelej/dserve/v3/internal/security"
)

const (
	// MaxControlBodyBytes bounds control-plane JSON request payloads to 64 KiB.
	MaxControlBodyBytes int64 = 64 << 10
	// MaxControlConcurrentConns caps concurrent in-flight control-plane requests.
	MaxControlConcurrentConns = 32

	codeDaemonBusy = "DAEMON_BUSY"
)

// HealthResponse is returned by GET /_control/health.
type HealthResponse struct {
	PID          int       `json:"pid"`
	InstanceID   string    `json:"instance_id"`
	Version      string    `json:"version"`
	DataURL      string    `json:"data_url"`
	ControlAddr  string    `json:"control_addr"`
	PortFallback bool      `json:"port_fallback"`
	MountCount   int       `json:"mount_count"`
	StartedAt    time.Time `json:"started_at"`
}

// ListResponse is returned by GET /_control/mounts and SessionRuntime.List.
type ListResponse struct {
	Mounts   []mount.MountRecord `json:"mounts"`
	DataURL  string              `json:"data_url"`
	Lifetime string              `json:"lifetime"`
}

// TargetRequest addresses a specific mount or all mounts for DELETE /_control/mounts and POST /_control/reload.
type TargetRequest struct {
	Target string `json:"target,omitempty"`
	All    bool   `json:"all,omitempty"`
}

// StopResponse is returned by DELETE /_control/mounts and SessionRuntime.Stop.
type StopResponse struct {
	Stopped bool                `json:"stopped"`
	Removed []mount.MountRecord `json:"removed"`
}

// ReloadResponse is returned by POST /_control/reload and SessionRuntime.Reload.
type ReloadResponse struct {
	ClientsNotified int `json:"clients_notified"`
	Matched         int `json:"matched"`
}

// ShutdownRequest is accepted by POST /_control/shutdown.
type ShutdownRequest struct {
	OnlyIfIdle bool `json:"only_if_idle,omitempty"`
}

// ErrorResponse is the structured error wire payload for non-2xx control responses.
type ErrorResponse struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

type controlHandlerConfig struct {
	registry     *mount.Registry
	stateDir     string
	hmacSalt     []byte
	persistMu    *sync.Mutex
	logger       *AuditLogger
	expectedHost string
	token        string
	pid          int
	instanceID   string
	version      string
	dataURL      string
	portFallback bool
	startedAt    time.Time
	shutdownCh   chan struct{}
}

type controlAPI struct {
	cfg controlHandlerConfig

	lifecycleMu  sync.RWMutex
	shuttingDown bool
}

var forbiddenBrowserHeaders = []string{
	"Origin",
	"Sec-Fetch-Site",
	"Sec-Fetch-Mode",
	"Sec-Fetch-Dest",
	"Sec-Fetch-User",
	"Referer",
}

func newControlHandler(cfg controlHandlerConfig) http.Handler {
	if cfg.persistMu == nil {
		cfg.persistMu = &sync.Mutex{}
	}
	api := &controlAPI{cfg: cfg}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /_control/health", api.handleHealth)
	mux.HandleFunc("GET /_control/mounts", api.handleListMounts)
	mux.HandleFunc("POST /_control/mounts", api.handleServeMount)
	mux.HandleFunc("DELETE /_control/mounts", api.handleStopMounts)
	mux.HandleFunc("POST /_control/reload", api.handleReloadMounts)
	mux.HandleFunc("POST /_control/shutdown", api.handleShutdown)

	sem := make(chan struct{}, MaxControlConcurrentConns)
	base := controlAuthMiddleware(cfg.expectedHost, cfg.token, sem, mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if api.isShuttingDown() {
			w.Header().Set("Connection", "close")
		}
		base.ServeHTTP(w, r)
	})
}

func (a *controlAPI) isShuttingDown() bool {
	a.lifecycleMu.RLock()
	shuttingDown := a.shuttingDown
	a.lifecycleMu.RUnlock()
	return shuttingDown
}

func controlAuthMiddleware(expectedHost, token string, sem chan struct{}, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		if expectedHost == "" || r.Host != expectedHost {
			writeControlError(w, http.StatusMisdirectedRequest, security.CodePolicyDenied, "control plane requires exact loopback Host header", "")
			return
		}

		for _, h := range forbiddenBrowserHeaders {
			if len(r.Header.Values(h)) > 0 {
				writeControlError(w, http.StatusForbidden, security.CodePolicyDenied, fmt.Sprintf("browser header %s is forbidden on control plane", h), "")
				return
			}
		}

		authVals := r.Header.Values("Authorization")
		if len(authVals) != 1 {
			writeControlError(w, http.StatusUnauthorized, security.CodePolicyDenied, "missing or invalid bearer token", "")
			return
		}
		got, ok := strings.CutPrefix(authVals[0], "Bearer ")
		if !ok || token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			writeControlError(w, http.StatusUnauthorized, security.CodePolicyDenied, "missing or invalid bearer token", "")
			return
		}

		if sem != nil {
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			default:
				writeControlError(w, http.StatusServiceUnavailable, security.CodeDaemonUnavailable, "control plane concurrency limit reached", "retry the request shortly")
				return
			}
		}

		if r.Method == http.MethodPost || r.Method == http.MethodDelete {
			mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mediaType != "application/json" {
				writeControlError(w, http.StatusUnsupportedMediaType, security.CodeInvalidArgs, "control mutations require Content-Type: application/json", "")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, MaxControlBodyBytes)
		}

		next.ServeHTTP(w, r)
	})
}

func (a *controlAPI) handleHealth(w http.ResponseWriter, _ *http.Request) {
	if a.isShuttingDown() {
		w.Header().Set("Connection", "close")
	}
	resp := HealthResponse{
		PID:          a.cfg.pid,
		InstanceID:   a.cfg.instanceID,
		Version:      a.cfg.version,
		DataURL:      a.cfg.dataURL,
		ControlAddr:  a.cfg.expectedHost,
		PortFallback: a.cfg.portFallback,
		MountCount:   len(a.cfg.registry.List()),
		StartedAt:    a.cfg.startedAt,
	}
	writeControlJSON(w, http.StatusOK, resp)
}

func (a *controlAPI) handleListMounts(w http.ResponseWriter, _ *http.Request) {
	mounts := a.cfg.registry.List()
	if mounts == nil {
		mounts = []mount.MountRecord{}
	}
	writeControlJSON(w, http.StatusOK, ListResponse{
		Mounts:   mounts,
		DataURL:  a.cfg.dataURL,
		Lifetime: mount.LifetimeDaemon,
	})
}

func (a *controlAPI) handleServeMount(w http.ResponseWriter, r *http.Request) {
	var req mount.ServeRequest
	if !decodeControlJSON(w, r, &req, false) {
		return
	}

	willPersist := !((req.Isolated != nil && *req.Isolated) || (req.SPA != nil && *req.SPA)) &&
		a.cfg.stateDir != "" && len(a.cfg.hmacSalt) == hmacSaltBytes

	var backup mount.SharedBackup
	if willPersist {
		a.cfg.persistMu.Lock()
		backup = a.cfg.registry.BackupShared()
	}

	a.lifecycleMu.RLock()
	if a.shuttingDown {
		a.lifecycleMu.RUnlock()
		if willPersist {
			a.cfg.persistMu.Unlock()
		}
		w.Header().Set("Connection", "close")
		writeControlError(w, http.StatusServiceUnavailable, security.CodeDaemonUnavailable, "daemon is shutting down", "retry the request once the daemon restarts")
		return
	}
	res, err := a.cfg.registry.Serve(req)
	a.lifecycleMu.RUnlock()

	if err != nil {
		if willPersist {
			a.cfg.persistMu.Unlock()
		}
		writeMappedControlError(w, err)
		return
	}

	if willPersist && !res.Isolated {
		snapshot := a.cfg.registry.ExportShared()
		saveErr := SaveMountsFile(a.cfg.stateDir, a.cfg.hmacSalt, snapshot)
		if saveErr != nil {
			a.cfg.registry.RestoreSharedBackup(backup)
			a.cfg.persistMu.Unlock()
			a.log("ERROR", "persist_mounts_failed", "mount_id", res.MountID, "error", saveErr.Error())
			writeControlError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to persist mounts state", "check state directory permissions and disk space")
			return
		}
	}
	if willPersist {
		a.cfg.persistMu.Unlock()
	}

	canonicalPath := req.Path
	if recs, recErr := a.cfg.registry.ResolveTarget(res.MountID); recErr == nil && len(recs) == 1 {
		canonicalPath = recs[0].CanonicalPath
	}
	a.log("INFO", "mount_serve",
		"mount_id", res.MountID,
		"path", canonicalPath,
		"scope", res.Scope,
		"isolated", res.Isolated,
		"reused", res.Reused,
	)

	writeControlJSON(w, http.StatusOK, res)
}

func (a *controlAPI) handleStopMounts(w http.ResponseWriter, r *http.Request) {
	var req TargetRequest
	if !decodeControlJSON(w, r, &req, false) {
		return
	}

	canPersist := a.cfg.stateDir != "" && len(a.cfg.hmacSalt) == hmacSaltBytes
	var backup mount.SharedBackup
	if canPersist {
		a.cfg.persistMu.Lock()
		backup = a.cfg.registry.BackupShared()
	}

	removed, err := a.cfg.registry.Remove(req.Target, req.All)
	if err != nil {
		if canPersist {
			a.cfg.persistMu.Unlock()
		}
		if security.CodeOf(err) == security.CodeNotFound {
			writeControlJSON(w, http.StatusOK, StopResponse{
				Stopped: false,
				Removed: []mount.MountRecord{},
			})
			return
		}
		writeMappedControlError(w, err)
		return
	}

	sharedRemoved := false
	for _, m := range removed {
		if !m.Isolated {
			sharedRemoved = true
			break
		}
	}
	if sharedRemoved && canPersist {
		snapshot := a.cfg.registry.ExportShared()
		saveErr := SaveMountsFile(a.cfg.stateDir, a.cfg.hmacSalt, snapshot)
		if saveErr != nil {
			a.cfg.registry.RestoreSharedBackup(backup)
			a.cfg.persistMu.Unlock()
			a.log("ERROR", "persist_mounts_failed", "action", "stop", "error", saveErr.Error())
			writeControlError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "failed to persist mounts state", "check state directory permissions and disk space")
			return
		}
	}
	if canPersist {
		a.cfg.persistMu.Unlock()
	}

	if removed == nil {
		removed = []mount.MountRecord{}
	}
	a.log("INFO", "mount_stop", "target", req.Target, "all", req.All, "removed", len(removed))
	writeControlJSON(w, http.StatusOK, StopResponse{
		Stopped: len(removed) > 0,
		Removed: removed,
	})
}

func (a *controlAPI) handleReloadMounts(w http.ResponseWriter, r *http.Request) {
	var req TargetRequest
	if !decodeControlJSON(w, r, &req, false) {
		return
	}

	notified, matched, err := a.cfg.registry.Reload(req.Target, req.All)
	if err != nil {
		writeMappedControlError(w, err)
		return
	}

	a.log("INFO", "mount_reload", "target", req.Target, "all", req.All, "matched", matched, "clients_notified", notified)
	writeControlJSON(w, http.StatusOK, ReloadResponse{
		ClientsNotified: notified,
		Matched:         matched,
	})
}

func (a *controlAPI) handleShutdown(w http.ResponseWriter, r *http.Request) {
	var req ShutdownRequest
	if !decodeControlJSON(w, r, &req, true) {
		return
	}

	a.lifecycleMu.Lock()
	if req.OnlyIfIdle && len(a.cfg.registry.List()) > 0 {
		a.lifecycleMu.Unlock()
		writeControlError(w, http.StatusConflict, codeDaemonBusy, "daemon has active mounts", "stop active mounts or run 'dserve daemon restart'")
		return
	}
	a.shuttingDown = true
	a.lifecycleMu.Unlock()

	a.log("INFO", "shutdown_requested", "only_if_idle", req.OnlyIfIdle)
	w.Header().Set("Connection", "close")
	writeControlJSON(w, http.StatusOK, map[string]bool{"shutting_down": true})

	if a.cfg.shutdownCh != nil {
		select {
		case a.cfg.shutdownCh <- struct{}{}:
		default:
		}
	}
}

func (a *controlAPI) log(level, event string, kv ...any) {
	if a.cfg.logger != nil {
		a.cfg.logger.Log(level, event, kv...)
	}
}

func decodeControlJSON[T any](w http.ResponseWriter, r *http.Request, dst *T, allowEmpty bool) bool {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeControlError(w, http.StatusRequestEntityTooLarge, security.CodeInvalidArgs, "control request body exceeds 64KiB limit", "")
			return false
		}
		writeControlError(w, http.StatusBadRequest, security.CodeInvalidArgs, fmt.Sprintf("read request body: %v", err), "")
		return false
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		if allowEmpty {
			return true
		}
		writeControlError(w, http.StatusBadRequest, security.CodeInvalidArgs, "request body must be a JSON object", "")
		return false
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var ptr *T
	if err := dec.Decode(&ptr); err != nil {
		writeControlError(w, http.StatusBadRequest, security.CodeInvalidArgs, fmt.Sprintf("invalid JSON body: %v", err), "")
		return false
	}
	if ptr == nil {
		writeControlError(w, http.StatusBadRequest, security.CodeInvalidArgs, "request body must be a JSON object", "")
		return false
	}

	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		writeControlError(w, http.StatusBadRequest, security.CodeInvalidArgs, "unexpected trailing content after JSON object", "")
		return false
	}

	*dst = *ptr
	return true
}

func writeMappedControlError(w http.ResponseWriter, err error) {
	var ce *security.CodedError
	if errors.As(err, &ce) {
		writeControlError(w, httpStatusForCode(ce.Code), ce.Code, ce.Message, ce.Hint)
		return
	}
	writeControlError(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error(), "")
}

func httpStatusForCode(code string) int {
	switch code {
	case security.CodeInvalidPath, security.CodeInvalidArgs:
		return http.StatusBadRequest
	case security.CodePolicyDenied:
		return http.StatusForbidden
	case security.CodeNotFound:
		return http.StatusNotFound
	case security.CodeNameConflict, security.CodeAmbiguousTarget, security.CodePortInUse, codeDaemonBusy:
		return http.StatusConflict
	case security.CodeConfigInvalid:
		return http.StatusUnprocessableEntity
	case security.CodeDaemonUnavailable:
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

func writeControlError(w http.ResponseWriter, status int, code, message, hint string) {
	writeControlJSON(w, status, ErrorResponse{
		Code:    code,
		Message: message,
		Hint:    hint,
	})
}

func writeControlJSON(w http.ResponseWriter, status int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, `{"code":"INTERNAL_ERROR","message":"marshal response failed"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
