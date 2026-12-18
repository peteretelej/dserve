package mount

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base32"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peteretelej/dserve/v4/internal/security"
	"github.com/peteretelej/dserve/v4/internal/watch"
)

const isolatedShutdownTimeout = 3 * time.Second

// RegistryConfig configures a thread-safe mount Registry.
type RegistryConfig struct {
	HMACSalt     []byte
	MaxShared    int
	MaxIsolated  int
	PolicyOpts   security.PolicyOptions
	AllowedHosts []string
	URLCfg       URLConfig
	Lifetime     string
	PortFallback bool
	WatchHub     *watch.WatchHub
	TLSConfig    *tls.Config
}

type mountEntry struct {
	id           string
	name         string
	target       security.MountTarget
	policyFS     security.PolicyFS
	isolated     bool
	isolatedPort int
	isolatedAddr string
	isolatedSrv  *http.Server
	isolatedWG   *sync.WaitGroup
	live         bool
	spa          bool
	zip          bool
	createdAt    time.Time
	updatedAt    time.Time
	lastUsedAt   time.Time
}

type mountDispatchSnapshot struct {
	id       string
	scope    security.Scope
	fileBase string
	policyFS security.PolicyFS
	live     bool
	spa      bool
	zip      bool
}

// Registry manages active shared and isolated mounts with deterministic HMAC IDs,
// bounded LRU eviction, and uniform watch/listener lifecycle management.
type Registry struct {
	cfg     RegistryConfig
	salt    []byte
	urlCfg  URLConfig
	tlsCfg  *tls.Config
	hub     *watch.WatchHub
	watchMu sync.Mutex

	mu     sync.RWMutex
	closed bool
	mounts map[string]*mountEntry
}

// NewRegistry creates a new Registry applying safe defaults for omitted configuration fields.
func NewRegistry(cfg RegistryConfig) *Registry {
	salt := bytes.Clone(cfg.HMACSalt)
	if len(salt) == 0 {
		salt = make([]byte, 32)
		_, _ = rand.Read(salt)
	}
	if cfg.MaxShared <= 0 {
		cfg.MaxShared = DefaultMaxSharedMounts
	}
	if cfg.MaxIsolated <= 0 {
		cfg.MaxIsolated = DefaultMaxIsolatedMounts
	}
	if cfg.Lifetime == "" {
		cfg.Lifetime = LifetimeDaemon
	}
	cfg.AllowedHosts = slices.Clone(cfg.AllowedHosts)
	cfg.PolicyOpts.AllowRoots = slices.Clone(cfg.PolicyOpts.AllowRoots)

	hub := cfg.WatchHub
	if hub == nil {
		hub = watch.NewWatchHub()
	}

	var tlsCopy *tls.Config
	if cfg.TLSConfig != nil {
		tlsCopy = cfg.TLSConfig.Clone()
	}

	urlCfg := normalizeURLConfig(cfg.URLCfg, tlsCopy != nil)
	cfg.URLCfg = urlCfg
	cfg.HMACSalt = nil
	cfg.WatchHub = nil
	cfg.TLSConfig = nil

	return &Registry{
		cfg:    cfg,
		salt:   salt,
		urlCfg: urlCfg,
		tlsCfg: tlsCopy,
		hub:    hub,
		mounts: make(map[string]*mountEntry),
	}
}

// ComputeMountID derives a deterministic 128-bit lowercase RFC 4648 base32 mount ID (26 chars).
func ComputeMountID(salt []byte, canonicalPath string) string {
	mac := hmac.New(sha256.New, salt)
	mac.Write([]byte(canonicalPath))
	sum := mac.Sum(nil)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:16]))
}

func computeIsolatedMountID(salt []byte, canonicalPath string) string {
	return ComputeMountID(salt, "isolated\x00"+canonicalPath)
}

func watchSpecFor(id string, target security.MountTarget) watch.MountSpec {
	return watch.MountSpec{
		ID:           id,
		CanonicalDir: target.CanonicalDir,
		FileBase:     target.FileBase,
	}
}

func (r *Registry) syncWatch(id string) {
	r.watchMu.Lock()
	defer r.watchMu.Unlock()

	r.mu.RLock()
	m, ok := r.mounts[id]
	shouldWatch := ok && m.live && !r.closed
	var spec watch.MountSpec
	if shouldWatch {
		spec = watchSpecFor(id, m.target)
	}
	r.mu.RUnlock()

	if shouldWatch {
		r.hub.Register(spec)
	} else {
		r.hub.Unregister(id)
	}
}

func (r *Registry) mountLifetime(isolated bool) string {
	if isolated {
		return LifetimeSession
	}
	return r.cfg.Lifetime
}

func (r *Registry) publicBasePathPrefix() string {
	return publicBasePathPrefix(r.urlCfg.PublicBaseURL)
}

func (r *Registry) sharedSnapshot(id string) (mountDispatchSnapshot, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	m, ok := r.mounts[id]
	if !ok || m.isolated {
		return mountDispatchSnapshot{}, false
	}
	return mountDispatchSnapshot{
		id:       m.id,
		scope:    m.target.Scope,
		fileBase: m.target.FileBase,
		policyFS: m.policyFS,
		live:     m.live,
		spa:      m.spa,
		zip:      m.zip,
	}, true
}

func (r *Registry) isolatedSnapshot(id string) (mountDispatchSnapshot, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	m, ok := r.mounts[id]
	if !ok || !m.isolated {
		return mountDispatchSnapshot{}, false
	}
	return mountDispatchSnapshot{
		id:       m.id,
		scope:    m.target.Scope,
		fileBase: m.target.FileBase,
		policyFS: m.policyFS,
		live:     m.live,
		spa:      m.spa,
		zip:      m.zip,
	}, true
}

func (r *Registry) snapshotLocked(m *mountEntry) MountRecord {
	mountURL, noLiveURL, basePath := buildMountURLs(
		r.urlCfg,
		m.id,
		m.target.Scope,
		m.target.FileBase,
		m.isolated,
		m.isolatedPort,
		"",
		"",
		"",
	)
	return MountRecord{
		ID:            m.id,
		Name:          m.name,
		URL:           mountURL,
		NoLiveURL:     noLiveURL,
		BasePath:      basePath,
		Lifetime:      r.mountLifetime(m.isolated),
		CanonicalDir:  m.target.CanonicalDir,
		CanonicalPath: m.target.CanonicalPath,
		Scope:         m.target.Scope,
		FileBase:      m.target.FileBase,
		Isolated:      m.isolated,
		IsolatedAddr:  m.isolatedAddr,
		Live:          m.live,
		SPA:           m.spa,
		Zip:           m.zip,
		CreatedAt:     m.createdAt,
		UpdatedAt:     m.updatedAt,
		LastUsedAt:    m.lastUsedAt,
	}
}

// Serve validates and registers or reuses a shared or isolated mount.
func (r *Registry) Serve(req ServeRequest) (ServeResult, error) {
	live := true
	if req.Live != nil {
		live = *req.Live
	}
	spa := false
	if req.SPA != nil {
		spa = *req.SPA
	}
	zip := false
	if req.Zip != nil {
		zip = *req.Zip
	}
	if spa && req.Isolated != nil && !*req.Isolated {
		return ServeResult{}, security.NewError(
			security.CodeInvalidArgs,
			"spa: true requires isolated: true",
			"omit isolated or set isolated: true when enabling SPA mode",
		)
	}
	isolated := spa || (req.Isolated != nil && *req.Isolated)

	target, err := security.ResolveAndValidateMount(req.Path, r.cfg.PolicyOpts)
	if err != nil {
		return ServeResult{}, err
	}

	if target.Scope == security.ScopeFile && (spa || zip) {
		return ServeResult{}, security.NewError(
			security.CodeInvalidArgs,
			"single-file mounts cannot enable spa or zip mode",
			"serve the parent directory instead",
		)
	}

	cleanEntry, fragment, query, err := ValidateEntry(target, req.Entry)
	if err != nil {
		return ServeResult{}, err
	}

	hint, suggestedEntry := computeHints(target, cleanEntry)
	entryStr := formatEntry(cleanEntry, query, fragment)

	var id string
	if isolated {
		id = computeIsolatedMountID(r.salt, target.CanonicalPath)
	} else {
		id = ComputeMountID(r.salt, target.CanonicalPath)
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return ServeResult{}, security.NewError(security.CodeDaemonUnavailable, "mount registry is closed", "")
	}

	if err := r.checkNameConflictLocked(req.Name, id); err != nil {
		r.mu.Unlock()
		return ServeResult{}, err
	}

	if existing, exists := r.mounts[id]; exists {
		res, watchChanged := r.reuseMountLocked(existing, target, req, cleanEntry, query, fragment, entryStr, hint, suggestedEntry)
		r.mu.Unlock()
		if watchChanged {
			r.syncWatch(id)
		}
		return res, nil
	}

	if !isolated {
		now := time.Now().UTC()
		evictedIDs := r.evictSharedIfNeededLocked()
		entry := &mountEntry{
			id:         id,
			name:       req.Name,
			target:     target,
			policyFS:   security.NewPolicyFS(target, false),
			isolated:   false,
			live:       live,
			spa:        false,
			zip:        zip,
			createdAt:  now,
			updatedAt:  now,
			lastUsedAt: now,
		}
		r.mounts[id] = entry
		res := r.buildServeResult(entry, cleanEntry, query, fragment, entryStr, false, hint, suggestedEntry)
		r.mu.Unlock()

		for _, evID := range evictedIDs {
			r.syncWatch(evID)
		}
		if live {
			r.syncWatch(id)
		}
		return res, nil
	}

	if r.countIsolatedLocked() >= r.cfg.MaxIsolated {
		r.mu.Unlock()
		return ServeResult{}, security.NewError(
			security.CodePortInUse,
			fmt.Sprintf("maximum isolated mounts (%d) reached", r.cfg.MaxIsolated),
			"stop unused isolated mounts with down before starting another",
		)
	}
	r.mu.Unlock()

	ln, isolatedPort, err := BindIsolated()
	if err != nil {
		return ServeResult{}, security.WrapError(
			security.CodePortInUse,
			"failed to bind ephemeral port for isolated mount",
			"check local loopback port availability",
			err,
		)
	}

	serveLn := ln
	if r.tlsCfg != nil {
		serveLn = tls.NewListener(ln, r.tlsCfg.Clone())
	}
	isoHandler := newIsolatedHandler(r, id, isolatedPort, r.cfg.AllowedHosts, r.hub)
	isoSrv := newHTTPServer(isoHandler)

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = ln.Close()
		return ServeResult{}, security.NewError(security.CodeDaemonUnavailable, "mount registry is closed", "")
	}
	if err := r.checkNameConflictLocked(req.Name, id); err != nil {
		r.mu.Unlock()
		_ = ln.Close()
		return ServeResult{}, err
	}
	if existing, exists := r.mounts[id]; exists {
		res, watchChanged := r.reuseMountLocked(existing, target, req, cleanEntry, query, fragment, entryStr, hint, suggestedEntry)
		r.mu.Unlock()
		_ = ln.Close()
		if watchChanged {
			r.syncWatch(id)
		}
		return res, nil
	}
	if r.countIsolatedLocked() >= r.cfg.MaxIsolated {
		r.mu.Unlock()
		_ = ln.Close()
		return ServeResult{}, security.NewError(
			security.CodePortInUse,
			fmt.Sprintf("maximum isolated mounts (%d) reached", r.cfg.MaxIsolated),
			"stop unused isolated mounts with down before starting another",
		)
	}

	now := time.Now().UTC()
	wg := &sync.WaitGroup{}
	entry := &mountEntry{
		id:           id,
		name:         req.Name,
		target:       target,
		policyFS:     security.NewPolicyFS(target, false),
		isolated:     true,
		isolatedPort: isolatedPort,
		isolatedAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(isolatedPort)),
		isolatedSrv:  isoSrv,
		isolatedWG:   wg,
		live:         live,
		spa:          spa,
		zip:          zip,
		createdAt:    now,
		updatedAt:    now,
		lastUsedAt:   now,
	}
	r.mounts[id] = entry
	wg.Add(1)
	go func(srv *http.Server, l net.Listener, w *sync.WaitGroup) {
		defer w.Done()
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("isolated mount server error on %s: %v", l.Addr(), err)
		}
	}(isoSrv, serveLn, wg)

	res := r.buildServeResult(entry, cleanEntry, query, fragment, entryStr, false, hint, suggestedEntry)
	r.mu.Unlock()

	if live {
		r.syncWatch(id)
	}
	return res, nil
}

func (r *Registry) checkNameConflictLocked(name, targetID string) error {
	if name == "" {
		return nil
	}
	for _, m := range r.mounts {
		if m.name == name && m.id != targetID {
			return security.NewError(
				security.CodeNameConflict,
				fmt.Sprintf("mount name %q is already in use by mount %s (%s)", name, m.id, m.target.CanonicalPath),
				"choose a unique name or remove the existing mount first",
			)
		}
	}
	return nil
}

func (r *Registry) reuseMountLocked(existing *mountEntry, target security.MountTarget, req ServeRequest, cleanEntry, query, fragment, entryStr, hint, suggestedEntry string) (ServeResult, bool) {
	now := time.Now().UTC()
	existing.lastUsedAt = now
	existing.updatedAt = now
	if req.Name != "" {
		existing.name = req.Name
	}

	targetChanged := existing.target.Scope != target.Scope ||
		existing.target.CanonicalDir != target.CanonicalDir ||
		existing.target.FileBase != target.FileBase ||
		existing.target.HomeDir != target.HomeDir ||
		existing.target.StateDir != target.StateDir
	if targetChanged {
		existing.target = target
		existing.policyFS = security.NewPolicyFS(target, false)
		if target.Scope == security.ScopeFile {
			existing.zip = false
			existing.spa = false
		}
	}

	prevLive := existing.live
	if req.Live != nil {
		existing.live = *req.Live
	}
	if req.Zip != nil && existing.target.Scope != security.ScopeFile {
		existing.zip = *req.Zip
	}
	if req.SPA != nil && existing.isolated && existing.target.Scope != security.ScopeFile {
		existing.spa = *req.SPA
	}
	watchChanged := targetChanged || existing.live != prevLive

	res := r.buildServeResult(existing, cleanEntry, query, fragment, entryStr, true, hint, suggestedEntry)
	return res, watchChanged
}

// SharedBackup captures a point-in-time clone of shared (non-isolated) mounts so
// control-plane mutations can roll back cleanly if persistence fails.
type SharedBackup struct {
	entries map[string]mountEntry
}

// BackupShared returns a snapshot of all active shared mounts.
func (r *Registry) BackupShared() SharedBackup {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make(map[string]mountEntry, len(r.mounts))
	for id, m := range r.mounts {
		if m.isolated {
			continue
		}
		out[id] = *m
	}
	return SharedBackup{entries: out}
}

// RestoreSharedBackup replaces active shared mounts with a previously captured backup
// and reconciles WatchHub registrations for all affected mount IDs.
func (r *Registry) RestoreSharedBackup(backup SharedBackup) {
	r.mu.Lock()
	affected := make(map[string]struct{}, len(r.mounts)+len(backup.entries))
	for id, m := range r.mounts {
		if m.isolated {
			continue
		}
		affected[id] = struct{}{}
		delete(r.mounts, id)
	}
	for id, snap := range backup.entries {
		cp := snap
		r.mounts[id] = &cp
		affected[id] = struct{}{}
	}
	r.mu.Unlock()

	for id := range affected {
		r.syncWatch(id)
	}
}

func (r *Registry) buildServeResult(m *mountEntry, cleanEntry, query, fragment, entryStr string, reused bool, hint, suggestedEntry string) ServeResult {
	mountURL, noLiveURL, basePath := buildMountURLs(
		r.urlCfg,
		m.id,
		m.target.Scope,
		m.target.FileBase,
		m.isolated,
		m.isolatedPort,
		cleanEntry,
		query,
		fragment,
	)
	return ServeResult{
		URL:            mountURL,
		NoLiveURL:      noLiveURL,
		MountID:        m.id,
		BasePath:       basePath,
		Entry:          entryStr,
		Scope:          m.target.Scope,
		Isolated:       m.isolated,
		SPA:            m.spa,
		Live:           m.live,
		Zip:            m.zip,
		Lifetime:       r.mountLifetime(m.isolated),
		PortFallback:   r.cfg.PortFallback,
		Reused:         reused,
		Hint:           hint,
		SuggestedEntry: suggestedEntry,
	}
}

func (r *Registry) countIsolatedLocked() int {
	n := 0
	for _, m := range r.mounts {
		if m.isolated {
			n++
		}
	}
	return n
}

func (r *Registry) evictSharedIfNeededLocked() []string {
	var shared []*mountEntry
	for _, m := range r.mounts {
		if !m.isolated {
			shared = append(shared, m)
		}
	}
	if len(shared) < r.cfg.MaxShared {
		return nil
	}

	slices.SortFunc(shared, func(a, b *mountEntry) int {
		if c := a.lastUsedAt.Compare(b.lastUsedAt); c != 0 {
			return c
		}
		if c := a.createdAt.Compare(b.createdAt); c != 0 {
			return c
		}
		return cmp.Compare(a.id, b.id)
	})

	toEvict := len(shared) - r.cfg.MaxShared + 1
	evicted := make([]string, 0, toEvict)
	for i := 0; i < toEvict; i++ {
		delete(r.mounts, shared[i].id)
		evicted = append(evicted, shared[i].id)
	}
	return evicted
}

// ResolveTarget resolves a single target string by exact ID, exact name, full URL,
// or normalized canonical path, returning CodeAmbiguousTarget if a path matches both
// a shared and an isolated mount.
func (r *Registry) ResolveTarget(target string) ([]MountRecord, error) {
	if target == "" {
		return nil, security.NewError(
			security.CodeInvalidArgs,
			"target cannot be empty",
			"specify a mount_id, name, URL, or path",
		)
	}

	candPath, hasPath := normalizeTargetPath(target)

	r.mu.RLock()
	matched, err := r.matchTargetLocked(target, candPath, hasPath)
	if err != nil {
		r.mu.RUnlock()
		return nil, err
	}
	records := make([]MountRecord, len(matched))
	for i, m := range matched {
		records[i] = r.snapshotLocked(m)
	}
	r.mu.RUnlock()

	for i := range records {
		records[i].SSEClients = r.hub.ClientCount(records[i].ID)
	}
	return records, nil
}

func (r *Registry) matchTargetLocked(target, candPath string, hasPath bool) ([]*mountEntry, error) {
	if m, ok := r.mounts[target]; ok {
		return []*mountEntry{m}, nil
	}

	for _, m := range r.mounts {
		if m.name != "" && m.name == target {
			return []*mountEntry{m}, nil
		}
	}

	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		u, err := url.Parse(target)
		if err == nil && u.Host != "" {
			if host, portStr, splitErr := net.SplitHostPort(u.Host); splitErr == nil {
				normHost := strings.TrimSuffix(strings.ToLower(host), ".")
				if isLoopbackHostName(normHost) {
					if port, pErr := strconv.Atoi(portStr); pErr == nil && port > 0 {
						for _, m := range r.mounts {
							if m.isolated && m.isolatedPort == port {
								return []*mountEntry{m}, nil
							}
						}
					}
				}
			}

			if idx := strings.Index(u.Path, "/m/"); idx >= 0 {
				rest := u.Path[idx+len("/m/"):]
				candID, _, _ := strings.Cut(rest, "/")
				if candID != "" {
					if m, ok := r.mounts[candID]; ok && !m.isolated {
						return []*mountEntry{m}, nil
					}
				}
			}
		}
		return nil, security.NewError(
			security.CodeNotFound,
			fmt.Sprintf("no active mount matching URL %q", target),
			"run ls to see active mounts",
		)
	}

	if hasPath {
		var matches []*mountEntry
		for _, m := range r.mounts {
			if sameMountPath(m.target.CanonicalPath, candPath) {
				matches = append(matches, m)
			}
		}
		if len(matches) == 1 {
			return matches, nil
		}
		if len(matches) > 1 {
			slices.SortFunc(matches, func(a, b *mountEntry) int {
				if a.isolated != b.isolated {
					if !a.isolated {
						return -1
					}
					return 1
				}
				return cmp.Compare(a.id, b.id)
			})
			parts := make([]string, len(matches))
			for i, m := range matches {
				snap := r.snapshotLocked(m)
				parts[i] = fmt.Sprintf("%s (%s)", snap.ID, snap.URL)
			}
			return nil, security.NewError(
				security.CodeAmbiguousTarget,
				fmt.Sprintf("multiple mounts match %q: %s", target, strings.Join(parts, ", ")),
				"specify the exact mount_id, name, or URL",
			)
		}
	}

	return nil, security.NewError(
		security.CodeNotFound,
		fmt.Sprintf("no active mount matching %q", target),
		"run ls to see active mounts",
	)
}

func normalizeTargetPath(raw string) (string, bool) {
	if raw == "" || strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		return "", false
	}
	if err := security.ValidatePreStatPath(raw); err != nil {
		return "", false
	}
	p := filepath.FromSlash(raw)
	if !filepath.IsAbs(p) {
		return "", false
	}
	abs := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved), true
	}
	parent := filepath.Dir(abs)
	if parent != abs {
		if resolvedParent, err := filepath.EvalSymlinks(parent); err == nil {
			return filepath.Clean(filepath.Join(resolvedParent, filepath.Base(abs))), true
		}
	}
	return abs, true
}

func sameMountPath(a, b string) bool {
	a = filepath.Clean(a)
	b = filepath.Clean(b)
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func isLoopbackHostName(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// Remove unregisters and stops either the mount matching target or all mounts when all is true.
func (r *Registry) Remove(target string, all bool) ([]MountRecord, error) {
	if (target == "" && !all) || (target != "" && all) {
		return nil, security.NewError(
			security.CodeInvalidArgs,
			"specify either target or all, not both",
			"pass a target identifier or set all=true",
		)
	}

	var candPath string
	var hasPath bool
	if !all {
		candPath, hasPath = normalizeTargetPath(target)
	}

	r.mu.Lock()
	var toRemove []*mountEntry
	if all {
		toRemove = make([]*mountEntry, 0, len(r.mounts))
		for _, m := range r.mounts {
			toRemove = append(toRemove, m)
		}
		sortEntriesByCreated(toRemove)
		clear(r.mounts)
	} else {
		matched, err := r.matchTargetLocked(target, candPath, hasPath)
		if err != nil {
			r.mu.Unlock()
			return nil, err
		}
		toRemove = matched
		for _, m := range toRemove {
			delete(r.mounts, m.id)
		}
	}

	removed := make([]MountRecord, len(toRemove))
	for i, m := range toRemove {
		removed[i] = r.snapshotLocked(m)
	}
	r.mu.Unlock()

	for i, m := range toRemove {
		removed[i].SSEClients = r.hub.ClientCount(m.id)
		r.syncWatch(m.id)
		shutdownIsolatedMount(m)
	}
	return removed, nil
}

func shutdownIsolatedMount(m *mountEntry) {
	if m.isolatedSrv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), isolatedShutdownTimeout)
	defer cancel()
	if err := m.isolatedSrv.Shutdown(ctx); err != nil {
		_ = m.isolatedSrv.Close()
	}
	if m.isolatedWG != nil {
		m.isolatedWG.Wait()
	}
}

// Reload pushes a live-reload event to connected SSE clients for target or all mounts.
func (r *Registry) Reload(target string, all bool) (clientsNotified int, matched int, err error) {
	if (target == "" && !all) || (target != "" && all) {
		return 0, 0, security.NewError(
			security.CodeInvalidArgs,
			"specify either target or all, not both",
			"pass a target identifier or set all=true",
		)
	}

	if all {
		r.mu.RLock()
		ids := make([]string, 0, len(r.mounts))
		for id := range r.mounts {
			ids = append(ids, id)
		}
		r.mu.RUnlock()

		for _, id := range ids {
			clientsNotified += r.hub.Reload(id)
		}
		return clientsNotified, len(ids), nil
	}

	records, err := r.ResolveTarget(target)
	if err != nil {
		return 0, 0, err
	}
	for _, rec := range records {
		clientsNotified += r.hub.Reload(rec.ID)
	}
	return clientsNotified, len(records), nil
}

// List returns immutable snapshots of all active mounts sorted deterministically by CreatedAt.
func (r *Registry) List() []MountRecord {
	r.mu.RLock()
	entries := make([]*mountEntry, 0, len(r.mounts))
	for _, m := range r.mounts {
		entries = append(entries, m)
	}
	sortEntriesByCreated(entries)
	records := make([]MountRecord, len(entries))
	for i, m := range entries {
		records[i] = r.snapshotLocked(m)
	}
	r.mu.RUnlock()

	for i := range records {
		records[i].SSEClients = r.hub.ClientCount(records[i].ID)
	}
	return records
}

// ExportShared returns the JSON-serializable persistence snapshot of active shared mounts only.
func (r *Registry) ExportShared() []PersistedMount {
	r.mu.RLock()
	defer r.mu.RUnlock()

	entries := make([]*mountEntry, 0, len(r.mounts))
	for _, m := range r.mounts {
		if !m.isolated {
			entries = append(entries, m)
		}
	}
	sortEntriesByCreated(entries)

	out := make([]PersistedMount, len(entries))
	for i, m := range entries {
		out[i] = PersistedMount{
			ID:            m.id,
			Name:          m.name,
			CanonicalPath: m.target.CanonicalPath,
			Scope:         m.target.Scope,
			Live:          m.live,
			Zip:           m.zip,
			CreatedAt:     m.createdAt,
			UpdatedAt:     m.updatedAt,
			LastUsedAt:    m.lastUsedAt,
		}
	}
	return out
}

// RestoreShared re-validates persisted shared mounts against current policy and HMAC salt,
// prunes invalid/deleted/scope-swapped items, truncates to MaxShared most-recently-used entries,
// and registers live mounts with WatchHub.
func (r *Registry) RestoreShared(items []PersistedMount) (restored int, pruned int) {
	type validCandidate struct {
		item   PersistedMount
		target security.MountTarget
	}

	candidates := make([]validCandidate, 0, len(items))
	for _, item := range items {
		target, err := security.ResolveAndValidateMount(item.CanonicalPath, r.cfg.PolicyOpts)
		if err != nil {
			pruned++
			continue
		}
		if target.Scope != item.Scope {
			pruned++
			continue
		}
		if ComputeMountID(r.salt, target.CanonicalPath) != item.ID {
			pruned++
			continue
		}
		if target.Scope == security.ScopeFile && item.Zip {
			pruned++
			continue
		}
		candidates = append(candidates, validCandidate{item: item, target: target})
	}

	// Sort most-recently-used first so truncation preserves MRU mounts.
	slices.SortFunc(candidates, func(a, b validCandidate) int {
		if c := b.item.LastUsedAt.Compare(a.item.LastUsedAt); c != 0 {
			return c
		}
		if c := b.item.CreatedAt.Compare(a.item.CreatedAt); c != 0 {
			return c
		}
		return cmp.Compare(a.item.ID, b.item.ID)
	})

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return 0, len(items)
	}

	existingShared := 0
	usedNames := make(map[string]struct{}, len(r.mounts))
	for _, m := range r.mounts {
		if !m.isolated {
			existingShared++
		}
		if m.name != "" {
			usedNames[m.name] = struct{}{}
		}
	}

	capacity := r.cfg.MaxShared - existingShared
	if capacity < 0 {
		capacity = 0
	}

	seen := make(map[string]struct{}, len(candidates))
	liveIDs := make([]string, 0, len(candidates))
	for _, cand := range candidates {
		id := cand.item.ID
		if _, dup := seen[id]; dup {
			pruned++
			continue
		}
		if _, exists := r.mounts[id]; exists {
			pruned++
			continue
		}
		if restored >= capacity {
			pruned++
			continue
		}
		seen[id] = struct{}{}

		name := cand.item.Name
		if name != "" {
			if _, taken := usedNames[name]; taken {
				name = ""
			} else {
				usedNames[name] = struct{}{}
			}
		}

		now := time.Now().UTC()
		createdAt := cand.item.CreatedAt
		if createdAt.IsZero() {
			createdAt = now
		}
		updatedAt := cand.item.UpdatedAt
		if updatedAt.IsZero() {
			updatedAt = createdAt
		}
		lastUsedAt := cand.item.LastUsedAt
		if lastUsedAt.IsZero() {
			lastUsedAt = updatedAt
		}

		r.mounts[id] = &mountEntry{
			id:         id,
			name:       name,
			target:     cand.target,
			policyFS:   security.NewPolicyFS(cand.target, false),
			isolated:   false,
			live:       cand.item.Live,
			spa:        false,
			zip:        cand.item.Zip,
			createdAt:  createdAt,
			updatedAt:  updatedAt,
			lastUsedAt: lastUsedAt,
		}
		restored++
		if cand.item.Live {
			liveIDs = append(liveIDs, id)
		}
	}
	r.mu.Unlock()

	for _, id := range liveIDs {
		r.syncWatch(id)
	}
	return restored, pruned
}

// Close shuts down all active isolated mount servers and closes the WatchHub.
func (r *Registry) Close(ctx context.Context) error {
	r.mu.Lock()
	r.closed = true
	var isolated []*mountEntry
	for _, m := range r.mounts {
		if m.isolatedSrv != nil {
			isolated = append(isolated, m)
		}
	}
	clear(r.mounts)
	r.mu.Unlock()

	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), isolatedShutdownTimeout)
		defer cancel()
	}

	// Close WatchHub before shutting down isolated servers so active SSE streams
	// exit promptly instead of blocking http.Server.Shutdown until ctx expires.
	firstErr := r.hub.Close()

	for _, m := range isolated {
		if err := m.isolatedSrv.Shutdown(ctx); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			_ = m.isolatedSrv.Close()
		}
		if m.isolatedWG != nil {
			m.isolatedWG.Wait()
		}
	}

	return firstErr
}

func sortEntriesByCreated(entries []*mountEntry) {
	slices.SortFunc(entries, func(a, b *mountEntry) int {
		if c := a.createdAt.Compare(b.createdAt); c != 0 {
			return c
		}
		return cmp.Compare(a.id, b.id)
	})
}
