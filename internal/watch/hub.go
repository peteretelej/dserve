package watch

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

const (
	DefaultTeardownGrace   = 15 * time.Second
	DefaultDebounce        = 100 * time.Millisecond
	MaxWatchedDirsPerMount = 500

	eventPumpBuffer = 256
	legacyMountID   = "legacy"
)

// MountSpec configures lazy filesystem watching for a registered mount.
// When FileBase is non-empty, only events matching FileBase inside CanonicalDir
// trigger reloads (supporting single-file atomic rename saves).
type MountSpec struct {
	ID           string
	CanonicalDir string
	FileBase     string
	Patterns     []string
}

type watcherHandle struct {
	stopCh   chan struct{}
	done     chan struct{}
	closeErr error
}

type eventPump struct {
	events   chan fsnotify.Event
	overflow chan struct{}
	done     chan struct{}
}

func startEventPump(w *fsnotify.Watcher) *eventPump {
	p := &eventPump{
		events:   make(chan fsnotify.Event, eventPumpBuffer),
		overflow: make(chan struct{}, 1),
		done:     make(chan struct{}),
	}
	go p.run(w)
	return p
}

func (p *eventPump) signalOverflow() {
	select {
	case p.overflow <- struct{}{}:
	default:
	}
}

func (p *eventPump) run(w *fsnotify.Watcher) {
	defer close(p.done)

	eventsCh := w.Events
	errorsCh := w.Errors
	for eventsCh != nil || errorsCh != nil {
		select {
		case ev, ok := <-eventsCh:
			if !ok {
				eventsCh = nil
				continue
			}
			select {
			case p.events <- ev:
			default:
				p.signalOverflow()
			}
		case err, ok := <-errorsCh:
			if !ok {
				errorsCh = nil
				continue
			}
			if errors.Is(err, fsnotify.ErrEventOverflow) {
				p.signalOverflow()
			}
		}
	}
}

type mountEntry struct {
	spec          MountSpec
	specGen       uint64
	clients       map[chan struct{}]struct{}
	closedCh      chan struct{}
	closed        bool
	attaching     chan struct{}
	watcher       *watcherHandle
	watcherDone   chan struct{}
	watcherGen    uint64
	teardownTimer *time.Timer
	debounceTimer *time.Timer
}

// WatchHub manages lazy fsnotify watchers, debouncing, and mount-scoped SSE streams.
type WatchHub struct {
	OnWarn func(mountID, msg string)

	grace    time.Duration
	debounce time.Duration

	mu     sync.Mutex
	closed bool
	mounts map[string]*mountEntry
	wg     sync.WaitGroup
}

// NewWatchHub creates a WatchHub with default teardown grace and debounce intervals.
func NewWatchHub() *WatchHub {
	return NewWatchHubWithTiming(DefaultTeardownGrace, DefaultDebounce)
}

// NewWatchHubWithTiming creates a WatchHub with explicit teardown grace and debounce intervals.
// It opens zero OS watchers and spawns zero goroutines until an SSE client connects.
func NewWatchHubWithTiming(grace, debounce time.Duration) *WatchHub {
	if grace < 0 {
		grace = DefaultTeardownGrace
	}
	if debounce < 0 {
		debounce = DefaultDebounce
	}
	return &WatchHub{
		grace:    grace,
		debounce: debounce,
		mounts:   make(map[string]*mountEntry),
	}
}

// ParsePatterns splits a comma-separated watch pattern list, defaulting to ["*"].
func ParsePatterns(s string) []string {
	var patterns []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			patterns = append(patterns, p)
		}
	}
	if len(patterns) == 0 {
		return []string{"*"}
	}
	return patterns
}

func normalizeSpec(spec MountSpec) MountSpec {
	out := MountSpec{
		ID:       spec.ID,
		FileBase: spec.FileBase,
	}
	if spec.CanonicalDir != "" {
		out.CanonicalDir = filepath.Clean(spec.CanonicalDir)
	}
	if len(spec.Patterns) == 0 {
		out.Patterns = []string{"*"}
	} else {
		out.Patterns = slices.Clone(spec.Patterns)
	}
	return out
}

// Register records or updates watch metadata for a mount without opening any OS watch.
// If the mount is actively watched and its target dir or file changed, the watcher is reconciled.
func (h *WatchHub) Register(spec MountSpec) {
	norm := normalizeSpec(spec)

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}

	entry, exists := h.mounts[norm.ID]
	if !exists {
		h.mounts[norm.ID] = &mountEntry{
			spec:     norm,
			clients:  make(map[chan struct{}]struct{}),
			closedCh: make(chan struct{}),
		}
		h.mu.Unlock()
		return
	}

	targetChanged := entry.spec.CanonicalDir != norm.CanonicalDir || entry.spec.FileBase != norm.FileBase
	entry.spec = norm
	entry.specGen++

	var oldWatcher *watcherHandle
	var needReattach bool
	if targetChanged {
		if entry.teardownTimer != nil {
			entry.teardownTimer.Stop()
			entry.teardownTimer = nil
		}
		if entry.debounceTimer != nil {
			entry.debounceTimer.Stop()
			entry.debounceTimer = nil
		}
		entry.watcherGen++
		oldWatcher = entry.watcher
		entry.watcher = nil
		if oldWatcher != nil {
			close(oldWatcher.stopCh)
		}
		needReattach = len(entry.clients) > 0 && entry.spec.CanonicalDir != ""
	}
	h.mu.Unlock()

	if oldWatcher != nil {
		<-oldWatcher.done
	}
	if needReattach {
		h.ensureWatcher(context.Background(), norm.ID)
	}
}

// Unregister removes a mount, stops timers, closes its watcher, and terminates connected SSE clients.
func (h *WatchHub) Unregister(mountID string) {
	h.mu.Lock()
	entry, exists := h.mounts[mountID]
	if !exists {
		h.mu.Unlock()
		return
	}
	delete(h.mounts, mountID)
	entry.closed = true
	close(entry.closedCh)
	if entry.teardownTimer != nil {
		entry.teardownTimer.Stop()
		entry.teardownTimer = nil
	}
	if entry.debounceTimer != nil {
		entry.debounceTimer.Stop()
		entry.debounceTimer = nil
	}
	entry.watcherGen++
	wh := entry.watcher
	done := entry.watcherDone
	entry.watcher = nil
	if wh != nil {
		close(wh.stopCh)
	}
	h.mu.Unlock()

	if done != nil {
		<-done
	}
}

// Reload immediately pushes a non-blocking reload signal to every connected SSE client of mountID.
func (h *WatchHub) Reload(mountID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.closed {
		return 0
	}
	entry, ok := h.mounts[mountID]
	if !ok || entry.closed {
		return 0
	}
	notified := 0
	for ch := range entry.clients {
		select {
		case ch <- struct{}{}:
		default:
		}
		notified++
	}
	return notified
}

// ClientCount returns the number of active SSE subscribers for mountID.
func (h *WatchHub) ClientCount(mountID string) int {
	h.mu.Lock()
	defer h.mu.Unlock()

	entry, ok := h.mounts[mountID]
	if !ok || entry.closed {
		return 0
	}
	return len(entry.clients)
}

// ActiveWatchCount returns the number of mounts with an active OS fsnotify watcher.
func (h *WatchHub) ActiveWatchCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()

	count := 0
	for _, entry := range h.mounts {
		if entry.watcher != nil {
			count++
		}
	}
	return count
}

// Close stops all timers, closes all active watchers, signals connected SSE streams,
// and waits for every watcher goroutine to exit.
func (h *WatchHub) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		h.wg.Wait()
		return nil
	}
	h.closed = true

	var stopped []*watcherHandle
	for _, entry := range h.mounts {
		if !entry.closed {
			entry.closed = true
			close(entry.closedCh)
		}
		if entry.teardownTimer != nil {
			entry.teardownTimer.Stop()
			entry.teardownTimer = nil
		}
		if entry.debounceTimer != nil {
			entry.debounceTimer.Stop()
			entry.debounceTimer = nil
		}
		entry.watcherGen++
		if entry.watcher != nil {
			wh := entry.watcher
			entry.watcher = nil
			close(wh.stopCh)
			stopped = append(stopped, wh)
		}
	}
	clear(h.mounts)
	h.mu.Unlock()

	h.wg.Wait()
	var firstErr error
	for _, wh := range stopped {
		if wh.closeErr != nil && firstErr == nil {
			firstErr = wh.closeErr
		}
	}
	return firstErr
}

func (h *WatchHub) isRegistered(mountID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return false
	}
	entry, ok := h.mounts[mountID]
	return ok && !entry.closed
}

// ServeMountSSE handles mount-scoped SSE GET streams and HEAD liveness probes.
func (h *WatchHub) ServeMountSSE(mountID string, w http.ResponseWriter, r *http.Request) {
	if !h.isRegistered(mountID) {
		http.NotFound(w, r)
		return
	}

	if r.Method == http.MethodHead {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		return
	}

	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if !supportsFlush(w) {
		http.Error(w, "SSE not supported", http.StatusInternalServerError)
		return
	}

	reloadCh, mountClosedCh, ok := h.subscribe(r.Context(), mountID)
	if !ok {
		if r.Context().Err() != nil {
			return
		}
		http.NotFound(w, r)
		return
	}
	defer h.unsubscribe(mountID, reloadCh)

	rc := http.NewResponseController(w)
	// Clear http.Server WriteTimeout so long-lived SSE connections stay open.
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")

	if _, err := fmt.Fprintf(w, ": connected\n\n"); err != nil {
		return
	}
	if err := rc.Flush(); err != nil {
		return
	}

	for {
		select {
		case <-reloadCh:
			if _, err := fmt.Fprintf(w, "data: reload\n\n"); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		case <-mountClosedCh:
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (h *WatchHub) subscribe(ctx context.Context, mountID string) (chan struct{}, <-chan struct{}, bool) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, nil, false
	}
	entry, ok := h.mounts[mountID]
	if !ok || entry.closed {
		h.mu.Unlock()
		return nil, nil, false
	}

	ch := make(chan struct{}, 1)
	entry.clients[ch] = struct{}{}
	closedCh := entry.closedCh

	if entry.teardownTimer != nil {
		entry.teardownTimer.Stop()
		entry.teardownTimer = nil
	}
	needAttach := entry.spec.CanonicalDir != "" && entry.watcher == nil
	h.mu.Unlock()

	if needAttach && !h.ensureWatcher(ctx, mountID) {
		h.unsubscribe(mountID, ch)
		return nil, nil, false
	}
	return ch, closedCh, true
}

func (h *WatchHub) unsubscribe(mountID string, ch chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()

	entry, ok := h.mounts[mountID]
	if !ok {
		return
	}
	delete(entry.clients, ch)

	if h.closed || entry.closed || len(entry.clients) > 0 || entry.watcher == nil {
		return
	}
	if entry.teardownTimer != nil {
		entry.teardownTimer.Stop()
	}
	gen := entry.watcherGen
	entry.teardownTimer = time.AfterFunc(h.grace, func() {
		h.teardownIfIdle(mountID, gen)
	})
}

func (h *WatchHub) teardownIfIdle(mountID string, gen uint64) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	entry, ok := h.mounts[mountID]
	if !ok || entry.closed || entry.watcherGen != gen {
		h.mu.Unlock()
		return
	}
	entry.teardownTimer = nil
	if len(entry.clients) > 0 || entry.watcher == nil {
		h.mu.Unlock()
		return
	}
	if entry.debounceTimer != nil {
		entry.debounceTimer.Stop()
		entry.debounceTimer = nil
	}
	entry.watcherGen++
	wh := entry.watcher
	entry.watcher = nil
	if wh != nil {
		close(wh.stopCh)
	}
	h.mu.Unlock()
}

func (h *WatchHub) ensureWatcher(ctx context.Context, mountID string) bool {
	for {
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return false
		}
		entry, ok := h.mounts[mountID]
		if !ok || entry.closed {
			h.mu.Unlock()
			return false
		}
		if entry.spec.CanonicalDir == "" || entry.watcher != nil {
			h.mu.Unlock()
			return true
		}
		if entry.attaching != nil {
			waitCh := entry.attaching
			closedCh := entry.closedCh
			h.mu.Unlock()
			select {
			case <-waitCh:
				continue
			case <-closedCh:
				return false
			case <-ctx.Done():
				return false
			}
		}

		attachCh := make(chan struct{})
		entry.attaching = attachCh
		spec := entry.spec
		specGen := entry.specGen
		h.mu.Unlock()

		w, pump, watchedDirs, capReached, err := buildWatcher(spec)

		h.mu.Lock()
		entry.attaching = nil
		close(attachCh)

		if err != nil {
			warnFn := h.OnWarn
			stillOpen := !h.closed && !entry.closed
			h.mu.Unlock()
			if warnFn != nil && stillOpen {
				warnFn(mountID, fmt.Sprintf("watch attach failed for %s: %v", spec.CanonicalDir, err))
			}
			return stillOpen
		}

		if h.closed || entry.closed || len(entry.clients) == 0 || entry.specGen != specGen {
			stillOpen := !h.closed && !entry.closed
			retrySpec := stillOpen && len(entry.clients) > 0 && entry.specGen != specGen
			h.mu.Unlock()
			_ = w.Close()
			<-pump.done
			if retrySpec {
				continue
			}
			return stillOpen
		}

		entry.watcherGen++
		gen := entry.watcherGen
		wh := &watcherHandle{
			stopCh: make(chan struct{}),
			done:   make(chan struct{}),
		}
		entry.watcher = wh
		entry.watcherDone = wh.done
		warnFn := h.OnWarn
		h.wg.Add(1)
		h.mu.Unlock()

		if capReached && warnFn != nil {
			warnFn(mountID, fmt.Sprintf("watch directory cap (%d) reached for %s", MaxWatchedDirsPerMount, spec.CanonicalDir))
		}

		go h.watchLoop(mountID, gen, spec.CanonicalDir, spec.FileBase, w, pump, watchedDirs, capReached, wh)
		return true
	}
}

func (h *WatchHub) watchLoop(
	mountID string,
	gen uint64,
	canonicalDir string,
	fileBase string,
	w *fsnotify.Watcher,
	pump *eventPump,
	watchedDirs map[string]struct{},
	warnedCap bool,
	wh *watcherHandle,
) {
	defer h.wg.Done()
	defer close(wh.done)
	defer func() {
		wh.closeErr = w.Close()
		<-pump.done
	}()

	for {
		select {
		case <-wh.stopCh:
			return
		default:
		}

		select {
		case <-wh.stopCh:
			return
		case <-pump.done:
			return
		case <-pump.overflow:
			h.scheduleDebounce(mountID, gen)
		case event := <-pump.events:
			if fileBase != "" {
				if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) != 0 &&
					matchesFileBase(filepath.Base(event.Name), fileBase) {
					h.scheduleDebounce(mountID, gen)
				}
				continue
			}

			if event.Op&(fsnotify.Remove|fsnotify.Rename) != 0 {
				removeWatchedTree(w, watchedDirs, filepath.Clean(event.Name), wh.stopCh)
			}
			if event.Op&fsnotify.Create != 0 {
				if addNewSubdirs(w, watchedDirs, canonicalDir, event.Name, wh.stopCh) && !warnedCap {
					warnedCap = true
					h.emitWarn(mountID, fmt.Sprintf("watch directory cap (%d) reached for %s", MaxWatchedDirsPerMount, canonicalDir))
				}
			}

			if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) != 0 {
				if h.matchesMountPattern(mountID, gen, event.Name) {
					h.scheduleDebounce(mountID, gen)
				}
			}
		}
	}
}

func (h *WatchHub) emitWarn(mountID, msg string) {
	h.mu.Lock()
	warnFn := h.OnWarn
	h.mu.Unlock()
	if warnFn != nil {
		warnFn(mountID, msg)
	}
}

func (h *WatchHub) matchesMountPattern(mountID string, gen uint64, name string) bool {
	h.mu.Lock()
	entry, ok := h.mounts[mountID]
	if !ok || entry.closed || entry.watcherGen != gen {
		h.mu.Unlock()
		return false
	}
	patterns := entry.spec.Patterns
	h.mu.Unlock()
	return matchesPattern(patterns, name)
}

func (h *WatchHub) scheduleDebounce(mountID string, gen uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.closed {
		return
	}
	entry, ok := h.mounts[mountID]
	if !ok || entry.closed || entry.watcherGen != gen {
		return
	}
	if entry.debounceTimer != nil {
		entry.debounceTimer.Stop()
	}
	entry.debounceTimer = time.AfterFunc(h.debounce, func() {
		h.fireDebounce(mountID, gen)
	})
}

func (h *WatchHub) fireDebounce(mountID string, gen uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.closed {
		return
	}
	entry, ok := h.mounts[mountID]
	if !ok || entry.closed || entry.watcherGen != gen {
		return
	}
	entry.debounceTimer = nil
	for ch := range entry.clients {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func buildWatcher(spec MountSpec) (*fsnotify.Watcher, *eventPump, map[string]struct{}, bool, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, nil, nil, false, err
	}
	pump := startEventPump(w)

	if spec.FileBase != "" {
		if err := w.Add(spec.CanonicalDir); err != nil {
			_ = w.Close()
			<-pump.done
			return nil, nil, nil, false, err
		}
		return w, pump, nil, false, nil
	}

	watchedDirs := make(map[string]struct{})
	cleanDir := filepath.Clean(spec.CanonicalDir)
	var capReached bool
	var rootErr error

	_ = filepath.WalkDir(cleanDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if p == cleanDir {
				rootErr = walkErr
				return fs.SkipAll
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if p != cleanDir && isSkippedDirName(d.Name()) {
			return filepath.SkipDir
		}
		if len(watchedDirs) >= MaxWatchedDirsPerMount {
			capReached = true
			return fs.SkipAll
		}
		if addErr := w.Add(p); addErr != nil {
			if p == cleanDir {
				rootErr = addErr
				return fs.SkipAll
			}
			return nil
		}
		watchedDirs[p] = struct{}{}
		return nil
	})

	if rootErr != nil {
		_ = w.Close()
		<-pump.done
		return nil, nil, nil, false, rootErr
	}
	return w, pump, watchedDirs, capReached, nil
}

func removeWatchedTree(w *fsnotify.Watcher, watchedDirs map[string]struct{}, removed string, stopCh <-chan struct{}) {
	if _, ok := watchedDirs[removed]; !ok {
		return
	}
	prefix := removed + string(os.PathSeparator)
	for dir := range watchedDirs {
		select {
		case <-stopCh:
			return
		default:
		}
		if dir == removed || strings.HasPrefix(dir, prefix) {
			delete(watchedDirs, dir)
			_ = w.Remove(dir)
		}
	}
}

func addNewSubdirs(w *fsnotify.Watcher, watchedDirs map[string]struct{}, rootDir, createdPath string, stopCh <-chan struct{}) bool {
	select {
	case <-stopCh:
		return false
	default:
	}

	info, err := os.Lstat(createdPath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return false
	}

	cleanCreated := filepath.Clean(createdPath)
	if cleanCreated != rootDir && isSkippedDirName(filepath.Base(cleanCreated)) {
		return false
	}

	var capReached bool
	_ = filepath.WalkDir(cleanCreated, func(p string, d fs.DirEntry, walkErr error) error {
		select {
		case <-stopCh:
			return fs.SkipAll
		default:
		}
		if walkErr != nil {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if p != rootDir && isSkippedDirName(d.Name()) {
			return filepath.SkipDir
		}
		if _, exists := watchedDirs[p]; exists {
			return nil
		}
		if len(watchedDirs) >= MaxWatchedDirsPerMount {
			capReached = true
			return fs.SkipAll
		}
		if addErr := w.Add(p); addErr == nil {
			watchedDirs[p] = struct{}{}
		}
		return nil
	})
	return capReached
}

func isSkippedDirName(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(name, "node_modules") || strings.EqualFold(name, "vendor")
	}
	return name == "node_modules" || name == "vendor"
}

func matchesFileBase(eventBase, targetBase string) bool {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(eventBase, targetBase)
	}
	return eventBase == targetBase
}

func matchesPattern(patterns []string, name string) bool {
	if len(patterns) == 0 || (len(patterns) == 1 && patterns[0] == "*") {
		return true
	}
	ext := filepath.Ext(name)
	base := filepath.Base(name)
	for _, p := range patterns {
		if p == "*" {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			if ext == "."+p[2:] {
				return true
			}
		} else if matched, _ := filepath.Match(p, base); matched {
			return true
		}
	}
	return false
}

func supportsFlush(w http.ResponseWriter) bool {
	for {
		if _, ok := w.(http.Flusher); ok {
			return true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return false
		}
		w = u.Unwrap()
	}
}

// LegacyLiveReload preserves the v3 foreground --live API backed by lazy WatchHub.
type LegacyLiveReload struct {
	hub      *WatchHub
	patterns []string
}

// NewLegacy initializes a legacy foreground live-reload adapter backed by WatchHub.
func NewLegacy(patterns string) (*LegacyLiveReload, error) {
	parsed := ParsePatterns(patterns)
	hub := NewWatchHub()
	hub.Register(MountSpec{
		ID:       legacyMountID,
		Patterns: parsed,
	})
	return &LegacyLiveReload{
		hub:      hub,
		patterns: parsed,
	}, nil
}

// Watch validates dir exists and is a readable directory, then registers lazy watch metadata.
func (l *LegacyLiveReload) Watch(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	_ = f.Close()

	l.hub.Register(MountSpec{
		ID:           legacyMountID,
		CanonicalDir: filepath.Clean(dir),
		Patterns:     l.patterns,
	})
	return nil
}

// Start is a compatibility no-op because WatchHub attaches OS watches lazily on SSE connect.
func (l *LegacyLiveReload) Start() {}

// Notify pushes a reload event to all connected legacy SSE clients.
func (l *LegacyLiveReload) Notify() {
	l.hub.Reload(legacyMountID)
}

// ServeHTTP serves the legacy SSE endpoint via WatchHub.
func (l *LegacyLiveReload) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.hub.ServeMountSSE(legacyMountID, w, r)
}

// Close releases all WatchHub timers, watchers, and goroutines.
func (l *LegacyLiveReload) Close() error {
	return l.hub.Close()
}
