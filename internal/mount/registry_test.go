package mount

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peteretelej/dserve/v3/internal/security"
	"github.com/peteretelej/dserve/v3/internal/watch"
)

func boolPtr(v bool) *bool { return &v }

func testPolicyOpts(t *testing.T, roots ...string) security.PolicyOptions {
	t.Helper()
	return security.PolicyOptions{
		AllowRoots: roots,
		HomeDir:    filepath.Join(t.TempDir(), "fake-home"),
		StateDir:   filepath.Join(t.TempDir(), "fake-state"),
	}
}

func makeMountFixtureDir(t *testing.T, parent, name string) string {
	t.Helper()
	dir := filepath.Join(parent, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	return dir
}

func writeFixtureFile(t *testing.T, dir, rel, content string) string {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir parent %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	return full
}

func TestComputeMountIDDeterminism(t *testing.T) {
	saltA := []byte("0123456789abcdef0123456789abcdef")
	saltB := []byte("fedcba9876543210fedcba9876543210")

	id1 := ComputeMountID(saltA, "/workspace/project")
	id2 := ComputeMountID(saltA, "/workspace/project")
	idOtherSalt := ComputeMountID(saltB, "/workspace/project")
	idIso := computeIsolatedMountID(saltA, "/workspace/project")

	if id1 != id2 {
		t.Fatalf("expected deterministic ID, got %q != %q", id1, id2)
	}
	if len(id1) != 26 {
		t.Fatalf("expected 26-char 128-bit base32 ID, got len=%d (%q)", len(id1), id1)
	}
	if !regexp.MustCompile(`^[a-z2-7]{26}$`).MatchString(id1) {
		t.Fatalf("ID %q is not lowercase RFC 4648 base32", id1)
	}
	if id1 == idOtherSalt {
		t.Fatalf("expected distinct IDs for different salts")
	}
	if id1 == idIso {
		t.Fatalf("expected distinct IDs for shared vs isolated mount on same path")
	}

	root := t.TempDir()
	dir := makeMountFixtureDir(t, root, "app")
	writeFixtureFile(t, dir, "index.html", "<h1>hi</h1>")

	reg1 := NewRegistry(RegistryConfig{
		HMACSalt:   saltA,
		PolicyOpts: testPolicyOpts(t, root),
		URLCfg:     URLConfig{Port: 9012},
	})
	defer reg1.Close(context.Background())

	reg2 := NewRegistry(RegistryConfig{
		HMACSalt:   saltA,
		PolicyOpts: testPolicyOpts(t, root),
		URLCfg:     URLConfig{Port: 9012},
	})
	defer reg2.Close(context.Background())

	res1, err := reg1.Serve(ServeRequest{Path: dir})
	if err != nil {
		t.Fatalf("reg1.Serve: %v", err)
	}
	res2, err := reg2.Serve(ServeRequest{Path: dir})
	if err != nil {
		t.Fatalf("reg2.Serve: %v", err)
	}
	if res1.MountID != res2.MountID {
		t.Fatalf("expected identical mount ID across restarts with same salt, got %q vs %q", res1.MountID, res2.MountID)
	}
}

func TestRegistrySharedLRUEviction(t *testing.T) {
	root := t.TempDir()
	hub := watch.NewWatchHub()
	reg := NewRegistry(RegistryConfig{
		HMACSalt:   []byte("lru-test-salt-123456789012345678"),
		MaxShared:  DefaultMaxSharedMounts,
		PolicyOpts: testPolicyOpts(t, root),
		URLCfg:     URLConfig{Port: 9012},
		WatchHub:   hub,
	})
	defer reg.Close(context.Background())

	dirs := make([]string, DefaultMaxSharedMounts+1)
	ids := make([]string, DefaultMaxSharedMounts+1)
	for i := range dirs {
		dirs[i] = makeMountFixtureDir(t, root, "dir-"+string(rune('a'+(i/26)))+string(rune('a'+(i%26))))
	}

	for i := 0; i < DefaultMaxSharedMounts; i++ {
		res, err := reg.Serve(ServeRequest{Path: dirs[i]})
		if err != nil {
			t.Fatalf("Serve(%d): %v", i, err)
		}
		ids[i] = res.MountID
	}

	// Touch mount 0 so mount 1 becomes the oldest LastUsedAt entry.
	time.Sleep(5 * time.Millisecond)
	reused, err := reg.Serve(ServeRequest{Path: dirs[0]})
	if err != nil {
		t.Fatalf("reuse mount 0: %v", err)
	}
	if !reused.Reused || reused.MountID != ids[0] {
		t.Fatalf("expected mount 0 to be reused, got %+v", reused)
	}

	// Registering the 101st shared mount must evict mount 1 (oldest) and keep mount 0.
	res101, err := reg.Serve(ServeRequest{Path: dirs[DefaultMaxSharedMounts]})
	if err != nil {
		t.Fatalf("Serve(101st): %v", err)
	}
	ids[DefaultMaxSharedMounts] = res101.MountID

	list := reg.List()
	if len(list) != DefaultMaxSharedMounts {
		t.Fatalf("expected %d shared mounts after LRU eviction, got %d", DefaultMaxSharedMounts, len(list))
	}

	if _, err := reg.ResolveTarget(ids[0]); err != nil {
		t.Fatalf("expected recently reused mount 0 to survive LRU eviction: %v", err)
	}
	if _, err := reg.ResolveTarget(ids[1]); security.CodeOf(err) != security.CodeNotFound {
		t.Fatalf("expected oldest mount 1 to be evicted (NOT_FOUND), got err=%v", err)
	}
	if _, err := reg.ResolveTarget(ids[DefaultMaxSharedMounts]); err != nil {
		t.Fatalf("expected new 101st mount to be present: %v", err)
	}
}

func TestRegistryReusePerCallEntryAndTriState(t *testing.T) {
	root := t.TempDir()
	dir := makeMountFixtureDir(t, root, "site")
	writeFixtureFile(t, dir, "a.html", "<h1>A</h1>")
	writeFixtureFile(t, dir, "sub/b.html", "<h1>B</h1>")

	reg := NewRegistry(RegistryConfig{
		HMACSalt:   []byte("reuse-test-salt-1234567890123456"),
		PolicyOpts: testPolicyOpts(t, root),
		URLCfg:     URLConfig{Port: 9012},
	})
	defer reg.Close(context.Background())

	first, err := reg.Serve(ServeRequest{
		Path:  dir,
		Entry: "./a.html",
		Name:  "docs",
		Zip:   boolPtr(true),
	})
	if err != nil {
		t.Fatalf("first Serve: %v", err)
	}
	if first.Reused {
		t.Fatalf("expected Reused=false on first Serve")
	}
	if !first.Zip || !first.Live {
		t.Fatalf("expected Zip=true and Live=true, got %+v", first)
	}
	wantFirstURL := "http://localhost:9012/m/" + first.MountID + "/a.html"
	if first.URL != wantFirstURL {
		t.Fatalf("first.URL = %q, want %q", first.URL, wantFirstURL)
	}
	if first.NoLiveURL != wantFirstURL+"?_dserve_nolive=1" {
		t.Fatalf("first.NoLiveURL = %q", first.NoLiveURL)
	}

	// Reuse with a different per-call entry including SPA fragment with '?' and omitted Zip (nil).
	second, err := reg.Serve(ServeRequest{
		Path:  dir,
		Entry: "sub/b.html?mode=1#/route?tab=2",
	})
	if err != nil {
		t.Fatalf("second Serve: %v", err)
	}
	if !second.Reused || second.MountID != first.MountID {
		t.Fatalf("expected idempotent reuse of %q, got %+v", first.MountID, second)
	}
	if !second.Zip {
		t.Fatalf("expected omitted Zip (nil) on reuse to preserve existing CLI Zip=true")
	}
	wantSecondURL := "http://localhost:9012/m/" + first.MountID + "/sub/b.html?mode=1#/route?tab=2"
	if second.URL != wantSecondURL {
		t.Fatalf("second.URL = %q, want %q", second.URL, wantSecondURL)
	}
	wantSecondNoLive := "http://localhost:9012/m/" + first.MountID + "/sub/b.html?_dserve_nolive=1&mode=1#/route?tab=2"
	if second.NoLiveURL != wantSecondNoLive {
		t.Fatalf("second.NoLiveURL = %q, want %q", second.NoLiveURL, wantSecondNoLive)
	}

	// List must expose canonical base mount URL without being clobbered by per-call entry.
	records := reg.List()
	if len(records) != 1 {
		t.Fatalf("expected 1 mount, got %d", len(records))
	}
	wantBaseURL := "http://localhost:9012/m/" + first.MountID + "/"
	if records[0].URL != wantBaseURL {
		t.Fatalf("List URL = %q, want %q", records[0].URL, wantBaseURL)
	}
	if records[0].Name != "docs" {
		t.Fatalf("expected existing Name to be preserved, got %q", records[0].Name)
	}

	// Turning Live off via explicit &false still emits valid NoLiveURL.
	third, err := reg.Serve(ServeRequest{
		Path: dir,
		Live: boolPtr(false),
	})
	if err != nil {
		t.Fatalf("third Serve: %v", err)
	}
	if third.Live {
		t.Fatalf("expected Live=false")
	}
	if !strings.Contains(third.NoLiveURL, "_dserve_nolive=1") {
		t.Fatalf("expected NoLiveURL to always include _dserve_nolive=1, got %q", third.NoLiveURL)
	}
}

func TestRegistryValidationContradictionsAndNameConflict(t *testing.T) {
	root := t.TempDir()
	dirA := makeMountFixtureDir(t, root, "dirA")
	dirB := makeMountFixtureDir(t, root, "dirB")
	fileA := writeFixtureFile(t, dirA, "page.html", "<h1>Page</h1>")
	writeFixtureFile(t, dirA, ".env", "SECRET=1")
	outside := writeFixtureFile(t, root, "outside.txt", "nope")
	_ = os.Symlink(outside, filepath.Join(dirA, "escape.txt"))

	reg := NewRegistry(RegistryConfig{
		HMACSalt:    []byte("validation-test-salt-12345678901"),
		MaxIsolated: 1,
		PolicyOpts:  testPolicyOpts(t, root),
		URLCfg:      URLConfig{Port: 9012},
	})
	defer reg.Close(context.Background())

	// spa: true + explicit isolated: false -> INVALID_ARGS
	if _, err := reg.Serve(ServeRequest{
		Path:     dirA,
		SPA:      boolPtr(true),
		Isolated: boolPtr(false),
	}); security.CodeOf(err) != security.CodeInvalidArgs {
		t.Fatalf("expected CodeInvalidArgs for spa+isolated=false, got %v", err)
	}

	// spa: true + omitted isolated (nil) -> implies isolated: true, lifetime: session
	spaRes, err := reg.Serve(ServeRequest{
		Path: dirA,
		SPA:  boolPtr(true),
		Name: "spa-app",
	})
	if err != nil {
		t.Fatalf("Serve spa with nil isolated: %v", err)
	}
	if !spaRes.Isolated || !spaRes.SPA || spaRes.Lifetime != LifetimeSession || spaRes.BasePath != "/" {
		t.Fatalf("unexpected SPA serve result: %+v", spaRes)
	}

	// MaxIsolated cap (1) blocks a second isolated mount with CodePortInUse.
	if _, err := reg.Serve(ServeRequest{
		Path:     dirB,
		Isolated: boolPtr(true),
	}); security.CodeOf(err) != security.CodePortInUse {
		t.Fatalf("expected CodePortInUse at MaxIsolated cap, got %v", err)
	}

	// Name conflict against different mount (even same path with different isolated mode).
	if _, err := reg.Serve(ServeRequest{
		Path: dirA,
		Name: "spa-app",
	}); security.CodeOf(err) != security.CodeNameConflict {
		t.Fatalf("expected CodeNameConflict for duplicate name, got %v", err)
	}

	// Single-file + entry -> INVALID_ARGS
	if _, err := reg.Serve(ServeRequest{
		Path:  fileA,
		Entry: "page.html",
	}); security.CodeOf(err) != security.CodeInvalidArgs {
		t.Fatalf("expected CodeInvalidArgs for file+entry, got %v", err)
	}

	// Single-file + spa/zip -> INVALID_ARGS
	if _, err := reg.Serve(ServeRequest{
		Path: fileA,
		Zip:  boolPtr(true),
	}); security.CodeOf(err) != security.CodeInvalidArgs {
		t.Fatalf("expected CodeInvalidArgs for file+zip, got %v", err)
	}
	if _, err := reg.Serve(ServeRequest{
		Path: fileA,
		SPA:  boolPtr(true),
	}); security.CodeOf(err) != security.CodeInvalidArgs {
		t.Fatalf("expected CodeInvalidArgs for file+spa, got %v", err)
	}

	// Missing entry -> NOT_FOUND
	if _, err := reg.Serve(ServeRequest{
		Path:  dirA,
		Entry: "does-not-exist.html",
	}); security.CodeOf(err) != security.CodeNotFound {
		t.Fatalf("expected CodeNotFound for missing entry, got %v", err)
	}

	// Escaping entry -> INVALID_PATH
	if _, err := reg.Serve(ServeRequest{
		Path:  dirA,
		Entry: "../outside.txt",
	}); security.CodeOf(err) != security.CodeInvalidPath {
		t.Fatalf("expected CodeInvalidPath for escaping entry, got %v", err)
	}

	// Policy-denied dotfile entry -> POLICY_DENIED
	if _, err := reg.Serve(ServeRequest{
		Path:  dirA,
		Entry: ".env",
	}); security.CodeOf(err) != security.CodePolicyDenied {
		t.Fatalf("expected CodePolicyDenied for .env entry, got %v", err)
	}

	// Symlink escaping mount root (if symlink creation succeeded on host) -> POLICY_DENIED
	if _, lstatErr := os.Lstat(filepath.Join(dirA, "escape.txt")); lstatErr == nil {
		if _, err := reg.Serve(ServeRequest{
			Path:  dirA,
			Entry: "escape.txt",
		}); security.CodeOf(err) != security.CodePolicyDenied {
			t.Fatalf("expected CodePolicyDenied for escaping symlink entry, got %v", err)
		}
	}
}

func TestResolveTargetRemoveAndAmbiguity(t *testing.T) {
	root := t.TempDir()
	dir := makeMountFixtureDir(t, root, "project")
	writeFixtureFile(t, dir, "index.html", "<h1>Hi</h1>")
	staleDir := makeMountFixtureDir(t, root, "ephemeral")
	writeFixtureFile(t, staleDir, "index.html", "<h1>Temp</h1>")

	reg := NewRegistry(RegistryConfig{
		HMACSalt:   []byte("resolve-test-salt-12345678901234"),
		PolicyOpts: testPolicyOpts(t, root),
		URLCfg: URLConfig{
			Scheme:        "http",
			Host:          "localhost",
			Port:          9012,
			PublicBaseURL: "https://preview.example.com/dserve/",
		},
	})
	defer reg.Close(context.Background())

	shared, err := reg.Serve(ServeRequest{Path: dir, Name: "shared-proj"})
	if err != nil {
		t.Fatalf("Serve shared: %v", err)
	}
	isolated, err := reg.Serve(ServeRequest{Path: dir, Isolated: boolPtr(true), Name: "iso-proj"})
	if err != nil {
		t.Fatalf("Serve isolated: %v", err)
	}
	stale, err := reg.Serve(ServeRequest{Path: staleDir})
	if err != nil {
		t.Fatalf("Serve stale: %v", err)
	}

	// Empty or both target+all rejected.
	if _, err := reg.Remove("", false); security.CodeOf(err) != security.CodeInvalidArgs {
		t.Fatalf("expected CodeInvalidArgs for empty Remove, got %v", err)
	}
	if _, err := reg.Remove(shared.MountID, true); security.CodeOf(err) != security.CodeInvalidArgs {
		t.Fatalf("expected CodeInvalidArgs for target+all Remove, got %v", err)
	}
	if _, _, err := reg.Reload("", false); security.CodeOf(err) != security.CodeInvalidArgs {
		t.Fatalf("expected CodeInvalidArgs for empty Reload, got %v", err)
	}

	// Path matching BOTH shared and isolated mounts must return AMBIGUOUS_TARGET listing both IDs/URLs.
	_, err = reg.ResolveTarget(dir)
	if security.CodeOf(err) != security.CodeAmbiguousTarget {
		t.Fatalf("expected CodeAmbiguousTarget, got %v", err)
	}
	if !strings.Contains(err.Error(), shared.MountID) || !strings.Contains(err.Error(), isolated.MountID) {
		t.Fatalf("expected AMBIGUOUS_TARGET error to list both IDs, got %q", err.Error())
	}
	if !strings.Contains(err.Error(), shared.URL) || !strings.Contains(err.Error(), isolated.URL) {
		t.Fatalf("expected AMBIGUOUS_TARGET error to list both URLs, got %q", err.Error())
	}

	// Resolve by exact ID, Name, subpath proxy URL, and isolated URL.
	for _, tc := range []struct {
		label  string
		target string
		wantID string
	}{
		{"shared id", shared.MountID, shared.MountID},
		{"shared name", "shared-proj", shared.MountID},
		{"shared subpath proxy url", shared.URL + "sub/page.html?a=1#frag", shared.MountID},
		{"isolated id", isolated.MountID, isolated.MountID},
		{"isolated name", "iso-proj", isolated.MountID},
		{"isolated url", isolated.URL + "app/route?k=v#h", isolated.MountID},
	} {
		recs, err := reg.ResolveTarget(tc.target)
		if err != nil {
			t.Fatalf("ResolveTarget(%s=%q): %v", tc.label, tc.target, err)
		}
		if len(recs) != 1 || recs[0].ID != tc.wantID {
			t.Fatalf("ResolveTarget(%s): got %+v, want %q", tc.label, recs, tc.wantID)
		}
	}

	// Deleted directory on disk can still be resolved and removed by path.
	if err := os.RemoveAll(staleDir); err != nil {
		t.Fatalf("RemoveAll staleDir: %v", err)
	}
	removed, err := reg.Remove(filepath.ToSlash(staleDir), false)
	if err != nil {
		t.Fatalf("Remove deleted dir by path: %v", err)
	}
	if len(removed) != 1 || removed[0].ID != stale.MountID {
		t.Fatalf("expected stale mount removed, got %+v", removed)
	}

	// Removing isolated mount disambiguates path so path now resolves to shared mount.
	if _, err := reg.Remove(isolated.MountID, false); err != nil {
		t.Fatalf("Remove isolated: %v", err)
	}
	recs, err := reg.ResolveTarget(dir)
	if err != nil || len(recs) != 1 || recs[0].ID != shared.MountID {
		t.Fatalf("expected disambiguated path to resolve to shared mount, got recs=%+v err=%v", recs, err)
	}
}

func TestResolveTargetIgnoresRelativeDaemonCWD(t *testing.T) {
	root := t.TempDir()
	projA := makeMountFixtureDir(t, root, "projA")
	distA := makeMountFixtureDir(t, projA, "dist")
	projB := makeMountFixtureDir(t, root, "projB")
	distB := makeMountFixtureDir(t, projB, "dist")

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(projA); err != nil {
		t.Fatalf("Chdir projA: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	reg := NewRegistry(RegistryConfig{
		HMACSalt:   []byte("rel-cwd-test-salt-12345678901234"),
		PolicyOpts: testPolicyOpts(t, root),
		URLCfg:     URLConfig{Port: 9012},
	})
	defer reg.Close(context.Background())

	mountA, err := reg.Serve(ServeRequest{Path: distA})
	if err != nil {
		t.Fatalf("Serve distA: %v", err)
	}
	mountB, err := reg.Serve(ServeRequest{Path: distB})
	if err != nil {
		t.Fatalf("Serve distB: %v", err)
	}

	// Non-absolute targets must never resolve against the daemon process CWD (projA).
	for _, rel := range []string{"dist", "./dist"} {
		if _, err := reg.ResolveTarget(rel); security.CodeOf(err) != security.CodeNotFound {
			t.Fatalf("ResolveTarget(%q) = %v, want NOT_FOUND", rel, err)
		}
		if _, err := reg.Remove(rel, false); security.CodeOf(err) != security.CodeNotFound {
			t.Fatalf("Remove(%q) = %v, want NOT_FOUND", rel, err)
		}
		if _, _, err := reg.Reload(rel, false); security.CodeOf(err) != security.CodeNotFound {
			t.Fatalf("Reload(%q) = %v, want NOT_FOUND", rel, err)
		}
	}

	// Absolute paths still match their respective mounts.
	recs, err := reg.ResolveTarget(distB)
	if err != nil || len(recs) != 1 || recs[0].ID != mountB.MountID {
		t.Fatalf("ResolveTarget(distB) = (%+v, %v), want %q", recs, err, mountB.MountID)
	}
	recs, err = reg.ResolveTarget(distA)
	if err != nil || len(recs) != 1 || recs[0].ID != mountA.MountID {
		t.Fatalf("ResolveTarget(distA) = (%+v, %v), want %q", recs, err, mountA.MountID)
	}

	// Exact mount names still match even when identical to a relative directory name.
	if _, err := reg.Serve(ServeRequest{Path: distB, Name: "dist"}); err != nil {
		t.Fatalf("name distB: %v", err)
	}
	recs, err = reg.ResolveTarget("dist")
	if err != nil || len(recs) != 1 || recs[0].ID != mountB.MountID {
		t.Fatalf("ResolveTarget(exact name dist) = (%+v, %v), want %q", recs, err, mountB.MountID)
	}
}

func TestNormalizeTargetPathPreStatRejection(t *testing.T) {
	root := t.TempDir()
	dir := makeMountFixtureDir(t, root, "site")
	writeFixtureFile(t, dir, "index.html", "<h1>Site</h1>")

	reg := NewRegistry(RegistryConfig{
		HMACSalt:   []byte("prestat-target-salt-123456789012"),
		PolicyOpts: testPolicyOpts(t, root),
		URLCfg:     URLConfig{Port: 9012},
	})
	defer reg.Close(context.Background())

	served, err := reg.Serve(ServeRequest{Path: dir, Name: "docs:v1"})
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}

	unsafeTargets := []string{
		`\\192.0.2.1\share\dir`,
		`//192.0.2.1/share/dir`,
		`\\?\UNC\192.0.2.1\share`,
		`\\.\pipe\dserve`,
		`file:///tmp/site`,
		filepath.Join(dir, "index.html:stream"),
		filepath.Join(dir, "CON"),
		filepath.Join(dir, "bad\x00dir"),
	}
	if runtime.GOOS == "windows" {
		unsafeTargets = append(unsafeTargets, `\\?\`+dir)
	}

	start := time.Now()
	for _, raw := range unsafeTargets {
		if got, ok := normalizeTargetPath(raw); ok || got != "" {
			t.Fatalf("normalizeTargetPath(%q) = (%q, %v), want (\"\", false)", raw, got, ok)
		}
		if _, err := reg.ResolveTarget(raw); security.CodeOf(err) != security.CodeNotFound {
			t.Fatalf("ResolveTarget(%q) = %v, want NOT_FOUND", raw, err)
		}
		if _, err := reg.Remove(raw, false); security.CodeOf(err) != security.CodeNotFound {
			t.Fatalf("Remove(%q) = %v, want NOT_FOUND", raw, err)
		}
		if _, _, err := reg.Reload(raw, false); security.CodeOf(err) != security.CodeNotFound {
			t.Fatalf("Reload(%q) = %v, want NOT_FOUND", raw, err)
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("unsafe target checks took %v, expected immediate pre-stat rejection without filesystem/network I/O", elapsed)
	}

	// Friendly names that fail path pre-stat (e.g., containing ':') still resolve by exact name.
	recs, err := reg.ResolveTarget("docs:v1")
	if err != nil || len(recs) != 1 || recs[0].ID != served.MountID {
		t.Fatalf("ResolveTarget(friendly name) = (%+v, %v), want %q", recs, err, served.MountID)
	}
	// Valid local absolute path still resolves normally.
	recs, err = reg.ResolveTarget(dir)
	if err != nil || len(recs) != 1 || recs[0].ID != served.MountID {
		t.Fatalf("ResolveTarget(dir) = (%+v, %v), want %q", recs, err, served.MountID)
	}
}

func TestBuildNoLiveURLAndURLFormatting(t *testing.T) {
	got, err := BuildNoLiveURL("http://localhost:9012/m/abc/index.html?a=1&b=2#/route?tab=3")
	if err != nil {
		t.Fatalf("BuildNoLiveURL: %v", err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", got, err)
	}
	if u.Query().Get("_dserve_nolive") != "1" || u.Query().Get("a") != "1" || u.Query().Get("b") != "2" {
		t.Fatalf("unexpected query in %q", got)
	}
	if u.Fragment != "/route?tab=3" {
		t.Fatalf("fragment mangled: got %q, want %q (full=%q)", u.Fragment, "/route?tab=3", got)
	}
	if strings.Index(got, "_dserve_nolive=1") > strings.Index(got, "#") {
		t.Fatalf("_dserve_nolive=1 placed after fragment in %q", got)
	}

	// ScopeFile URL emission + host: 127.0.0.1 + public_base_url vs isolated
	root := t.TempDir()
	dir := makeMountFixtureDir(t, root, "files")
	filePath := writeFixtureFile(t, dir, "my report.html", "<h1>Report</h1>")

	regHost := NewRegistry(RegistryConfig{
		HMACSalt:   []byte("url-host-test-salt-1234567890123"),
		PolicyOpts: testPolicyOpts(t, root),
		URLCfg:     URLConfig{Scheme: "http", Host: "127.0.0.1", Port: 9015},
	})
	defer regHost.Close(context.Background())

	fileRes, err := regHost.Serve(ServeRequest{Path: filePath})
	if err != nil {
		t.Fatalf("Serve file: %v", err)
	}
	wantFileURL := "http://127.0.0.1:9015/m/" + fileRes.MountID + "/my%20report.html"
	if fileRes.URL != wantFileURL || fileRes.BasePath != "/m/"+fileRes.MountID+"/" {
		t.Fatalf("ScopeFile shared result = %+v, want URL=%q", fileRes, wantFileURL)
	}

	isoFileRes, err := regHost.Serve(ServeRequest{Path: filePath, Isolated: boolPtr(true)})
	if err != nil {
		t.Fatalf("Serve isolated file: %v", err)
	}
	if !strings.HasPrefix(isoFileRes.URL, "http://127.0.0.1:") || !strings.HasSuffix(isoFileRes.URL, "/my%20report.html") || isoFileRes.BasePath != "/" {
		t.Fatalf("ScopeFile isolated result = %+v", isoFileRes)
	}
}

func TestHintsSingleFileAndSuggestedEntry(t *testing.T) {
	root := t.TempDir()

	// Single-file HTML with sibling CSS -> emits hint.
	withSiblings := makeMountFixtureDir(t, root, "with-siblings")
	htmlWithSib := writeFixtureFile(t, withSiblings, "report.html", "<h1>Report</h1>")
	writeFixtureFile(t, withSiblings, "style.css", "body{}")

	// Single-file HTML with no sibling assets -> no hint.
	alone := makeMountFixtureDir(t, root, "alone")
	htmlAlone := writeFixtureFile(t, alone, "standalone.html", "<h1>Solo</h1>")

	// Dir without index.html with single non-hidden HTML file -> SuggestedEntry populated.
	oneHTMLDir := makeMountFixtureDir(t, root, "one-html")
	writeFixtureFile(t, oneHTMLDir, "dashboard.html", "<h1>Dash</h1>")
	writeFixtureFile(t, oneHTMLDir, ".hidden.html", "<h1>Hidden</h1>")

	// Dir with index.html -> no SuggestedEntry.
	withIndexDir := makeMountFixtureDir(t, root, "with-index")
	writeFixtureFile(t, withIndexDir, "index.html", "<h1>Idx</h1>")
	writeFixtureFile(t, withIndexDir, "other.html", "<h1>Other</h1>")

	// Dir with two HTML files and no index.html -> no SuggestedEntry.
	twoHTMLDir := makeMountFixtureDir(t, root, "two-html")
	writeFixtureFile(t, twoHTMLDir, "a.html", "<h1>A</h1>")
	writeFixtureFile(t, twoHTMLDir, "b.html", "<h1>B</h1>")

	reg := NewRegistry(RegistryConfig{
		PolicyOpts: testPolicyOpts(t, root),
		URLCfg:     URLConfig{Port: 9012},
	})
	defer reg.Close(context.Background())

	resSib, err := reg.Serve(ServeRequest{Path: htmlWithSib})
	if err != nil {
		t.Fatalf("Serve htmlWithSib: %v", err)
	}
	if !strings.Contains(resSib.Hint, "Single-file scope serves only this file") {
		t.Fatalf("expected single-file sibling hint, got %q", resSib.Hint)
	}

	resAlone, err := reg.Serve(ServeRequest{Path: htmlAlone})
	if err != nil {
		t.Fatalf("Serve htmlAlone: %v", err)
	}
	if resAlone.Hint != "" {
		t.Fatalf("expected empty hint for standalone HTML file, got %q", resAlone.Hint)
	}

	resOne, err := reg.Serve(ServeRequest{Path: oneHTMLDir})
	if err != nil {
		t.Fatalf("Serve oneHTMLDir: %v", err)
	}
	if resOne.SuggestedEntry != "dashboard.html" || resOne.Hint == "" {
		t.Fatalf("expected SuggestedEntry=dashboard.html and hint, got %+v", resOne)
	}

	resIdx, err := reg.Serve(ServeRequest{Path: withIndexDir})
	if err != nil {
		t.Fatalf("Serve withIndexDir: %v", err)
	}
	if resIdx.SuggestedEntry != "" {
		t.Fatalf("expected empty SuggestedEntry when index.html exists, got %q", resIdx.SuggestedEntry)
	}

	resTwo, err := reg.Serve(ServeRequest{Path: twoHTMLDir})
	if err != nil {
		t.Fatalf("Serve twoHTMLDir: %v", err)
	}
	if resTwo.SuggestedEntry != "" {
		t.Fatalf("expected empty SuggestedEntry when multiple HTML files exist, got %q", resTwo.SuggestedEntry)
	}
}

func TestExportAndRestoreShared(t *testing.T) {
	root := t.TempDir()
	allowedRoot := makeMountFixtureDir(t, root, "allowed")
	deniedLaterRoot := makeMountFixtureDir(t, root, "denied-later")

	dirKeep1 := makeMountFixtureDir(t, allowedRoot, "keep1")
	dirKeep2 := makeMountFixtureDir(t, allowedRoot, "keep2")
	dirDeleted := makeMountFixtureDir(t, allowedRoot, "deleted")
	dirDenied := makeMountFixtureDir(t, deniedLaterRoot, "denied")
	dirScopeSwap := makeMountFixtureDir(t, allowedRoot, "swap")

	salt := []byte("persist-test-salt-12345678901234")
	reg1 := NewRegistry(RegistryConfig{
		HMACSalt:   salt,
		PolicyOpts: testPolicyOpts(t, root),
		URLCfg:     URLConfig{Port: 9012},
	})
	defer reg1.Close(context.Background())

	if _, err := reg1.Serve(ServeRequest{Path: dirKeep1, Name: "k1"}); err != nil {
		t.Fatalf("Serve keep1: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	if _, err := reg1.Serve(ServeRequest{Path: dirKeep2, Name: "k2"}); err != nil {
		t.Fatalf("Serve keep2: %v", err)
	}
	if _, err := reg1.Serve(ServeRequest{Path: dirDeleted}); err != nil {
		t.Fatalf("Serve deleted: %v", err)
	}
	if _, err := reg1.Serve(ServeRequest{Path: dirDenied}); err != nil {
		t.Fatalf("Serve denied: %v", err)
	}
	if _, err := reg1.Serve(ServeRequest{Path: dirScopeSwap}); err != nil {
		t.Fatalf("Serve scopeSwap: %v", err)
	}
	// Isolated mount must be excluded from ExportShared.
	if _, err := reg1.Serve(ServeRequest{Path: dirKeep1, Isolated: boolPtr(true)}); err != nil {
		t.Fatalf("Serve isolated: %v", err)
	}

	exported := reg1.ExportShared()
	if len(exported) != 5 {
		t.Fatalf("expected 5 shared persisted mounts (excluding isolated), got %d", len(exported))
	}

	// Delete one dir and swap one dir -> regular file before restore.
	if err := os.RemoveAll(dirDeleted); err != nil {
		t.Fatalf("remove dirDeleted: %v", err)
	}
	if err := os.RemoveAll(dirScopeSwap); err != nil {
		t.Fatalf("remove dirScopeSwap: %v", err)
	}
	if err := os.WriteFile(dirScopeSwap, []byte("now a file"), 0o644); err != nil {
		t.Fatalf("replace dirScopeSwap with file: %v", err)
	}

	// Restore with tighter AllowRoots (only allowedRoot) and lower MaxShared=1 (keeps MRU keep2).
	reg2 := NewRegistry(RegistryConfig{
		HMACSalt:   salt,
		MaxShared:  1,
		PolicyOpts: testPolicyOpts(t, allowedRoot),
		URLCfg:     URLConfig{Port: 9012},
	})
	defer reg2.Close(context.Background())

	restored, pruned := reg2.RestoreShared(exported)
	if restored != 1 || pruned != 4 {
		t.Fatalf("RestoreShared = (restored=%d, pruned=%d), want (1, 4)", restored, pruned)
	}
	list := reg2.List()
	if len(list) != 1 || list[0].Name != "k2" {
		t.Fatalf("expected MRU mount k2 to survive MaxShared truncation, got %+v", list)
	}
}

func TestRegistryConcurrencyRaceSafety(t *testing.T) {
	root := t.TempDir()
	dirShared := makeMountFixtureDir(t, root, "shared")
	dirIso := makeMountFixtureDir(t, root, "iso")
	writeFixtureFile(t, dirShared, "index.html", "<h1>S</h1>")
	writeFixtureFile(t, dirIso, "index.html", "<h1>I</h1>")

	reg := NewRegistry(RegistryConfig{
		PolicyOpts: testPolicyOpts(t, root),
		URLCfg:     URLConfig{Port: 9012},
	})
	defer reg.Close(context.Background())

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			live := idx%2 == 0
			if _, err := reg.Serve(ServeRequest{Path: dirShared, Live: &live}); err != nil {
				t.Errorf("concurrent shared Serve: %v", err)
			}
			if _, err := reg.Serve(ServeRequest{Path: dirIso, Isolated: boolPtr(true), Live: &live}); err != nil {
				t.Errorf("concurrent isolated Serve: %v", err)
			}
			_ = reg.List()
			_, _, _ = reg.Reload("", true)
		}(i)
	}
	wg.Wait()

	list := reg.List()
	if len(list) != 2 {
		t.Fatalf("expected exactly 2 mounts (1 shared + 1 isolated) after concurrent serves, got %d", len(list))
	}
}

func TestRegistryReuseUpdatesScopeOnFileDirSwap(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	swapPath := filepath.Join(root, "target")
	if err := os.WriteFile(swapPath, []byte("file-body"), 0644); err != nil {
		t.Fatal(err)
	}

	reg := NewRegistry(RegistryConfig{
		PolicyOpts: testPolicyOpts(t, root),
		URLCfg:     URLConfig{Port: 9012},
	})
	defer reg.Close(context.Background())

	for _, iso := range []bool{false, true} {
		// 1. Mount as single regular file.
		res1, err := reg.Serve(ServeRequest{Path: swapPath, Isolated: boolPtr(iso)})
		if err != nil {
			t.Fatalf("Serve(file, iso=%v): %v", iso, err)
		}
		if res1.Scope != security.ScopeFile {
			t.Fatalf("initial scope = %q, want file", res1.Scope)
		}

		// 2. Replace regular file with directory containing index.html and re-serve.
		if err := os.Remove(swapPath); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(swapPath, 0755); err != nil {
			t.Fatal(err)
		}
		writeFixtureFile(t, swapPath, "index.html", "<h1>Dir</h1>")

		res2, err := reg.Serve(ServeRequest{Path: swapPath, Entry: "index.html", Isolated: boolPtr(iso)})
		if err != nil {
			t.Fatalf("Serve(dir after file, iso=%v): %v", iso, err)
		}
		if !res2.Reused || res2.Scope != security.ScopeDir || !strings.HasSuffix(res2.URL, "/index.html") {
			t.Fatalf("dir reuse result (iso=%v) = %+v, want reused ScopeDir URL ending in /index.html", iso, res2)
		}

		// 3. Replace directory back with a regular file and re-serve.
		if err := os.RemoveAll(swapPath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(swapPath, []byte("file-body-2"), 0644); err != nil {
			t.Fatal(err)
		}

		res3, err := reg.Serve(ServeRequest{Path: swapPath, Isolated: boolPtr(iso)})
		if err != nil {
			t.Fatalf("Serve(file after dir, iso=%v): %v", iso, err)
		}
		if !res3.Reused || res3.Scope != security.ScopeFile || !strings.HasSuffix(res3.URL, "/target") {
			t.Fatalf("file reuse result (iso=%v) = %+v, want reused ScopeFile URL ending in /target", iso, res3)
		}
	}
}
