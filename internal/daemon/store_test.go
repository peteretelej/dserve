package daemon

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/peteretelej/dserve/v3/internal/mount"
	"github.com/peteretelej/dserve/v3/internal/security"
)

func TestLoadConfigMissingDefaultsAndReadOnly(t *testing.T) {
	t.Setenv("DSERVE_PORT", "")
	stateDir := filepath.Join(t.TempDir(), "state-does-not-exist")

	cfg, err := LoadConfig(stateDir, 0, false)
	if err != nil {
		t.Fatalf("LoadConfig missing file: unexpected error: %v", err)
	}
	if cfg.Port != 9012 {
		t.Fatalf("Port = %d, want 9012", cfg.Port)
	}
	if cfg.PortPinned {
		t.Fatalf("PortPinned = true, want false")
	}
	if cfg.Host != "localhost" {
		t.Fatalf("Host = %q, want localhost", cfg.Host)
	}
	if cfg.MaxMounts != 100 {
		t.Fatalf("MaxMounts = %d, want 100", cfg.MaxMounts)
	}
	if len(cfg.AllowedHosts) != 0 || cfg.PublicBaseURL != "" || len(cfg.AllowRoots) != 0 {
		t.Fatalf("unexpected non-empty optional fields: %+v", cfg)
	}
	if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadConfig must not create stateDir or config.json, stat err = %v", err)
	}
}

func TestLoadConfigValidFullAndUnmodified(t *testing.T) {
	t.Setenv("DSERVE_PORT", "")
	stateDir := t.TempDir()
	allowRoot := t.TempDir()
	resolvedRoot, err := filepath.EvalSymlinks(allowRoot)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}
	resolvedRoot = filepath.Clean(resolvedRoot)

	rawJSON := `{
  "schema_version": 1,
  "port": 9055,
  "host": "127.0.0.1",
  "allowed_hosts": ["preview.example.com", "alt.local:8443", "[::1]:9055"],
  "public_base_url": "https://preview.example.com/dserve",
  "allow_roots": [` + strconvQuoteForTest(allowRoot) + `],
  "max_mounts": 250,
  "tls": {
    "enabled": true,
    "cert": "/etc/ssl/cert.pem",
    "key": "/etc/ssl/key.pem"
  }
}`
	cfgPath := filepath.Join(stateDir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(rawJSON), 0600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	cfg, err := LoadConfig(stateDir, 0, false)
	if err != nil {
		t.Fatalf("LoadConfig valid: %v", err)
	}
	if cfg.Port != 9055 || !cfg.PortPinned {
		t.Fatalf("Port=%d PortPinned=%v, want 9055 true", cfg.Port, cfg.PortPinned)
	}
	if cfg.Host != "127.0.0.1" {
		t.Fatalf("Host=%q, want 127.0.0.1", cfg.Host)
	}
	if cfg.MaxMounts != 250 {
		t.Fatalf("MaxMounts=%d, want 250", cfg.MaxMounts)
	}
	if cfg.PublicBaseURL != "https://preview.example.com/dserve" {
		t.Fatalf("PublicBaseURL=%q", cfg.PublicBaseURL)
	}
	if len(cfg.AllowRoots) != 1 || cfg.AllowRoots[0] != resolvedRoot {
		t.Fatalf("AllowRoots=%v, want [%s]", cfg.AllowRoots, resolvedRoot)
	}
	if !cfg.TLS.Enabled || cfg.TLS.Cert != "/etc/ssl/cert.pem" || cfg.TLS.Key != "/etc/ssl/key.pem" {
		t.Fatalf("TLS=%+v", cfg.TLS)
	}

	afterBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config.json after LoadConfig: %v", err)
	}
	if string(afterBytes) != rawJSON {
		t.Fatalf("LoadConfig mutated config.json")
	}
}

func TestLoadConfigPortPinningPrecedence(t *testing.T) {
	stateDir := t.TempDir()
	cfgPath := filepath.Join(stateDir, "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"port": 9020}`), 0600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	t.Run("config port pins", func(t *testing.T) {
		t.Setenv("DSERVE_PORT", "")
		cfg, err := LoadConfig(stateDir, 0, false)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if cfg.Port != 9020 || !cfg.PortPinned {
			t.Fatalf("got Port=%d Pinned=%v, want 9020 true", cfg.Port, cfg.PortPinned)
		}
	})

	t.Run("DSERVE_PORT overrides config port", func(t *testing.T) {
		t.Setenv("DSERVE_PORT", "9030")
		cfg, err := LoadConfig(stateDir, 0, false)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if cfg.Port != 9030 || !cfg.PortPinned {
			t.Fatalf("got Port=%d Pinned=%v, want 9030 true", cfg.Port, cfg.PortPinned)
		}
	})

	t.Run("flag port overrides DSERVE_PORT and config port", func(t *testing.T) {
		t.Setenv("DSERVE_PORT", "9030")
		cfg, err := LoadConfig(stateDir, 9040, true)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if cfg.Port != 9040 || !cfg.PortPinned {
			t.Fatalf("got Port=%d Pinned=%v, want 9040 true", cfg.Port, cfg.PortPinned)
		}
	})

	t.Run("invalid DSERVE_PORT fails closed", func(t *testing.T) {
		t.Setenv("DSERVE_PORT", "not-a-port")
		_, err := LoadConfig(stateDir, 0, false)
		if security.CodeOf(err) != security.CodeConfigInvalid {
			t.Fatalf("code=%q err=%v, want %s", security.CodeOf(err), err, security.CodeConfigInvalid)
		}
	})

	t.Run("out of range flag port fails closed", func(t *testing.T) {
		t.Setenv("DSERVE_PORT", "")
		_, err := LoadConfig(stateDir, 70000, true)
		if security.CodeOf(err) != security.CodeConfigInvalid {
			t.Fatalf("code=%q err=%v, want %s", security.CodeOf(err), err, security.CodeConfigInvalid)
		}
	})
}

func TestLoadConfigFailClosedValidationAndLineCol(t *testing.T) {
	t.Setenv("DSERVE_PORT", "")

	t.Run("malformed JSON includes path line and column", func(t *testing.T) {
		stateDir := t.TempDir()
		cfgPath := filepath.Join(stateDir, "config.json")
		content := "{\n  \"host\": \"localhost\",\n  \"port\": bad\n}\n"
		if err := os.WriteFile(cfgPath, []byte(content), 0600); err != nil {
			t.Fatalf("write config.json: %v", err)
		}
		_, err := LoadConfig(stateDir, 0, false)
		if security.CodeOf(err) != security.CodeConfigInvalid {
			t.Fatalf("code=%q err=%v, want %s", security.CodeOf(err), err, security.CodeConfigInvalid)
		}
		if !strings.Contains(err.Error(), cfgPath+":3:11") {
			t.Fatalf("expected error with %s:3:11, got: %v", cfgPath, err)
		}
	})

	t.Run("type mismatch includes path line and column", func(t *testing.T) {
		stateDir := t.TempDir()
		cfgPath := filepath.Join(stateDir, "config.json")
		content := "{\n  \"port\": \"9012\"\n}\n"
		if err := os.WriteFile(cfgPath, []byte(content), 0600); err != nil {
			t.Fatalf("write config.json: %v", err)
		}
		_, err := LoadConfig(stateDir, 0, false)
		if security.CodeOf(err) != security.CodeConfigInvalid {
			t.Fatalf("code=%q err=%v, want %s", security.CodeOf(err), err, security.CodeConfigInvalid)
		}
		if !strings.Contains(err.Error(), cfgPath+":2:") {
			t.Fatalf("expected error with %s:2:, got: %v", cfgPath, err)
		}
	})

	regularFile := filepath.Join(t.TempDir(), "not-a-dir.txt")
	if err := os.WriteFile(regularFile, []byte("x"), 0600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}

	cases := []struct {
		name        string
		body        string
		wantSubstr  string
	}{
		{"unknown key", `{"bogus": true}`, "unknown field"},
		{"trailing JSON token", `{} {"extra": 1}`, "trailing"},
		{"trailing garbage", `{}}`, "invalid JSON"},
		{"null document", `null`, "JSON object"},
		{"bad schema_version", `{"schema_version": 2}`, "schema_version"},
		{"port zero", `{"port": 0}`, "invalid port"},
		{"port too high", `{"port": 65536}`, "invalid port"},
		{"invalid host wildcard", `{"host": "0.0.0.0"}`, "invalid host"},
		{"invalid host remote", `{"host": "example.com"}`, "invalid host"},
		{"max_mounts zero", `{"max_mounts": 0}`, "invalid max_mounts"},
		{"max_mounts too high", `{"max_mounts": 1001}`, "invalid max_mounts"},
		{"allowed_hosts wildcard", `{"allowed_hosts": ["*.example.com"]}`, "allowed_hosts"},
		{"allowed_hosts whitespace", `{"allowed_hosts": [" example.com"]}`, "allowed_hosts"},
		{"allowed_hosts scheme", `{"allowed_hosts": ["http://example.com"]}`, "allowed_hosts"},
		{"allowed_hosts path", `{"allowed_hosts": ["example.com/foo"]}`, "allowed_hosts"},
		{"allowed_hosts query", `{"allowed_hosts": ["example.com?a=1"]}`, "allowed_hosts"},
		{"allowed_hosts fragment", `{"allowed_hosts": ["example.com#frag"]}`, "allowed_hosts"},
		{"public_base_url bad scheme", `{"public_base_url": "ftp://localhost:9012"}`, "http or https"},
		{"public_base_url userinfo", `{"public_base_url": "https://user:pass@localhost"}`, "userinfo"},
		{"public_base_url query", `{"public_base_url": "https://localhost/?a=1"}`, "query"},
		{"public_base_url fragment", `{"public_base_url": "https://localhost/#top"}`, "fragment"},
		{"public_base_url not allowed", `{"public_base_url": "https://preview.example.com"}`, "allowed_hosts"},
		{"public_base_url port mismatch", `{"allowed_hosts": ["preview.example.com:8443"], "public_base_url": "https://preview.example.com:9443"}`, "allowed_hosts"},
		{"allow_roots relative", `{"allow_roots": ["relative/dir"]}`, "absolute"},
		{"allow_roots file", `{"allow_roots": [` + strconvQuoteForTest(regularFile) + `]}`, "directory"},
		{"tls cert without key", `{"tls": {"enabled": true, "cert": "/tmp/a.crt"}}`, "incomplete tls"},
		{"tls key without cert", `{"tls": {"enabled": true, "key": "/tmp/a.key"}}`, "incomplete tls"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(stateDir, "config.json"), []byte(tc.body), 0600); err != nil {
				t.Fatalf("write config.json: %v", err)
			}
			_, err := LoadConfig(stateDir, 0, false)
			if security.CodeOf(err) != security.CodeConfigInvalid {
				t.Fatalf("code=%q err=%v, want %s", security.CodeOf(err), err, security.CodeConfigInvalid)
			}
			if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("err=%q does not contain %q", err.Error(), tc.wantSubstr)
			}
		})
	}

	t.Run("public_base_url loopback allowed without allowed_hosts", func(t *testing.T) {
		stateDir := t.TempDir()
		body := `{"public_base_url": "http://localhost:9012/prefix", "tls": {"enabled": true}}`
		if err := os.WriteFile(filepath.Join(stateDir, "config.json"), []byte(body), 0600); err != nil {
			t.Fatalf("write config.json: %v", err)
		}
		cfg, err := LoadConfig(stateDir, 0, false)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if cfg.PublicBaseURL != "http://localhost:9012/prefix" || !cfg.TLS.Enabled {
			t.Fatalf("unexpected cfg: %+v", cfg)
		}
	})
}

func TestDaemonStateAtomicRoundTripAndPIDGuardedRemove(t *testing.T) {
	stateDir := t.TempDir()

	if _, err := ReadDaemonState(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadDaemonState missing err=%v, want os.ErrNotExist", err)
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	want := DaemonState{
		PID:          4242,
		InstanceID:   "inst-1234",
		Version:      "4.0.0",
		ControlAddr:  "127.0.0.1:54321",
		DataURL:      "http://localhost:9012",
		PortFallback: true,
		Token:        "secret-control-token",
		StartedAt:    now,
	}
	if err := WriteDaemonState(stateDir, want); err != nil {
		t.Fatalf("WriteDaemonState: %v", err)
	}

	assertNoTempFiles(t, stateDir)

	got, err := ReadDaemonState(stateDir)
	if err != nil {
		t.Fatalf("ReadDaemonState: %v", err)
	}
	if *got != want {
		t.Fatalf("DaemonState mismatch:\n got: %+v\nwant: %+v", *got, want)
	}

	// Non-matching PID must preserve daemon.json.
	if err := RemoveDaemonStateIfOwned(stateDir, 9999); err != nil {
		t.Fatalf("RemoveDaemonStateIfOwned other PID: %v", err)
	}
	if _, err := ReadDaemonState(stateDir); err != nil {
		t.Fatalf("daemon.json was removed for non-owning PID: %v", err)
	}

	// Matching PID removes daemon.json.
	if err := RemoveDaemonStateIfOwned(stateDir, 4242); err != nil {
		t.Fatalf("RemoveDaemonStateIfOwned owning PID: %v", err)
	}
	if _, err := ReadDaemonState(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("daemon.json still exists after owning PID removal: %v", err)
	}

	// Removing again when absent is idempotent.
	if err := RemoveDaemonStateIfOwned(stateDir, 4242); err != nil {
		t.Fatalf("RemoveDaemonStateIfOwned absent: %v", err)
	}
}

func TestRemoveDaemonStateIfOwnedConcurrentReaders(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	sampleState := DaemonState{
		PID:         4242,
		InstanceID:  "inst-retry",
		Version:     "4.0.0",
		ControlAddr: "127.0.0.1:54321",
		DataURL:     "http://localhost:9012",
		Token:       "tok",
		StartedAt:   now,
	}

	t.Run("retries while open handle releases", func(t *testing.T) {
		stateDir := t.TempDir()
		if err := WriteDaemonState(stateDir, sampleState); err != nil {
			t.Fatalf("WriteDaemonState: %v", err)
		}

		path := filepath.Join(stateDir, "daemon.json")
		f, err := os.Open(path)
		if err != nil {
			t.Fatalf("open daemon.json: %v", err)
		}
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			time.Sleep(20 * time.Millisecond)
			_ = f.Close()
		}()
		defer func() { <-closed }()

		if err := RemoveDaemonStateIfOwned(stateDir, sampleState.PID); err != nil {
			t.Fatalf("RemoveDaemonStateIfOwned with concurrent open handle: %v", err)
		}
		<-closed
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("daemon.json still exists after removal: err=%v", err)
		}
	})

	t.Run("removes reliably under concurrent ReadDaemonState polling", func(t *testing.T) {
		stateDir := t.TempDir()
		path := filepath.Join(stateDir, "daemon.json")

		for iter := 0; iter < 5; iter++ {
			if err := WriteDaemonState(stateDir, sampleState); err != nil {
				t.Fatalf("iter %d WriteDaemonState: %v", iter, err)
			}

			stop := make(chan struct{})
			var wg sync.WaitGroup
			for r := 0; r < 2; r++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						select {
						case <-stop:
							return
						default:
							_, _ = ReadDaemonState(stateDir)
							time.Sleep(time.Millisecond)
						}
					}
				}()
			}

			time.Sleep(5 * time.Millisecond)
			err := RemoveDaemonStateIfOwned(stateDir, sampleState.PID)
			close(stop)
			wg.Wait()

			if err != nil {
				t.Fatalf("iter %d RemoveDaemonStateIfOwned: %v", iter, err)
			}
			if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("iter %d daemon.json still exists after removal: err=%v", iter, statErr)
			}
		}
	})
}

func TestMountsFileRoundTripAndCorruptQuarantine(t *testing.T) {
	stateDir := t.TempDir()

	// Missing file generates fresh 32-byte salt without error.
	salt, mounts, quarantined, err := LoadMountsFile(stateDir)
	if err != nil {
		t.Fatalf("LoadMountsFile missing: %v", err)
	}
	if len(salt) != 32 {
		t.Fatalf("salt len=%d, want 32", len(salt))
	}
	if mounts != nil || quarantined != "" {
		t.Fatalf("unexpected mounts=%v quarantined=%q", mounts, quarantined)
	}

	now := time.Now().UTC().Truncate(time.Second)
	wantMounts := []mount.PersistedMount{
		{
			ID:            "abcdefghijklmnopqrstuvwxyz",
			Name:          "docs",
			CanonicalPath: filepath.Join(stateDir, "docs"),
			Scope:         security.ScopeDir,
			Live:          true,
			Zip:           false,
			CreatedAt:     now.Add(-2 * time.Minute),
			UpdatedAt:     now.Add(-time.Minute),
			LastUsedAt:    now,
		},
	}
	if err := SaveMountsFile(stateDir, salt, wantMounts); err != nil {
		t.Fatalf("SaveMountsFile: %v", err)
	}
	assertNoTempFiles(t, stateDir)

	gotSalt, gotMounts, quarantined, err := LoadMountsFile(stateDir)
	if err != nil {
		t.Fatalf("LoadMountsFile round-trip: %v", err)
	}
	if quarantined != "" {
		t.Fatalf("unexpected quarantine=%q", quarantined)
	}
	if !bytes.Equal(gotSalt, salt) {
		t.Fatalf("salt mismatch")
	}
	if len(gotMounts) != 1 || gotMounts[0] != wantMounts[0] {
		t.Fatalf("mounts mismatch:\n got: %+v\nwant: %+v", gotMounts, wantMounts)
	}

	corruptCases := []struct {
		name string
		data string
	}{
		{"invalid json", `{corrupt`},
		{"unsupported schema version", `{"schema_version": 99, "hmac_salt": "` + hex.EncodeToString(salt) + `", "mounts": []}`},
		{"short salt", `{"schema_version": 1, "hmac_salt": "deadbeef", "mounts": []}`},
		{"invalid hex salt", `{"schema_version": 1, "hmac_salt": "` + strings.Repeat("zz", 32) + `", "mounts": []}`},
	}

	var prevQuarantines []string
	for _, tc := range corruptCases {
		t.Run(tc.name, func(t *testing.T) {
			mountsPath := filepath.Join(stateDir, "mounts.json")
			if err := os.WriteFile(mountsPath, []byte(tc.data), 0600); err != nil {
				t.Fatalf("write corrupt mounts.json: %v", err)
			}

			freshSalt, loadedMounts, qPath, err := LoadMountsFile(stateDir)
			if err != nil {
				t.Fatalf("LoadMountsFile corrupt: %v", err)
			}
			if len(freshSalt) != 32 {
				t.Fatalf("fresh salt len=%d, want 32", len(freshSalt))
			}
			if loadedMounts != nil {
				t.Fatalf("expected nil mounts after quarantine, got %+v", loadedMounts)
			}
			if qPath == "" || !strings.HasPrefix(filepath.Base(qPath), "mounts.json.corrupt.") {
				t.Fatalf("unexpected quarantinedPath=%q", qPath)
			}
			qBytes, err := os.ReadFile(qPath)
			if err != nil {
				t.Fatalf("read quarantined file %s: %v", qPath, err)
			}
			if string(qBytes) != tc.data {
				t.Fatalf("quarantined file contents mismatch")
			}
			if _, err := os.Stat(mountsPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("original corrupt mounts.json should have been moved, stat err=%v", err)
			}
			for _, prev := range prevQuarantines {
				if prev == qPath {
					t.Fatalf("quarantine collision overwrote prior file %s", prev)
				}
			}
			prevQuarantines = append(prevQuarantines, qPath)
		})
	}
}

func TestAuditLoggerScrubbingCRLFAndRotation(t *testing.T) {
	if MaxLogBytes != 5<<20 {
		t.Fatalf("MaxLogBytes = %d, want %d", MaxLogBytes, 5<<20)
	}

	stateDir := t.TempDir()
	logger, err := NewAuditLogger(stateDir)
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}

	dynamicToken := "tok_9f8e7d6c5b4a3210fedcba9876543210"
	logger.RegisterSecret(dynamicToken)

	logger.Log("INFO", "control_request",
		"token", dynamicToken,
		"auth_hdr", "Authorization: Bearer another-secret-token",
		"bearer_raw", "Bearer third-secret-token",
		"basic_raw", "Basic YWRtaW46cGFzc3cwcmQ=",
		"cli", "dserve -basicauth admin:supersecret --basicauth=root:hunter2",
		"forged", "line1\r\n2026-01-01T00:00:00.000Z [ERROR] injected_line",
	)

	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	logPath := filepath.Join(stateDir, "daemon.log")
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read daemon.log: %v", err)
	}
	text := string(raw)

	forbidden := []string{
		dynamicToken,
		"another-secret-token",
		"third-secret-token",
		"YWRtaW46cGFzc3cwcmQ=",
		"admin:supersecret",
		"root:hunter2",
	}
	for _, secret := range forbidden {
		if strings.Contains(text, secret) {
			t.Fatalf("daemon.log leaked secret %q:\n%s", secret, text)
		}
	}
	if !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("daemon.log missing [REDACTED] markers:\n%s", text)
	}

	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 log line (CRLF neutralized), got %d:\n%s", len(lines), text)
	}
	if strings.Contains(lines[0], "\r") {
		t.Fatalf("log line contains raw CR: %q", lines[0])
	}

	// Rotation test with tight threshold and concurrent logging under -race.
	rotDir := t.TempDir()
	rotLogger, err := NewAuditLogger(rotDir)
	if err != nil {
		t.Fatalf("NewAuditLogger rotDir: %v", err)
	}
	rotLogger.maxBytes = 512

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				rotLogger.Log("INFO", "rotate_test", "worker", worker, "iter", i, "payload", strings.Repeat("x", 40))
			}
		}(g)
	}
	wg.Wait()

	if err := rotLogger.Close(); err != nil {
		t.Fatalf("Close rotLogger: %v", err)
	}

	activeInfo, err := os.Stat(filepath.Join(rotDir, "daemon.log"))
	if err != nil {
		t.Fatalf("stat active daemon.log: %v", err)
	}
	backupInfo, err := os.Stat(filepath.Join(rotDir, "daemon.log.1"))
	if err != nil {
		t.Fatalf("stat rotated daemon.log.1: %v", err)
	}
	if activeInfo.Size() == 0 || backupInfo.Size() == 0 {
		t.Fatalf("expected non-empty daemon.log (%d) and daemon.log.1 (%d)", activeInfo.Size(), backupInfo.Size())
	}
	if activeInfo.Size() > 512 {
		t.Fatalf("active daemon.log size %d exceeded rotation threshold 512", activeInfo.Size())
	}
}

func TestAuditLoggerScrubbingQuotedAndDelimitedCredentials(t *testing.T) {
	stateDir := t.TempDir()
	logger, err := NewAuditLogger(stateDir)
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}
	logger.RegisterSecret("dyn-secret-123")

	scrubCases := []struct {
		name      string
		input     string
		want      string
		forbidden []string
	}{
		{
			name:      "double-quoted basicauth flag",
			input:     `dserve -basicauth "user:pass" -port 8080`,
			want:      `dserve -basicauth [REDACTED] -port 8080`,
			forbidden: []string{"user:pass"},
		},
		{
			name:      "single-quoted basicauth flag",
			input:     `dserve --basicauth='user:pass' -port 8080`,
			want:      `dserve --basicauth=[REDACTED] -port 8080`,
			forbidden: []string{"user:pass"},
		},
		{
			name:      "unquoted basicauth password containing quote",
			input:     `dserve -basicauth user:p"ass -port 8080`,
			want:      `dserve -basicauth [REDACTED] -port 8080`,
			forbidden: []string{`user:p"ass`, `user:p`, `ass`},
		},
		{
			name:      "double-quoted basicauth with escaped quote",
			input:     `dserve -basicauth "user:p\"ass" -port 8080`,
			want:      `dserve -basicauth [REDACTED] -port 8080`,
			forbidden: []string{`user:p`, `ass`},
		},
		{
			name:      "authorization header with quoted bearer token",
			input:     `Authorization: Bearer "tok"`,
			want:      `Authorization: [REDACTED]`,
			forbidden: []string{"tok"},
		},
		{
			name:      "authorization header with digest params",
			input:     `Authorization: Digest username="u", response="secret"`,
			want:      `Authorization: [REDACTED]`,
			forbidden: []string{"secret", `username="u"`},
		},
		{
			name:      "authorization header with comma delimiter",
			input:     `Authorization: Bearer tok,extra`,
			want:      `Authorization: [REDACTED]`,
			forbidden: []string{"tok", "extra"},
		},
		{
			name:      "quoted bearer and basic values",
			input:     `Bearer "quoted-bearer" Basic 'quoted-basic'`,
			want:      `Bearer [REDACTED] Basic [REDACTED]`,
			forbidden: []string{"quoted-bearer", "quoted-basic"},
		},
	}

	for _, tc := range scrubCases {
		t.Run("Scrub/"+tc.name, func(t *testing.T) {
			got := logger.Scrub(tc.input)
			if got != tc.want {
				t.Fatalf("Scrub(%q) = %q, want %q", tc.input, got, tc.want)
			}
			for _, secret := range tc.forbidden {
				if strings.Contains(got, secret) {
					t.Fatalf("Scrub(%q) leaked %q in %q", tc.input, secret, got)
				}
			}
		})
	}

	// Verify Log writes scrubbed fields while keeping every quoted field boundary valid.
	logger.Log("INFO", "scrub_regression",
		"cli_dq", `dserve -basicauth "user:pass"`,
		"cli_sq", `dserve --basicauth='user:pass'`,
		"cli_midq", `dserve -basicauth user:p"ass`,
		"auth_bearer_q", `Authorization: Bearer "tok"`,
		"auth_digest", `Authorization: Digest username="u", response="secret"`,
		"-basicauth", "kv-admin:kv-pass",
		"--basicauth", "kv-root:kv-hunter2",
		"empty_flag", "dserve -basicauth=",
		"after", "visible",
	)
	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(stateDir, "daemon.log"))
	if err != nil {
		t.Fatalf("read daemon.log: %v", err)
	}
	line := strings.TrimSuffix(string(raw), "\n")
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("expected single LF-terminated line, got %q", string(raw))
	}

	forbiddenLogged := []string{
		"user:pass",
		`user:p"ass`,
		`user:p`,
		`"tok"`,
		"tok",
		"secret",
		"kv-admin:kv-pass",
		"kv-root:kv-hunter2",
	}
	for _, secret := range forbiddenLogged {
		if strings.Contains(line, secret) {
			t.Fatalf("daemon.log leaked %q:\n%s", secret, line)
		}
	}

	fields := parseAuditLogFields(t, line)
	wantFields := map[string]string{
		"cli_dq":        "dserve -basicauth [REDACTED]",
		"cli_sq":        "dserve --basicauth=[REDACTED]",
		"cli_midq":      "dserve -basicauth [REDACTED]",
		"auth_bearer_q": "Authorization: [REDACTED]",
		"auth_digest":   "Authorization: [REDACTED]",
		"-basicauth":    "[REDACTED]",
		"--basicauth":   "[REDACTED]",
		"empty_flag":    "dserve -basicauth=",
		"after":         "visible",
	}
	for k, wantVal := range wantFields {
		if gotVal, ok := fields[k]; !ok || gotVal != wantVal {
			t.Fatalf("field %q = %q (present=%v), want %q\nfull line: %s", k, gotVal, ok, wantVal, line)
		}
	}

	// Verify post-quote safety pass directly against pre-formatted lines with escaped quotes and kv pairs.
	formattedInput := `2026-01-01T00:00:00.000Z [INFO] direct cli="dserve -basicauth \"admin:supersecret\"" -basicauth="direct-user:direct-pass" hdr="Authorization: Digest username=\"u\", response=\"deadbeef\"" dyn="dyn-secret-123" tail="ok"`
	formattedGot := scrubFormattedLine(formattedInput, []string{"dyn-secret-123"})
	for _, secret := range []string{"admin:supersecret", "direct-user:direct-pass", "deadbeef", "dyn-secret-123"} {
		if strings.Contains(formattedGot, secret) {
			t.Fatalf("scrubFormattedLine leaked %q:\n%s", secret, formattedGot)
		}
	}
	directFields := parseAuditLogFields(t, formattedGot)
	if directFields["cli"] != "dserve -basicauth [REDACTED]" ||
		directFields["-basicauth"] != "[REDACTED]" ||
		directFields["hdr"] != "Authorization: [REDACTED]" ||
		directFields["dyn"] != "[REDACTED]" ||
		directFields["tail"] != "ok" {
		t.Fatalf("unexpected direct scrubFormattedLine fields: %#v\nline: %s", directFields, formattedGot)
	}
}

func parseAuditLogFields(t *testing.T, line string) map[string]string {
	t.Helper()
	// Skip "<ts> [<level>] <event>" prefix (three space-delimited tokens).
	rest := line
	for i := 0; i < 3; i++ {
		idx := strings.IndexByte(rest, ' ')
		if idx < 0 {
			t.Fatalf("malformed audit log line header: %q", line)
		}
		rest = rest[idx+1:]
	}

	fields := make(map[string]string)
	for len(rest) > 0 {
		eq := strings.IndexByte(rest, '=')
		if eq <= 0 || eq+1 >= len(rest) || rest[eq+1] != '"' {
			t.Fatalf("malformed k=v field in audit log line at %q (full: %q)", rest, line)
		}
		key := rest[:eq]
		qStart := eq + 1
		qEnd := findClosingDoubleQuote(rest, qStart)
		if qEnd < 0 {
			t.Fatalf("unterminated quoted value for key %q in %q", key, line)
		}
		val, err := strconv.Unquote(rest[qStart : qEnd+1])
		if err != nil {
			t.Fatalf("invalid Go-quoted value for key %q (%s): %v", key, rest[qStart:qEnd+1], err)
		}
		fields[key] = val
		rest = rest[qEnd+1:]
		if len(rest) > 0 {
			if rest[0] != ' ' {
				t.Fatalf("expected space delimiter after key %q value in %q", key, line)
			}
			rest = rest[1:]
		}
	}
	return fields
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", dir, err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".dserve-tmp-") {
			t.Fatalf("leftover temp file found: %s", entry.Name())
		}
	}
}

func strconvQuoteForTest(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}
