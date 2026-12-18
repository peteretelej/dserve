package daemon

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/peteretelej/dserve/v3/internal/mount"
	"github.com/peteretelej/dserve/v3/internal/security"
)

const (
	mountsSchemaVersion = 1
	hmacSaltBytes       = 32
)

// ErrLockHeld is returned when another process holds the daemon lockfile.
var ErrLockHeld = errors.New("daemon lock is already held by another process")

// DaemonLock owns an OS-native exclusive lock on <stateDir>/daemon.lock.
type DaemonLock struct {
	mu   sync.Mutex
	file *os.File
	path string
}

// DaemonState is persisted atomically to <stateDir>/daemon.json (mode 0600).
type DaemonState struct {
	PID          int       `json:"pid"`
	InstanceID   string    `json:"instance_id"`
	Version      string    `json:"version"`
	ControlAddr  string    `json:"control_addr"`
	DataURL      string    `json:"data_url"`
	PortFallback bool      `json:"port_fallback"`
	Token        string    `json:"token"`
	StartedAt    time.Time `json:"started_at"`
}

// MountsFile is persisted atomically to <stateDir>/mounts.json (mode 0600).
type MountsFile struct {
	SchemaVersion int                    `json:"schema_version"`
	HMACSalt      string                 `json:"hmac_salt"`
	Mounts        []mount.PersistedMount `json:"mounts"`
}

var windowsSharingBackoffs = []time.Duration{
	10 * time.Millisecond,
	20 * time.Millisecond,
	40 * time.Millisecond,
	80 * time.Millisecond,
	160 * time.Millisecond,
}

// WriteFileAtomic writes data to a private temp file in the same directory, syncs it,
// applies private file ACLs/permissions, and renames it into place with Windows sharing retries.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := security.EnsurePrivateDir(dir); err != nil {
		return err
	}

	f, err := os.CreateTemp(dir, ".dserve-tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file for %s: %w", path, err)
	}
	tmpPath := f.Name()

	closed := false
	cleanup := true
	defer func() {
		if !closed {
			_ = f.Close()
		}
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := f.Chmod(0600); err != nil {
			return fmt.Errorf("chmod temp file for %s: %w", path, err)
		}
	}

	if n, err := f.Write(data); err != nil {
		return fmt.Errorf("write temp file for %s: %w", path, err)
	} else if n != len(data) {
		return fmt.Errorf("short write temp file for %s: %w", path, io.ErrShortWrite)
	}

	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync temp file for %s: %w", path, err)
	}

	closed = true
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file for %s: %w", path, err)
	}

	if err := security.EnsurePrivateFile(tmpPath); err != nil {
		return err
	}

	if err := renameWithWindowsRetry(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file to %s: %w", path, err)
	}

	cleanup = false
	return nil
}

func renameWithWindowsRetry(src, dst string) error {
	return retryWindowsSharingOp(func() error {
		return os.Rename(src, dst)
	})
}

func retryWindowsSharingOp(op func() error) error {
	var err error
	for i := 0; ; i++ {
		err = op()
		if err == nil {
			return nil
		}
		if i >= len(windowsSharingBackoffs) || !isWindowsSharingError(err) {
			return err
		}
		time.Sleep(windowsSharingBackoffs[i])
	}
}

func isWindowsSharingError(err error) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	const (
		errAccessDenied     syscall.Errno = 5  // ERROR_ACCESS_DENIED
		errSharingViolation syscall.Errno = 32 // ERROR_SHARING_VIOLATION
	)
	return errno == errAccessDenied || errno == errSharingViolation
}

// ReadDaemonState reads and decodes <stateDir>/daemon.json.
func ReadDaemonState(stateDir string) (*DaemonState, error) {
	path := filepath.Join(stateDir, "daemon.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st *DaemonState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	if st == nil {
		return nil, fmt.Errorf("decode %s: empty or null state", path)
	}
	return st, nil
}

// WriteDaemonState writes <stateDir>/daemon.json atomically with private permissions.
func WriteDaemonState(stateDir string, st DaemonState) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal daemon state: %w", err)
	}
	data = append(data, '\n')
	return WriteFileAtomic(filepath.Join(stateDir, "daemon.json"), data)
}

// RemoveDaemonStateIfOwned removes <stateDir>/daemon.json only if its recorded PID matches pid.
func RemoveDaemonStateIfOwned(stateDir string, pid int) error {
	path := filepath.Join(stateDir, "daemon.json")
	return retryWindowsSharingOp(func() error {
		st, err := ReadDaemonState(stateDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if st.PID != pid {
			return nil
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

// LoadMountsFile loads <stateDir>/mounts.json, generating a fresh 32-byte salt when missing
// and quarantining corrupt, unsupported, or invalid-salt files so daemon startup continues safely.
func LoadMountsFile(stateDir string) (salt []byte, mounts []mount.PersistedMount, quarantinedPath string, err error) {
	path := filepath.Join(stateDir, "mounts.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fresh, genErr := generateHMACSalt()
			if genErr != nil {
				return nil, nil, "", genErr
			}
			return fresh, nil, "", nil
		}
		return nil, nil, "", fmt.Errorf("read %s: %w", path, err)
	}

	parsedSalt, parsedMounts, ok := parseMountsFile(data)
	if !ok {
		quarantined, qErr := quarantineMountsFile(stateDir, path)
		if qErr != nil {
			return nil, nil, "", qErr
		}
		fresh, genErr := generateHMACSalt()
		if genErr != nil {
			return nil, nil, "", genErr
		}
		return fresh, nil, quarantined, nil
	}

	return parsedSalt, parsedMounts, "", nil
}

// SaveMountsFile atomically persists shared mounts and the 32-byte HMAC salt to <stateDir>/mounts.json.
func SaveMountsFile(stateDir string, salt []byte, mounts []mount.PersistedMount) error {
	if len(salt) != hmacSaltBytes {
		return fmt.Errorf("invalid hmac salt length %d: want %d", len(salt), hmacSaltBytes)
	}
	outMounts := mounts
	if outMounts == nil {
		outMounts = []mount.PersistedMount{}
	}
	mf := MountsFile{
		SchemaVersion: mountsSchemaVersion,
		HMACSalt:      hex.EncodeToString(salt),
		Mounts:        outMounts,
	}
	data, err := json.MarshalIndent(mf, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal mounts file: %w", err)
	}
	data = append(data, '\n')
	return WriteFileAtomic(filepath.Join(stateDir, "mounts.json"), data)
}

func parseMountsFile(data []byte) ([]byte, []mount.PersistedMount, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	var mf *MountsFile
	if err := dec.Decode(&mf); err != nil || mf == nil {
		return nil, nil, false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, nil, false
	}
	if mf.SchemaVersion != mountsSchemaVersion {
		return nil, nil, false
	}
	salt, err := hex.DecodeString(mf.HMACSalt)
	if err != nil || len(salt) != hmacSaltBytes {
		return nil, nil, false
	}
	return salt, mf.Mounts, true
}

func quarantineMountsFile(stateDir, srcPath string) (string, error) {
	baseName := fmt.Sprintf("mounts.json.corrupt.%s", time.Now().UTC().Format("20060102T150405Z"))
	target := filepath.Join(stateDir, baseName)

	if _, err := os.Lstat(target); err == nil {
		for attempt := 0; attempt < 8; attempt++ {
			suffix, randErr := randomHex(4)
			if randErr != nil {
				return "", randErr
			}
			candidate := target + "." + suffix
			if _, statErr := os.Lstat(candidate); errors.Is(statErr, os.ErrNotExist) {
				target = candidate
				break
			}
		}
	}

	if err := renameWithWindowsRetry(srcPath, target); err != nil {
		return "", fmt.Errorf("quarantine %s to %s: %w", srcPath, target, err)
	}
	return target, nil
}

func generateHMACSalt() ([]byte, error) {
	buf := make([]byte, hmacSaltBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, fmt.Errorf("generate hmac salt: %w", err)
	}
	return buf, nil
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("generate random suffix: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
