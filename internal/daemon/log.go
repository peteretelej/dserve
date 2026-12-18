package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peteretelej/dserve/v4/internal/security"
)

// MaxLogBytes is the rotation threshold (5 MiB) for daemon.log.
const MaxLogBytes int64 = 5 << 20

const (
	logTimeFormat        = "2006-01-02T15:04:05.000Z07:00"
	rotateRetryBackoff   = 30 * time.Second
	redactedPlaceholder  = "[REDACTED]"
)

var (
	reAuthorizationHeader = regexp.MustCompile(`(?i)\bAuthorization[ \t]*:[ \t]*[^\r\n]+`)
	reBearerToken         = regexp.MustCompile(`(?i)\bBearer[ \t]+(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s]+)`)
	reBasicAuthValue      = regexp.MustCompile(`(?i)\bBasic[ \t]+(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s]+)`)
	reBasicAuthFlag       = regexp.MustCompile(`(?i)(-{1,2}basicauth(?:=|[ \t]+))(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s]+)`)

	// Quote-safe fallback patterns for malformed/unclosed quoted slices inside a formatted log line.
	reQuotedAuthorizationHeader = regexp.MustCompile(`(?i)\bAuthorization[ \t]*:[ \t]*(?:\\.|[^"\\\r\n])+`)
	reQuotedBearerToken         = regexp.MustCompile(`(?i)\bBearer[ \t]+(?:\\"(?:\\\\(?:\\.|[^"\\])|\\[^"\\]|[^"\\])*\\"|'[^']*'|(?:\\.|[^"\\\s])+)`)
	reQuotedBasicAuthValue      = regexp.MustCompile(`(?i)\bBasic[ \t]+(?:\\"(?:\\\\(?:\\.|[^"\\])|\\[^"\\]|[^"\\])*\\"|'[^']*'|(?:\\.|[^"\\\s])+)`)
	reQuotedBasicAuthFlag       = regexp.MustCompile(`(?i)(-{1,2}basicauth(?:=|[ \t]+))(?:\\"(?:\\\\(?:\\.|[^"\\])|\\[^"\\]|[^"\\])*\\"|'[^']*'|(?:\\.|[^"\\\s])+)`)
)

// AuditLogger writes secret-scrubbed, size-rotated structured lines to <stateDir>/daemon.log.
type AuditLogger struct {
	mu                sync.Mutex
	path              string
	file              *os.File
	size              int64
	maxBytes          int64
	secrets           []string
	nextRotateAttempt time.Time
	closed            bool
}

// NewAuditLogger initializes <stateDir>/daemon.log with private permissions.
func NewAuditLogger(stateDir string) (*AuditLogger, error) {
	if err := security.EnsurePrivateDir(stateDir); err != nil {
		return nil, err
	}

	logPath := filepath.Join(stateDir, "daemon.log")
	if info, err := os.Lstat(logPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, security.NewError(
				security.CodePolicyDenied,
				fmt.Sprintf("audit log path must be a regular file: %s", logPath),
				"remove the conflicting symlink or directory at daemon.log",
			)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat audit log %s: %w", logPath, err)
	}

	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("open audit log %s: %w", logPath, err)
	}

	if err := security.EnsurePrivateFile(logPath); err != nil {
		_ = f.Close()
		return nil, err
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat open audit log %s: %w", logPath, err)
	}

	return &AuditLogger{
		path:     logPath,
		file:     f,
		size:     info.Size(),
		maxBytes: MaxLogBytes,
	}, nil
}

// RegisterSecret registers a dynamic runtime secret to scrub from all future log output.
func (l *AuditLogger) RegisterSecret(secret string) {
	if secret == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, existing := range l.secrets {
		if existing == secret {
			return
		}
	}
	l.secrets = append(l.secrets, secret)
	sort.Slice(l.secrets, func(i, j int) bool {
		return len(l.secrets[i]) > len(l.secrets[j])
	})
}

// Scrub replaces registered dynamic secrets and common credential patterns with [REDACTED].
func (l *AuditLogger) Scrub(s string) string {
	l.mu.Lock()
	secrets := append([]string(nil), l.secrets...)
	l.mu.Unlock()
	return scrubRaw(s, secrets)
}

func scrubRaw(s string, secrets []string) string {
	for _, sec := range secrets {
		if sec != "" && strings.Contains(s, sec) {
			s = strings.ReplaceAll(s, sec, redactedPlaceholder)
		}
	}
	s = reAuthorizationHeader.ReplaceAllString(s, "Authorization: "+redactedPlaceholder)
	s = reBearerToken.ReplaceAllString(s, "Bearer "+redactedPlaceholder)
	s = reBasicAuthValue.ReplaceAllString(s, "Basic "+redactedPlaceholder)
	s = reBasicAuthFlag.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	return s
}

func scrubFormattedLine(line string, secrets []string) string {
	var b strings.Builder
	b.Grow(len(line))

	i := 0
	for i < len(line) {
		relQuote := strings.IndexByte(line[i:], '"')
		if relQuote < 0 {
			b.WriteString(scrubRaw(line[i:], secrets))
			break
		}
		quoteStart := i + relQuote
		prefix := line[i:quoteStart]
		quoteEnd := findClosingDoubleQuote(line, quoteStart)
		if quoteEnd < 0 {
			b.WriteString(scrubFormattedPrefix(prefix, secrets))
			b.WriteByte('"')
			b.WriteString(scrubQuotedInnerFallback(line[quoteStart+1:], secrets))
			break
		}

		b.WriteString(scrubFormattedPrefix(prefix, secrets))
		quoted := line[quoteStart : quoteEnd+1]
		if isRedactedLogKeyPrefix(prefix) {
			b.WriteString(strconv.Quote(redactedPlaceholder))
		} else if unquoted, err := strconv.Unquote(quoted); err == nil {
			b.WriteString(strconv.Quote(scrubRaw(unquoted, secrets)))
		} else {
			b.WriteByte('"')
			b.WriteString(scrubQuotedInnerFallback(line[quoteStart+1:quoteEnd], secrets))
			b.WriteByte('"')
		}
		i = quoteEnd + 1
	}

	return b.String()
}

func findClosingDoubleQuote(s string, openIdx int) int {
	escaped := false
	for i := openIdx + 1; i < len(s); i++ {
		if escaped {
			escaped = false
			continue
		}
		switch s[i] {
		case '\\':
			escaped = true
		case '"':
			return i
		}
	}
	return -1
}

func scrubFormattedPrefix(prefix string, secrets []string) string {
	if strings.HasSuffix(prefix, "=") {
		return scrubRaw(prefix[:len(prefix)-1], secrets) + "="
	}
	return scrubRaw(prefix, secrets)
}

func isRedactedLogKeyPrefix(prefix string) bool {
	if !strings.HasSuffix(prefix, "=") {
		return false
	}
	key := prefix[:len(prefix)-1]
	if idx := strings.LastIndexAny(key, " \t"); idx >= 0 {
		key = key[idx+1:]
	}
	return strings.EqualFold(key, "-basicauth") ||
		strings.EqualFold(key, "--basicauth") ||
		strings.EqualFold(key, "authorization:")
}

func scrubQuotedInnerFallback(s string, secrets []string) string {
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		escaped := strconv.Quote(sec)
		escaped = escaped[1 : len(escaped)-1]
		if strings.Contains(s, escaped) {
			s = strings.ReplaceAll(s, escaped, redactedPlaceholder)
		}
		if !strings.ContainsAny(sec, "\"\\") && strings.Contains(s, sec) {
			s = strings.ReplaceAll(s, sec, redactedPlaceholder)
		}
	}
	s = reQuotedAuthorizationHeader.ReplaceAllString(s, "Authorization: "+redactedPlaceholder)
	s = reQuotedBearerToken.ReplaceAllString(s, "Bearer "+redactedPlaceholder)
	s = reQuotedBasicAuthValue.ReplaceAllString(s, "Basic "+redactedPlaceholder)
	s = reQuotedBasicAuthFlag.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	return s
}

// Log writes a single scrubbed UTF-8 LF audit entry to daemon.log, rotating when exceeding MaxLogBytes.
func (l *AuditLogger) Log(level, event string, kv ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return
	}
	if l.file == nil {
		if time.Now().Before(l.nextRotateAttempt) {
			return
		}
		f, openErr := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if openErr != nil {
			l.nextRotateAttempt = time.Now().Add(rotateRetryBackoff)
			return
		}
		l.file = f
		if info, statErr := f.Stat(); statErr == nil {
			l.size = info.Size()
		}
	}

	ts := time.Now().UTC().Format(logTimeFormat)
	cleanLevel := sanitizeLogToken(scrubRaw(level, l.secrets))
	if cleanLevel == "" {
		cleanLevel = "INFO"
	}
	cleanEvent := sanitizeLogToken(scrubRaw(event, l.secrets))
	if cleanEvent == "" {
		cleanEvent = "event"
	}

	var b strings.Builder
	b.Grow(128)
	b.WriteString(ts)
	b.WriteString(" [")
	b.WriteString(cleanLevel)
	b.WriteString("] ")
	b.WriteString(cleanEvent)

	for i := 0; i < len(kv); i += 2 {
		key := sanitizeLogToken(scrubRaw(fmt.Sprint(kv[i]), l.secrets))
		if key == "" {
			key = "arg"
		}
		var rawVal string
		if i+1 < len(kv) {
			rawVal = fmt.Sprint(kv[i+1])
		} else {
			rawVal = "<missing>"
		}
		// Scrub before quoting so escaping cannot break secret/pattern matching.
		scrubbedVal := scrubRaw(rawVal, l.secrets)
		b.WriteByte(' ')
		b.WriteString(key)
		b.WriteByte('=')
		b.WriteString(strconv.Quote(scrubbedVal))
	}

	line := scrubFormattedLine(b.String(), l.secrets)
	line = strings.ReplaceAll(line, "\r", "")
	line = strings.ReplaceAll(line, "\n", "")
	line += "\n"

	maxBytes := l.maxBytes
	if maxBytes <= 0 {
		maxBytes = MaxLogBytes
	}

	if l.size > 0 && l.size+int64(len(line)) > maxBytes && !time.Now().Before(l.nextRotateAttempt) {
		l.rotateLocked()
	}

	if l.file == nil {
		return
	}
	if n, err := l.file.WriteString(line); err == nil {
		l.size += int64(n)
	}
}

func (l *AuditLogger) rotateLocked() {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}

	backupPath := l.path + ".1"
	if err := os.Rename(l.path, backupPath); err != nil {
		// Fail open on Windows sharing conflicts: reopen append-only with rate-limited retry backoff.
		l.nextRotateAttempt = time.Now().Add(rotateRetryBackoff)
		f, openErr := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if openErr != nil {
			return
		}
		l.file = f
		if info, statErr := f.Stat(); statErr == nil {
			l.size = info.Size()
		}
		return
	}

	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		l.nextRotateAttempt = time.Now().Add(rotateRetryBackoff)
		return
	}
	_ = security.EnsurePrivateFile(l.path)
	l.file = f
	l.size = 0
	l.nextRotateAttempt = time.Time{}
}

// Close flushes and closes daemon.log cleanly.
func (l *AuditLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil
	}
	l.closed = true
	if l.file == nil {
		return nil
	}

	f := l.file
	l.file = nil

	syncErr := f.Sync()
	closeErr := f.Close()
	if closeErr != nil {
		return closeErr
	}
	return syncErr
}

func sanitizeLogToken(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r <= 0x20 || r == 0x7f || r == '[' || r == ']' || r == '=' {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
