package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/peteretelej/dserve/v4/internal/mount"
	"github.com/peteretelej/dserve/v4/internal/security"
)

const (
	configSchemaVersion = 1
	maxConfiguredMounts = 1000
	defaultHost         = "localhost"
)

// TLSConfigFile defines optional TLS settings inside config.json.
type TLSConfigFile struct {
	Enabled bool   `json:"enabled,omitempty"`
	Cert    string `json:"cert,omitempty"`
	Key     string `json:"key,omitempty"`
}

// FileConfig is the optional human-edited schema for ~/.dserve/config.json.
type FileConfig struct {
	SchemaVersion int            `json:"schema_version,omitempty"`
	Port          *int           `json:"port,omitempty"`
	Host          string         `json:"host,omitempty"`
	AllowedHosts  []string       `json:"allowed_hosts,omitempty"`
	PublicBaseURL string         `json:"public_base_url,omitempty"`
	AllowRoots    []string       `json:"allow_roots,omitempty"`
	MaxMounts     *int           `json:"max_mounts,omitempty"`
	TLS           *TLSConfigFile `json:"tls,omitempty"`
}

// ResolvedConfig is the validated effective daemon configuration.
type ResolvedConfig struct {
	Port          int
	PortPinned    bool
	Host          string
	AllowedHosts  []string
	PublicBaseURL string
	AllowRoots    []string
	MaxMounts     int
	TLS           TLSConfigFile
}

type parsedHostRule struct {
	host    string
	port    int
	hasPort bool
}

// LoadConfig loads and validates optional <stateDir>/config.json fail-closed
// and resolves port-pinning precedence (--port > DSERVE_PORT > config.json port).
func LoadConfig(stateDir string, flagPort int, flagPortSet bool) (ResolvedConfig, error) {
	configPath := filepath.Join(stateDir, "config.json")

	var fc FileConfig
	data, err := os.ReadFile(configPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return ResolvedConfig{}, security.WrapError(
				security.CodeConfigInvalid,
				fmt.Sprintf("read %s: %v", configPath, err),
				"verify config.json is a readable regular file",
				err,
			)
		}
	} else {
		decoded, err := decodeStrictFileConfig(configPath, data)
		if err != nil {
			return ResolvedConfig{}, err
		}
		fc = decoded
	}

	if fc.SchemaVersion != 0 && fc.SchemaVersion != configSchemaVersion {
		return ResolvedConfig{}, security.NewError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s: unsupported schema_version %d", configPath, fc.SchemaVersion),
			"set schema_version to 1 or omit it",
		)
	}

	if fc.Port != nil && (*fc.Port < 1 || *fc.Port > 65535) {
		return ResolvedConfig{}, security.NewError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s: invalid port %d", configPath, *fc.Port),
			"set port to an integer between 1 and 65535",
		)
	}

	host := defaultHost
	if fc.Host != "" {
		if fc.Host != "localhost" && fc.Host != "127.0.0.1" {
			return ResolvedConfig{}, security.NewError(
				security.CodeConfigInvalid,
				fmt.Sprintf("%s: invalid host %q", configPath, fc.Host),
				`set host to "localhost" or "127.0.0.1"`,
			)
		}
		host = fc.Host
	}

	allowedHosts := make([]string, 0, len(fc.AllowedHosts))
	parsedAllowed := make([]parsedHostRule, 0, len(fc.AllowedHosts))
	for _, entry := range fc.AllowedHosts {
		rule, err := validateAllowedHost(configPath, entry)
		if err != nil {
			return ResolvedConfig{}, err
		}
		allowedHosts = append(allowedHosts, entry)
		parsedAllowed = append(parsedAllowed, rule)
	}

	if fc.PublicBaseURL != "" {
		if err := validatePublicBaseURL(configPath, fc.PublicBaseURL, parsedAllowed); err != nil {
			return ResolvedConfig{}, err
		}
	}

	var allowRoots []string
	if len(fc.AllowRoots) > 0 {
		allowRoots, err = security.CanonicalizeAllowRoots(fc.AllowRoots)
		if err != nil {
			return ResolvedConfig{}, err
		}
	}

	maxMounts := mount.DefaultMaxSharedMounts
	if fc.MaxMounts != nil {
		if *fc.MaxMounts < 1 || *fc.MaxMounts > maxConfiguredMounts {
			return ResolvedConfig{}, security.NewError(
				security.CodeConfigInvalid,
				fmt.Sprintf("%s: invalid max_mounts %d", configPath, *fc.MaxMounts),
				"set max_mounts to an integer between 1 and 1000",
			)
		}
		maxMounts = *fc.MaxMounts
	}

	var tlsCfg TLSConfigFile
	if fc.TLS != nil {
		if (fc.TLS.Cert != "" && strings.TrimSpace(fc.TLS.Cert) == "") ||
			(fc.TLS.Key != "" && strings.TrimSpace(fc.TLS.Key) == "") {
			return ResolvedConfig{}, security.NewError(
				security.CodeConfigInvalid,
				fmt.Sprintf("%s: tls cert and key must not be blank whitespace", configPath),
				"provide both tls.cert and tls.key paths or omit both",
			)
		}
		if (fc.TLS.Cert == "") != (fc.TLS.Key == "") {
			return ResolvedConfig{}, security.NewError(
				security.CodeConfigInvalid,
				fmt.Sprintf("%s: incomplete tls configuration", configPath),
				"set both tls.cert and tls.key together, or leave both empty for auto-generated certs",
			)
		}
		tlsCfg = *fc.TLS
	}

	port, pinned, err := resolvePort(flagPort, flagPortSet, fc.Port)
	if err != nil {
		return ResolvedConfig{}, err
	}

	return ResolvedConfig{
		Port:          port,
		PortPinned:    pinned,
		Host:          host,
		AllowedHosts:  allowedHosts,
		PublicBaseURL: fc.PublicBaseURL,
		AllowRoots:    allowRoots,
		MaxMounts:     maxMounts,
		TLS:           tlsCfg,
	}, nil
}

func resolvePort(flagPort int, flagPortSet bool, cfgPort *int) (int, bool, error) {
	if flagPortSet {
		if flagPort < 1 || flagPort > 65535 {
			return 0, false, security.NewError(
				security.CodeConfigInvalid,
				fmt.Sprintf("invalid --port value %d", flagPort),
				"specify a port between 1 and 65535",
			)
		}
		return flagPort, true, nil
	}

	if envRaw, ok := os.LookupEnv("DSERVE_PORT"); ok && envRaw != "" {
		port, err := strconv.Atoi(envRaw)
		if err != nil || port < 1 || port > 65535 {
			return 0, false, security.NewError(
				security.CodeConfigInvalid,
				fmt.Sprintf("invalid DSERVE_PORT value %q", envRaw),
				"set DSERVE_PORT to an integer between 1 and 65535",
			)
		}
		return port, true, nil
	}

	if cfgPort != nil {
		return *cfgPort, true, nil
	}

	return mount.DefaultPort, false, nil
}

func decodeStrictFileConfig(configPath string, data []byte) (FileConfig, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var fc *FileConfig
	if err := dec.Decode(&fc); err != nil {
		return FileConfig{}, configDecodeError(configPath, data, dec.InputOffset(), err)
	}
	if fc == nil {
		line, col := byteOffsetToLineCol(data, dec.InputOffset())
		return FileConfig{}, security.NewError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s:%d:%d: config must be a JSON object", configPath, line, col),
			"provide a JSON object such as {} in config.json",
		)
	}

	beforeExtra := dec.InputOffset()
	var extra any
	if err := dec.Decode(&extra); err != nil {
		if !errors.Is(err, io.EOF) {
			return FileConfig{}, configDecodeError(configPath, data, dec.InputOffset(), err)
		}
	} else {
		offset := firstNonSpaceOffset(data, beforeExtra)
		line, col := byteOffsetToLineCol(data, offset)
		return FileConfig{}, security.NewError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s:%d:%d: unexpected trailing content after JSON object", configPath, line, col),
			"remove trailing tokens from config.json",
		)
	}

	return *fc, nil
}

func configDecodeError(configPath string, data []byte, fallbackOffset int64, err error) error {
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		line, col := byteOffsetToLineCol(data, syntaxErr.Offset)
		return security.WrapError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s:%d:%d: invalid JSON syntax: %v", configPath, line, col, syntaxErr),
			"fix the JSON syntax error in config.json",
			err,
		)
	}

	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		line, col := byteOffsetToLineCol(data, typeErr.Offset)
		return security.WrapError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s:%d:%d: invalid JSON type for field %q: %v", configPath, line, col, typeErr.Field, typeErr),
			"fix the field type in config.json",
			err,
		)
	}

	line, col := byteOffsetToLineCol(data, fallbackOffset)
	return security.WrapError(
		security.CodeConfigInvalid,
		fmt.Sprintf("%s:%d:%d: invalid config.json: %v", configPath, line, col, err),
		"check config.json against the supported keys and types",
		err,
	)
}

func firstNonSpaceOffset(data []byte, start int64) int64 {
	i := int(start)
	if i < 0 {
		i = 0
	}
	for i < len(data) {
		switch data[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return int64(i + 1)
		}
	}
	return int64(len(data))
}

func byteOffsetToLineCol(data []byte, offset int64) (int, int) {
	idx := int(offset)
	if idx > 0 {
		idx--
	}
	if idx < 0 {
		idx = 0
	}
	if idx > len(data) {
		idx = len(data)
	}
	line := 1
	col := 1
	for _, r := range string(data[:idx]) {
		if r == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}

func validateAllowedHost(configPath, entry string) (parsedHostRule, error) {
	if entry == "" ||
		strings.Contains(entry, "://") ||
		strings.ContainsAny(entry, "*/?#\\") ||
		strings.IndexFunc(entry, unicode.IsSpace) >= 0 {
		return parsedHostRule{}, security.NewError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s: invalid allowed_hosts entry %q", configPath, entry),
			"use exact hostnames or host:port values without wildcards, schemes, paths, or whitespace",
		)
	}
	host, port, hasPort, err := security.ParseAllowedHost(entry)
	if err != nil {
		return parsedHostRule{}, security.WrapError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s: invalid allowed_hosts entry %q: %v", configPath, entry, err),
			"use exact hostnames or host:port values without wildcards, schemes, paths, or whitespace",
			err,
		)
	}
	return parsedHostRule{host: host, port: port, hasPort: hasPort}, nil
}

func validatePublicBaseURL(configPath, raw string, allowed []parsedHostRule) error {
	if strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || r < 0x20 || r == 0x7f }) >= 0 {
		return security.NewError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s: invalid public_base_url %q", configPath, raw),
			"set public_base_url to an http:// or https:// URL without whitespace or control characters",
		)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return security.WrapError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s: invalid public_base_url %q: %v", configPath, raw, err),
			"set public_base_url to a valid http:// or https:// URL",
			err,
		)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return security.NewError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s: public_base_url %q must use http or https scheme", configPath, raw),
			"use an http:// or https:// URL for public_base_url",
		)
	}
	if u.Host == "" {
		return security.NewError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s: public_base_url %q must include a host", configPath, raw),
			"include a hostname in public_base_url",
		)
	}
	if u.User != nil {
		return security.NewError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s: public_base_url must not contain userinfo", configPath),
			"remove credentials from public_base_url",
		)
	}
	if u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "?") {
		return security.NewError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s: public_base_url %q must not contain a query string", configPath, raw),
			"remove query parameters from public_base_url",
		)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return security.NewError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s: public_base_url %q must not contain a fragment", configPath, raw),
			"remove the #fragment from public_base_url",
		)
	}

	pubHost, pubPort, pubHasPort, err := security.ParseAllowedHost(u.Host)
	if err != nil {
		return security.WrapError(
			security.CodeConfigInvalid,
			fmt.Sprintf("%s: invalid host in public_base_url %q: %v", configPath, raw, err),
			"use a valid hostname or host:port in public_base_url",
			err,
		)
	}

	if pubHost == "localhost" || pubHost == "127.0.0.1" || pubHost == "::1" {
		return nil
	}

	for _, rule := range allowed {
		if pubHost != rule.host {
			continue
		}
		if !rule.hasPort || (pubHasPort && pubPort == rule.port) {
			return nil
		}
	}

	return security.NewError(
		security.CodeConfigInvalid,
		fmt.Sprintf("%s: public_base_url host %q is not loopback or in allowed_hosts", configPath, u.Host),
		fmt.Sprintf("add %q to allowed_hosts in config.json", u.Host),
	)
}
