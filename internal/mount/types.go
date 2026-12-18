package mount

import (
	"time"

	"github.com/peteretelej/dserve/v3/internal/security"
)

const (
	DefaultPort              = 9012
	FallbackPortMax          = 9029
	DefaultMaxSharedMounts   = 100
	DefaultMaxIsolatedMounts = 32
	LifetimeDaemon           = "daemon"
	LifetimeSession          = "session"
)

// ServeRequest describes a request to register or reuse a mounted directory or file.
type ServeRequest struct {
	Path     string `json:"path"`
	Entry    string `json:"entry,omitempty"`
	Name     string `json:"name,omitempty"`
	Live     *bool  `json:"live,omitempty"`
	SPA      *bool  `json:"spa,omitempty"`
	Isolated *bool  `json:"isolated,omitempty"`
	Zip      *bool  `json:"zip,omitempty"`
}

// MountRecord is an immutable snapshot of an active mount returned from Registry.
type MountRecord struct {
	ID            string         `json:"mount_id"`
	Name          string         `json:"name,omitempty"`
	URL           string         `json:"url"`
	NoLiveURL     string         `json:"nolive_url"`
	BasePath      string         `json:"base_path"`
	Lifetime      string         `json:"lifetime"`
	CanonicalDir  string         `json:"canonical_dir"`
	CanonicalPath string         `json:"path"`
	Scope         security.Scope `json:"scope"`
	FileBase      string         `json:"file_base,omitempty"`
	Isolated      bool           `json:"isolated"`
	IsolatedAddr  string         `json:"isolated_addr,omitempty"`
	Live          bool           `json:"live"`
	SPA           bool           `json:"spa"`
	Zip           bool           `json:"zip,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	LastUsedAt    time.Time      `json:"last_used_at"`
	SSEClients    int            `json:"sse_clients"`
}

// ServeResult is returned when a mount is created or reused via Registry.Serve.
type ServeResult struct {
	URL            string         `json:"url"`
	NoLiveURL      string         `json:"nolive_url"`
	MountID        string         `json:"mount_id"`
	BasePath       string         `json:"base_path"`
	Entry          string         `json:"entry,omitempty"`
	Scope          security.Scope `json:"scope"`
	Isolated       bool           `json:"isolated"`
	SPA            bool           `json:"spa"`
	Live           bool           `json:"live"`
	Zip            bool           `json:"zip,omitempty"`
	Lifetime       string         `json:"lifetime"`
	PortFallback   bool           `json:"port_fallback"`
	Reused         bool           `json:"reused"`
	Hint           string         `json:"hint,omitempty"`
	SuggestedEntry string         `json:"suggested_entry,omitempty"`
}

// PersistedMount is the JSON-serializable subset persisted strictly for shared mounts.
type PersistedMount struct {
	ID            string         `json:"mount_id"`
	Name          string         `json:"name,omitempty"`
	CanonicalPath string         `json:"path"`
	Scope         security.Scope `json:"scope"`
	Live          bool           `json:"live"`
	Zip           bool           `json:"zip,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
	UpdatedAt     time.Time      `json:"updated_at"`
	LastUsedAt    time.Time      `json:"last_used_at"`
}
