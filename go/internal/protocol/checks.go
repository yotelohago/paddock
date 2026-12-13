package protocol

import (
	"fmt"
	"strconv"
	"strings"
)

// Freshness and port checks (SPEC C1), watched like services:
//   fileAge: a file or folder hasn't changed for longer than the threshold
//            (seconds); for a folder, the newest entry directly inside it.
//            A missing path counts as stale. Only modification times are read.
//   port:    nothing accepts TCP connections on a local port (this machine
//            only, so a hub can't use agents to probe the network).

const (
	MetricFileAge = "fileAge" // seconds since the path last changed (missing: very large)
	MetricPort    = "port"    // 1 while nothing answers on the local TCP port, else 0
)

// WatchFile / WatchPort extend Watch.
type WatchFile struct {
	Path string `json:"path"`
}
type WatchPort struct {
	Port int `json:"port"`
}

// FileState is a watched path in a heartbeat.
type FileState struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	AgeSec int64  `json:"ageSec,omitempty"` // since the last change (when it exists)
	Folder bool   `json:"folder,omitempty"`
	Error  string `json:"error,omitempty"` // e.g. permission denied
}

// PortState is a watched local port in a heartbeat.
type PortState struct {
	Port      int   `json:"port"`
	Open      bool  `json:"open"`
	LatencyMs int64 `json:"latencyMs,omitempty"`
}

// MissingFileAgeSec is the age reported for a path that doesn't exist.
const MissingFileAgeSec = 1 << 40

// ValidWatchPath accepts absolute paths (Unix or Windows), without control characters.
func ValidWatchPath(p string) error {
	if p == "" || len(p) > 1024 {
		return fmt.Errorf("path must be 1–1024 characters")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("path has a control character")
		}
	}
	unix := strings.HasPrefix(p, "/")
	win := len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
	if !unix && !win {
		return fmt.Errorf("use an absolute path (/var/log/app or C:\\Data\\out)")
	}
	return nil
}

// ParsePort reads a rule's port target ("8080").
func ParsePort(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port must be a number from 1 to 65535")
	}
	return n, nil
}
