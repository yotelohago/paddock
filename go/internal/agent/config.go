// Package agent is the `paddock agent` runtime: sampling, buffering, inventory
// and the hub connection.
package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Config is agent.json (protocol/schema/agentConfig.schema.json). It never
// contains secrets. Validation lives in protocol.AgentConfig, checked against the schema.
type Config struct {
	protocol.AgentConfig
}

func DefaultConfig() Config { return Config{AgentConfig: protocol.DefaultAgentConfig()} }

func (c Config) HeartbeatInterval() time.Duration {
	return time.Duration(c.HeartbeatIntervalSec) * time.Second
}
func (c Config) ReconnectMax() time.Duration { return time.Duration(c.ReconnectMaxSec) * time.Second }
func (c Config) InventoryInterval() time.Duration {
	return time.Duration(c.InventoryIntervalSec) * time.Second
}

// Paths holds where the agent keeps config and state.
type Paths struct {
	ConfigFile string
	StateDir   string // credentials, seq state, buffer (root-only)
	// SecretsDir: where machine secrets are written (SPEC §26); a tmpfs on
	// Linux and cleared at boot on macOS, so values don't persist on disk.
	SecretsDir string
}

// DefaultPaths returns the system locations, or everything under dir when dir
// is set (development: run unprivileged with --dir).
func DefaultPaths(dir string) Paths {
	if dir != "" {
		return Paths{ConfigFile: filepath.Join(dir, "agent.json"), StateDir: filepath.Join(dir, "state"), SecretsDir: filepath.Join(dir, "secrets")}
	}
	if runtime.GOOS == "windows" {
		base := filepath.Join(programData(), "Paddock")
		return Paths{ConfigFile: filepath.Join(base, "agent.json"), StateDir: filepath.Join(base, "state"), SecretsDir: filepath.Join(base, "secrets")}
	}
	if runtime.GOOS == "darwin" {
		base := "/Library/Application Support/Paddock"
		return Paths{ConfigFile: filepath.Join(base, "agent.json"), StateDir: filepath.Join(base, "state"), SecretsDir: "/var/run/paddock/secrets"}
	}
	return Paths{ConfigFile: "/etc/paddock/agent.json", StateDir: "/var/lib/paddock", SecretsDir: "/run/paddock/secrets"}
}

func programData() string {
	if d := os.Getenv("ProgramData"); d != "" {
		return d
	}
	return `C:\ProgramData`
}

// LoadConfig reads agent.json, filling defaults for missing fields.
func LoadConfig(path string) (Config, error) {
	c := DefaultConfig()
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c.AgentConfig); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.Validate()
}

// SaveConfig writes agent.json atomically (0644: no secrets inside).
func SaveConfig(path string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c.AgentConfig, "", "  ")
	return writeFileAtomic(path, append(b, '\n'), 0o644)
}

// Credentials are the agent's identity on the hub (root-only file, SPEC §4.2).
type Credentials struct {
	AgentID    string `json:"agentId"`
	AgentToken string `json:"agentToken"`
}

func credsPath(p Paths) string { return filepath.Join(p.StateDir, "credentials.json") }

func LoadCredentials(p Paths) (Credentials, error) {
	var c Credentials
	b, err := os.ReadFile(credsPath(p))
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(b, &c)
	if err == nil && (c.AgentID == "" || c.AgentToken == "") {
		err = errors.New("credentials file is incomplete")
	}
	return c, err
}

func SaveCredentials(p Paths, c Credentials) error {
	b, _ := json.Marshal(c)
	return writeFileAtomic(credsPath(p), b, 0o600)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
