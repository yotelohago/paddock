// Package agent is the `paddock agent` runtime: sampling, buffering, inventory
// and the hub connection.
package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Config is agent.json (protocol/schema/agentConfig.schema.json). It never
// contains secrets. Validation lives in protocol.AgentConfig, checked against the schema.
type Config struct {
	protocol.AgentConfig
	// Proxy: how the agent reaches its hub and release downloads (http://,
	// https:// or socks5://host:port), e.g. Tailscale's userspace proxy in a
	// container; empty: HTTPS_PROXY from the environment, if set. Kept in
	// agent.json only: never sent to the hub (it may hold a password).
	Proxy string
}

// Validate: the hub URL, the hub-managed settings, and the local proxy.
func (c Config) Validate() error {
	if c.HubURL != "" {
		if err := CheckHubURL(c.HubURL); err != nil {
			return err
		}
	}
	if err := c.AgentConfig.Validate(); err != nil {
		return err
	}
	_, err := ParseProxy(c.Proxy)
	return err
}

// CheckHubURL accepts https://host[:port] and, only to this machine
// (localhost, 127.0.0.0/8, ::1), http://. The agent token and everything
// the agent reports would cross the network in clear over plain http://,
// where anyone on the path could read the token and impersonate the
// machine.
func CheckHubURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("hub URL: %v", err)
	}
	if u.Host == "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return fmt.Errorf("hub URL %q: expected https://host[:port]", s)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if loopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("hub URL %q: use https:// (plain http:// sends the agent's token in clear; it's accepted only for a hub on this machine: localhost, 127.0.0.1 or ::1)", s)
	}
	return fmt.Errorf("hub URL %q: use https://host[:port]", s)
}

func loopbackHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ParseProxy checks a proxy URL (nil for ""): a scheme the agent can use, a
// host and port, nothing else.
func ParseProxy(s string) (*url.URL, error) {
	if s == "" {
		return nil, nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("proxy: %v", err)
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("proxy %q: use http://, https:// or socks5://host:port", RedactProxy(s))
	}
	if u.Hostname() == "" || u.Port() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("proxy %q: expected %s://host:port", RedactProxy(s), u.Scheme)
	}
	return u, nil
}

// RedactProxy hides a password in a proxy URL for messages.
func RedactProxy(s string) string {
	if u, err := url.Parse(s); err == nil && u.User != nil {
		if _, has := u.User.Password(); has {
			u.User = url.UserPassword(u.User.Username(), "xxxxx")
			return u.String()
		}
	}
	return s
}

// ProxyFunc is the http.Transport Proxy for this config.
func (c Config) ProxyFunc() func(*http.Request) (*url.URL, error) {
	if u, err := ParseProxy(c.Proxy); err == nil && u != nil {
		return http.ProxyURL(u)
	}
	return http.ProxyFromEnvironment
}

// UseProxy points an http.Client built on an *http.Transport at the config's proxy.
func (c Config) UseProxy(client *http.Client) {
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr.Proxy = c.ProxyFunc()
	}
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
	var local struct {
		Proxy string `json:"proxy"`
	}
	json.Unmarshal(b, &local)
	c.Proxy = local.Proxy
	return c, c.Validate()
}

// SaveConfig writes agent.json atomically (0644; 0600 with a proxy, which may hold a password).
func SaveConfig(path string, c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c.AgentConfig, "", "  ")
	perm := os.FileMode(0o644)
	if c.Proxy != "" {
		var m map[string]json.RawMessage
		json.Unmarshal(b, &m)
		m["proxy"], _ = json.Marshal(c.Proxy)
		b, _ = json.MarshalIndent(m, "", "  ")
		perm = 0o600 // a proxy URL may carry a password
	}
	return writeFileAtomic(path, append(b, '\n'), perm)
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
	return replaceFile(tmp.Name(), path)
}
