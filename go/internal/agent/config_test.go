package agent

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	// Older config files without the new field still load with the default.
	os.WriteFile(path, []byte(`{"hubURL":"https://hub:8080","heartbeatIntervalSec":15,"inventoryIntervalSec":21600,"bufferMaxHours":24,"bufferMaxMB":10}`), 0o644)
	c, err := LoadConfig(path)
	if err != nil || c.ReconnectMaxSec != 60 || c.HubURL != "https://hub:8080" {
		t.Fatalf("%+v %v", c, err)
	}
	c.ReconnectMaxSec = 30
	if err := SaveConfig(path, c); err != nil {
		t.Fatal(err)
	}
	if c2, _ := LoadConfig(path); c2.ReconnectMaxSec != 30 {
		t.Fatalf("round trip: %+v", c2)
	}
	for _, bad := range []int{0, 4, 601} {
		c.ReconnectMaxSec = bad
		if c.Validate() == nil {
			t.Fatalf("reconnectMaxSec=%d accepted", bad)
		}
	}
}

func TestGeneratedMachineIDIsStable(t *testing.T) {
	p := DefaultPaths(t.TempDir())
	a, err := generatedMachineID(p)
	if err != nil || len(a) < 24 {
		t.Fatalf("%q %v", a, err)
	}
	if b, _ := generatedMachineID(p); b != a {
		t.Fatalf("not stable: %s vs %s", a, b)
	}
}

func TestProxyConfig(t *testing.T) {
	for _, ok := range []string{"", "http://localhost:1055", "socks5://127.0.0.1:1080", "http://user:pw@proxy.example.com:3128"} {
		if _, err := ParseProxy(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"localhost:1055", "ftp://h:1", "http://h", "http://h:1/path", "http://h:1?x=y"} {
		if _, err := ParseProxy(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if got := RedactProxy("http://user:pw@proxy.example.com:3128"); strings.Contains(got, "pw") {
		t.Errorf("password shown: %s", got)
	}

	path := filepath.Join(t.TempDir(), "agent.json")
	c := DefaultConfig()
	c.HubURL = "https://hub.example.com:8443"
	if err := SaveConfig(path, c); err != nil {
		t.Fatal(err)
	}
	// File modes mean nothing on Windows: there the data folder's ACL keeps
	// agent.json to LocalSystem and Administrators (SecureDataDir).
	unixMode := func(want os.FileMode, what string) {
		t.Helper()
		if runtime.GOOS == "windows" {
			return
		}
		if st, _ := os.Stat(path); st.Mode().Perm() != want {
			t.Errorf("%s: mode %v", what, st.Mode().Perm())
		}
	}
	unixMode(0o644, "no proxy")
	c.Proxy = "http://user:pw@proxy.example.com:3128"
	if err := SaveConfig(path, c); err != nil {
		t.Fatal(err)
	}
	unixMode(0o600, "with a proxy")
	got, err := LoadConfig(path)
	if err != nil || got.Proxy != c.Proxy || got.HubURL != c.HubURL {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	req, _ := http.NewRequest("GET", "https://hub.example.com:8443/", nil)
	if u, _ := got.ProxyFunc()(req); u == nil || u.Host != "proxy.example.com:3128" {
		t.Errorf("proxy func: %v", u)
	}
	// The hub never sees it: what's reported is AgentConfig alone.
	b, _ := json.Marshal(got.AgentConfig)
	if strings.Contains(string(b), "proxy") {
		t.Errorf("proxy in the reported config: %s", b)
	}
	// It is kept in the file.
	b, _ = os.ReadFile(path)
	var m map[string]any
	json.Unmarshal(b, &m)
	if m["proxy"] != c.Proxy {
		t.Errorf("file: %s", b)
	}
}

// The agent token never crosses the network in clear: https, or http only
// to this machine.
func TestCheckHubURL(t *testing.T) {
	for _, ok := range []string{"https://hub.example:8080", "https://192.0.2.10:8080/", "https://paddock-hub.tailnet.ts.net",
		"http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080", "HTTPS://hub.example"} {
		if err := CheckHubURL(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://mini-01.local:8080", "http://192.0.2.10:8080", "http://hub.example", "http://127.0.0.1.example.com",
		"ws://hub.example", "hub.example:8080", "https://", "https://alex:pw@hub.example", "https://hub.example/?x=1", "ftp://hub.example"} {
		if err := CheckHubURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	os.WriteFile(path, []byte(`{"hubURL":"http://hub.example:8080"}`), 0o600)
	if _, err := LoadConfig(path); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("an http:// hub in agent.json: %v", err)
	}
}
