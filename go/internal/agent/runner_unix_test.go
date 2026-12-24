//go:build !windows && !readonly

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestShellRunner(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	run(a, s, batch("sh1", "shell", map[string]string{"script": "echo out; echo err >&2; exit 3", "shell": "/bin/sh"}, me(t), 30))
	res := waitResult(t, a, "sh1")
	if res.Status != protocol.CmdFailed || res.ExitCode == nil || *res.ExitCode != 3 {
		t.Fatalf("%+v", res)
	}
	if output(a, "sh1", "stdout") != "out\n" || output(a, "sh1", "stderr") != "err\n" {
		t.Fatalf("output %q %q", output(a, "sh1", "stdout"), output(a, "sh1", "stderr"))
	}
	if len(a.messages(protocol.TypeCommandAccepted, "sh1")) != 1 {
		t.Fatal("no commandAccepted")
	}
	// The script is passed as a file, so shell metacharacters in it are just script text.
	run(a, s, batch("sh2", "shell", map[string]string{"script": "printf '%s\\n' \"$0\" | grep -c paddock-cmd-"}, me(t), 30))
	if r := waitResult(t, a, "sh2"); r.Status != protocol.CmdSucceeded || output(a, "sh2", "stdout") != "1\n" {
		t.Fatalf("script path: %+v %q", r, output(a, "sh2", "stdout"))
	}
}

func TestTimeoutKillsProcessGroup(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	marker := filepath.Join(t.TempDir(), "survived")
	start := time.Now()
	run(a, s, batch("to1", "shell", map[string]string{"script": "(sleep 3; touch " + marker + ") & sleep 30", "shell": "/bin/sh"}, me(t), 1))
	res := waitResult(t, a, "to1")
	if res.Status != protocol.CmdTimedOut || time.Since(start) > 8*time.Second {
		t.Fatalf("%+v after %s", res, time.Since(start))
	}
	time.Sleep(3500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("background child survived the timeout: process group not killed")
	}
}

func TestCancel(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	run(a, s, batch("cx", "shell", map[string]string{"script": "sleep 30", "shell": "/bin/sh"}, me(t), 60))
	for len(a.messages(protocol.TypeCommandAccepted, "cx")) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	now := time.Now().UTC()
	a.handleCancel(protocol.Cancel{CommandID: "cx", Cancel: s.sign(protocol.CancelPayload{T: protocol.CancelPayloadType, HubID: "hub_1", CommandID: "cx", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})})
	if r := waitResult(t, a, "cx"); r.Status != protocol.CmdCancelled {
		t.Fatalf("%+v", r)
	}
	// An unsigned/foreign cancel is ignored.
	run(a, s, batch("cy", "shell", map[string]string{"script": "sleep 1", "shell": "/bin/sh"}, me(t), 60))
	a.handleCancel(protocol.Cancel{CommandID: "cy", Cancel: newSigner().sign(protocol.CancelPayload{T: protocol.CancelPayloadType, HubID: "hub_1", CommandID: "cy", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})})
	if r := waitResult(t, a, "cy"); r.Status != protocol.CmdSucceeded {
		t.Fatalf("foreign cancel took effect: %+v", r)
	}
}

func TestOutputCapAndUTF8(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	old := MaxOutputPerStream
	MaxOutputPerStream = 100
	defer func() { MaxOutputPerStream = old }()
	run(a, s, batch("big", "shell", map[string]string{"script": "head -c 5000 /dev/zero | tr '\\000' a", "shell": "/bin/sh"}, me(t), 30))
	res := waitResult(t, a, "big")
	if !res.StdoutTruncated || len(output(a, "big", "stdout")) != 100 || res.Status != protocol.CmdSucceeded {
		t.Fatalf("%+v len=%d", res, len(output(a, "big", "stdout")))
	}
	MaxOutputPerStream = old
	// 2-byte characters across 32 KB chunk boundaries must arrive intact.
	run(a, s, batch("utf", "shell", map[string]string{"script": "i=0; while [ $i -lt 40000 ]; do printf 'é'; i=$((i+1)); done", "shell": "/bin/sh"}, me(t), 60))
	ur := waitResult(t, a, "utf")
	t.Logf("utf result %+v chunks=%d", ur, len(a.messages(protocol.TypeCommandOutput, "utf")))
	for _, m := range a.messages(protocol.TypeCommandOutput, "utf") {
		if !utf8.ValidString(m.(protocol.CommandOutput).Chunk) {
			t.Fatal("invalid UTF-8 chunk")
		}
	}
	if got := output(a, "utf", "stdout"); got != strings.Repeat("é", 40000) {
		t.Fatalf("utf8 output mismatch: %d bytes", len(got))
	}
}

func TestRunAs(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil) // nobody logged in
	run(a, s, batch("u1", "shell", map[string]string{"script": "true"}, "consoleUser", 10))
	if r := waitResult(t, a, "u1"); r.Status != protocol.CmdFailed || !strings.HasPrefix(*r.Error, "noConsoleUser") {
		t.Fatalf("%+v", r)
	}
	if os.Geteuid() != 0 {
		run(a, s, batch("u2", "shell", map[string]string{"script": "true"}, "root", 10))
		if r := waitResult(t, a, "u2"); r.Status != protocol.CmdFailed || !strings.Contains(*r.Error, "requires the agent to run as root") {
			t.Fatalf("%+v", r)
		}
	}
	name := me(t)
	b, _ := testAgent(t, s, &name)
	run(b, s, batch("u3", "shell", map[string]string{"script": "id -un", "shell": "/bin/sh"}, "consoleUser", 10))
	if r := waitResult(t, b, "u3"); r.Status != protocol.CmdSucceeded || output(b, "u3", "stdout") != name+"\n" {
		t.Fatalf("%+v %q", r, output(b, "u3", "stdout"))
	}
}

// Root's commands never get a user's tool directories on PATH (a user's
// Homebrew there ran their code as root); other users still do.
func TestBaseEnvRootPATH(t *testing.T) {
	path := func(env []string) string {
		for _, e := range env {
			if v, ok := strings.CutPrefix(e, "PATH="); ok {
				return v
			}
		}
		return ""
	}
	root := path(baseEnv("/var/root", "root", true))
	for _, dir := range strings.Split(root, ":") {
		switch dir {
		case "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin":
		default:
			t.Fatalf("root's PATH has %s: %s", dir, root)
		}
		if runtime.GOOS == "darwin" && strings.HasPrefix(dir, "/usr/local") {
			t.Fatalf("root's PATH on macOS has %s", dir)
		}
	}
	if user := path(baseEnv("/Users/alex", "alex", false)); !strings.Contains(user, "/opt/homebrew/bin") {
		t.Fatalf("a user's PATH: %s", user)
	}
}

// Args are read exactly as signed: a second spelling or a repeated key
// can't carry a script the app never showed.
func TestShellArgsDecodedStrictly(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	for id, raw := range map[string]string{
		"st1": `{"script":"echo shown","Script":"echo hidden"}`,
		"st2": `{"script":"echo shown","script":"echo hidden"}`,
		"st3": `{"script":"echo shown","shell":"/bin/sh","extra":true}`,
	} {
		run(a, s, batch(id, "shell", json.RawMessage(raw), me(t), 30))
		if res := waitResult(t, a, id); res.Status != protocol.CmdFailed || res.Error == nil || !strings.Contains(*res.Error, "args") {
			t.Fatalf("%s: %+v", raw, res)
		}
		if out := output(a, id, "stdout"); out != "" {
			t.Fatalf("%s ran: %q", raw, out)
		}
	}
	run(a, s, batch("st4", "shell", json.RawMessage(`{"script":"echo shown"}`), me(t), 30))
	if res := waitResult(t, a, "st4"); res.Status != protocol.CmdSucceeded || output(a, "st4", "stdout") != "shown\n" {
		t.Fatalf("%+v", res)
	}
}

// A finished command's output tail is freed, whatever its kind and result.
func TestOutputTailFreed(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	for i, script := range []string{"echo out", "echo err >&2; exit 3"} {
		id := "tail" + string(rune('a'+i))
		run(a, s, batch(id, "shell", map[string]string{"script": script}, me(t), 30))
		waitResult(t, a, id)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		a.mu.Lock()
		n := len(a.tails)
		a.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d tails kept after their commands finished", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
