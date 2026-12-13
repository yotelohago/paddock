//go:build windows && !readonly

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// PowerShell versions of the Unix runner tests (runner_unix_test.go).

func crlf(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }

func TestShellRunner(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	run(a, s, batch("sh1", "shell", map[string]string{"script": "Write-Output out; [Console]::Error.WriteLine('err'); exit 3"}, "root", 60))
	res := waitResult(t, a, "sh1")
	if res.Status != protocol.CmdFailed || res.ExitCode == nil || *res.ExitCode != 3 {
		t.Fatalf("%+v", res)
	}
	if crlf(output(a, "sh1", "stdout")) != "out\n" || crlf(output(a, "sh1", "stderr")) != "err\n" {
		t.Fatalf("output %q %q", output(a, "sh1", "stdout"), output(a, "sh1", "stderr"))
	}
	// The script is a file; its text is never part of a command line.
	run(a, s, batch("sh2", "shell", map[string]string{"script": "$MyInvocation.MyCommand.Path -like '*paddock-cmd-*'"}, "root", 60))
	if r := waitResult(t, a, "sh2"); r.Status != protocol.CmdSucceeded || crlf(output(a, "sh2", "stdout")) != "True\n" {
		t.Fatalf("script path: %+v %q", r, output(a, "sh2", "stdout"))
	}
	// cmd.exe works too.
	run(a, s, batch("sh3", "shell", map[string]string{"script": "@echo hi-from-cmd", "shell": `C:\Windows\System32\cmd.exe`}, "root", 60))
	if r := waitResult(t, a, "sh3"); r.Status != protocol.CmdSucceeded || crlf(output(a, "sh3", "stdout")) != "hi-from-cmd\n" {
		t.Fatalf("cmd: %+v %q", r, output(a, "sh3", "stdout"))
	}
	// A Unix shell path is refused clearly.
	run(a, s, batch("sh4", "shell", map[string]string{"script": "true", "shell": "/bin/sh"}, "root", 60))
	if r := waitResult(t, a, "sh4"); r.Status != protocol.CmdFailed {
		t.Fatalf("unix shell on windows: %+v", r)
	}
}

func TestTimeoutKillsProcessGroup(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	marker := filepath.Join(t.TempDir(), "survived")
	start := time.Now()
	script := "Start-Process -WindowStyle Hidden powershell -ArgumentList '-NoProfile','-Command',\"Start-Sleep 4; New-Item '" + marker + "'\"; Start-Sleep 30"
	run(a, s, batch("to1", "shell", map[string]string{"script": script}, "root", 2))
	res := waitResult(t, a, "to1")
	if res.Status != protocol.CmdTimedOut || time.Since(start) > 15*time.Second {
		t.Fatalf("%+v after %s", res, time.Since(start))
	}
	time.Sleep(5 * time.Second)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("child process survived the timeout: tree not killed")
	}
}

func TestCancel(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	run(a, s, batch("cx", "shell", map[string]string{"script": "Start-Sleep 30"}, "root", 60))
	for len(a.messages(protocol.TypeCommandAccepted, "cx")) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(time.Second)
	now := time.Now().UTC()
	a.handleCancel(protocol.Cancel{CommandID: "cx", Cancel: s.sign(protocol.CancelPayload{T: protocol.CancelPayloadType, HubID: "hub_1", CommandID: "cx", IssuedAt: now, ExpiresAt: now.Add(time.Minute)})})
	if r := waitResult(t, a, "cx"); r.Status != protocol.CmdCancelled {
		t.Fatalf("%+v", r)
	}
}

func TestOutputCapAndUTF8(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	old := MaxOutputPerStream
	MaxOutputPerStream = 100
	defer func() { MaxOutputPerStream = old }()
	run(a, s, batch("big", "shell", map[string]string{"script": "[Console]::Out.Write('a' * 5000)"}, "root", 60))
	res := waitResult(t, a, "big")
	if !res.StdoutTruncated || len(output(a, "big", "stdout")) != 100 || res.Status != protocol.CmdSucceeded {
		t.Fatalf("%+v len=%d", res, len(output(a, "big", "stdout")))
	}
	MaxOutputPerStream = old
	// Non-ASCII in the script and in its output survive (UTF-8 BOM + wrapper).
	run(a, s, batch("utf", "shell", map[string]string{"script": "[Console]::Out.Write('é' * 40000)"}, "root", 60))
	waitResult(t, a, "utf")
	for _, m := range a.messages(protocol.TypeCommandOutput, "utf") {
		if !utf8.ValidString(m.(protocol.CommandOutput).Chunk) {
			t.Fatal("invalid UTF-8 chunk")
		}
	}
	if got := output(a, "utf", "stdout"); got != strings.Repeat("é", 40000) {
		t.Fatalf("utf8 output mismatch: %d bytes, starts %q", len(got), got[:min(20, len(got))])
	}
}

func TestRunAs(t *testing.T) {
	s := newSigner()
	name := "someone"
	a, _ := testAgent(t, s, &name)
	run(a, s, batch("u1", "shell", map[string]string{"script": "Write-Output x"}, "consoleUser", 10))
	if r := waitResult(t, a, "u1"); r.Status != protocol.CmdFailed || !strings.Contains(*r.Error, "not supported on Windows") {
		t.Fatalf("%+v", r)
	}
}
