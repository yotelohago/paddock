//go:build !windows

package agent

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
)

func TestKillProcessChecksTheTarget(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	defer cmd.Process.Kill()
	pid := cmd.Process.Pid
	p, ok := findProc(pid)
	if !ok {
		t.Fatal("child not listed")
	}
	var lines []string
	out := func(s string) { lines = append(lines, s) }
	ctx := context.Background()

	// Refused: PID 1, ourselves, a bad signal, a reused PID.
	for _, o := range []killArgs{{PID: 1}, {PID: os.Getpid()}, {PID: pid, Signal: "hup"}} {
		if killProcess(ctx, o, time.Second, out) == nil {
			t.Fatalf("%+v accepted", o)
		}
	}
	other := p.StartedAt.Unix() - 3600
	if err := killProcess(ctx, killArgs{PID: pid, StartedAt: &other}, time.Second, out); err == nil || !strings.Contains(err.Error(), "another process") {
		t.Fatalf("reused PID: %v", err)
	}
	select {
	case <-done:
		t.Fatal("signalled despite refusing")
	default:
	}

	// The right process: asked to quit, and it exits.
	start := p.StartedAt.Unix()
	if err := killProcess(ctx, killArgs{PID: pid, StartedAt: &start}, 5*time.Second, out); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still running")
	}
	if len(lines) != 2 || !strings.Contains(lines[0], "sleep") || !strings.Contains(lines[1], "exited") {
		t.Fatalf("%q", lines)
	}
	if _, err := os.FindProcess(pid); err != nil {
		t.Fatal(err)
	}
	_ = platform.ProcessAlive
}
