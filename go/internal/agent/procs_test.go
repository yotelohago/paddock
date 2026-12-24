package agent

import (
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestBuildProcessList(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 18, 0, 0, 0, time.UTC)
	start := t0.Add(-time.Hour)
	busy := platform.Proc{PID: 10, Name: "postgres", User: "postgres", State: "sleeping", CPUTime: 3 * time.Second, MemBytes: 500, StartedAt: start}
	idle := platform.Proc{PID: 11, Name: "sshd", User: "root", State: "sleeping", CPUTime: time.Second, MemBytes: 900, StartedAt: start}
	zombie := platform.Proc{PID: 12, Name: "defunct", User: "root", State: "zombie", StartedAt: start}
	reused := platform.Proc{PID: 13, Name: "new", User: "ana", State: "running", CPUTime: 5 * time.Second, StartedAt: t0}
	prev := procReading{at: t0.Add(-2 * time.Second), cpu: map[string]time.Duration{
		busy.Key(): time.Second, idle.Key(): time.Second,
		"13@" + "1": time.Second, // PID 13 was another process before
	}}
	l := buildProcessList([]platform.Proc{idle, zombie, busy, reused}, prev, t0, 4, nil, true)
	if l.Processes[0].PID != 10 || l.Processes[0].CPUPercent != 100 {
		t.Fatalf("busiest first, 2 s of CPU in 2 s = 100%% of a core: %+v", l.Processes[0])
	}
	if l.Processes[0].State != protocol.ProcRunning {
		t.Fatal("macOS-style: a process that used CPU is running")
	}
	for _, p := range l.Processes {
		if p.PID == 13 && p.CPUPercent != 0 {
			t.Fatal("a reused PID isn't compared with the old process")
		}
	}
	tot := l.Totals
	if tot.Count != 4 || tot.Running != 2 || tot.Sleeping != 1 || tot.Zombie != 1 || tot.Users != 3 || tot.Cores != 4 || tot.CPUPercent != 25 {
		t.Fatalf("%+v", tot)
	}
	// Linux: states come from the OS, CPU use doesn't change them.
	l = buildProcessList([]platform.Proc{busy}, prev, t0, 4, nil, false)
	if l.Processes[0].State != "sleeping" {
		t.Fatal("state changed on Linux")
	}
}

func TestProcessListIsCapped(t *testing.T) {
	ps := make([]platform.Proc, protocol.MaxProcesses+5)
	for i := range ps {
		ps[i] = platform.Proc{PID: i + 1, Name: "p", State: "sleeping", MemBytes: uint64(i)}
	}
	l := buildProcessList(ps, procReading{}, time.Now(), 1, nil, false)
	if len(l.Processes) != protocol.MaxProcesses || !l.Truncated || l.Totals.Count != protocol.MaxProcesses+5 {
		t.Fatalf("%d %v %d", len(l.Processes), l.Truncated, l.Totals.Count)
	}
	if l.Processes[0].MemBytes != uint64(protocol.MaxProcesses+4) {
		t.Fatal("the busiest (here: biggest) are kept")
	}
}

// Secrets on a command line don't reach the (unsigned) process list.
func TestRedactCommand(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/bin/mysqld --user=mysql --password=hunter2":                  "/usr/bin/mysqld --user=mysql --password=[redacted]",
		"backup --token abc123 --verbose":                                  "backup --token [redacted] --verbose",
		"app --db-password=x --api_key=y --apiKey=z --aws-secret-key s":    "app --db-password=[redacted] --api_key=[redacted] --apiKey=[redacted] --aws-secret-key [redacted]",
		"env DB_PASSWORD=x GITHUB_TOKEN=y AWS_SECRET_ACCESS_KEY=z HOME=/x": "env DB_PASSWORD=[redacted] GITHUB_TOKEN=[redacted] AWS_SECRET_ACCESS_KEY=[redacted] HOME=/x",
		"rsync rsync://alex:pw@192.0.2.10/share /backup":                   "rsync rsync://alex:[redacted]@192.0.2.10/share /backup",
		"git clone https://alex:ghp_x@example.com/r.git":                   "git clone https://alex:[redacted]@example.com/r.git",
		"curl https://example.com:8443/path --header x":                    "curl https://example.com:8443/path --header x",
		"/usr/sbin/sshd -D -o PasswordAuthentication=no":                   "/usr/sbin/sshd -D -o PasswordAuthentication=no",
		"sudo --bypass-checks run":                                         "sudo --bypass-checks run",
		"tool --token-file /etc/paddock/token --no-password -v":            "tool --token-file /etc/paddock/token --no-password -v",
		"/bin/zsh": "/bin/zsh",
		"/Applications/My Password App.app/Contents/MacOS/app": "/Applications/My Password App.app/Contents/MacOS/app",
	} {
		if got := redactCommand(in); got != want {
			t.Errorf("%q\n got %q\nwant %q", in, got, want)
		}
	}
	l := buildProcessList([]platform.Proc{{PID: 7, Name: "mysqld", Command: "mysqld --password=hunter2"}}, procReading{}, time.Now(), 1, nil, false)
	if c := l.Processes[0].Command; c != "mysqld --password=[redacted]" {
		t.Fatalf("process list: %q", c)
	}
}
