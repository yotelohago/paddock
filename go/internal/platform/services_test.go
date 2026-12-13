package platform

import (
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestParseSystemctlUnits(t *testing.T) {
	out := []byte(`nginx.service loaded active running A high performance web server
● bad.service not-found inactive dead bad.service
cron.service loaded failed failed Regular background program processing daemon
setup.service loaded active exited One-shot setup
foo.socket loaded active listening Not a service
`)
	got := ParseSystemctlUnits(out)
	want := map[string]string{"nginx.service": "running", "bad.service": "removed", "cron.service": "failed", "setup.service": "running"}
	if len(got) != len(want) {
		t.Fatalf("got %d services: %+v", len(got), got)
	}
	for _, s := range got {
		if want[s.Name] != s.State {
			t.Errorf("%s: %s, want %s", s.Name, s.State, want[s.Name])
		}
	}
	if got[2].Name != "nginx.service" || got[2].DisplayName != "A high performance web server" {
		t.Errorf("sorting/description: %+v", got)
	}
}

func TestParseSystemctlShow(t *testing.T) {
	out := []byte("Id=nginx.service\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=812\n\n" +
		"Id=gone.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nMainPID=0\n\n" +
		"Id=db.service\nLoadState=loaded\nActiveState=activating\nSubState=start\nMainPID=0\n")
	got := ParseSystemctlShow(out, []string{"nginx.service", "gone.service", "db.service"})
	if got["nginx.service"] != (ServiceStatus{"running", 812}) || got["gone.service"].State != "removed" || got["db.service"].State != "starting" {
		t.Fatalf("%+v", got)
	}
	// Fewer blocks than names (systemctl failed partway): the rest are unknown → removed.
	if g := ParseSystemctlShow([]byte(""), []string{"x.service"}); g["x.service"].State != protocol.ServiceRemoved {
		t.Fatalf("%+v", g)
	}
}

func TestParseRCStatus(t *testing.T) {
	out := []byte(" sshd                                  [  started  ]\n crond   [  stopped  ]\n bad  [  crashed  ]\nRunlevel: default\n")
	got := ParseRCStatus(out)
	if got["sshd"].State != "running" || got["crond"].State != "stopped" || got["bad"].State != "failed" || len(got) != 3 {
		t.Fatalf("%+v", got)
	}
}

func TestParseLaunchctlList(t *testing.T) {
	out := []byte("PID\tStatus\tLabel\n412\t0\tcom.example.web\n-\t0\tcom.example.idle\n-\t-9\tcom.example.killed\n-\t78\tcom.example.crashed\n")
	got := ParseLaunchctlList(out)
	if got["com.example.web"] != (ServiceStatus{"running", 412}) || got["com.example.idle"].State != "stopped" ||
		got["com.example.killed"].State != "failed" || got["com.example.crashed"].State != "failed" || len(got) != 4 {
		t.Fatalf("%+v", got)
	}
}

func TestProcessCPUParsers(t *testing.T) {
	ticks, ok := ParseProcStatCPU([]byte("812 (nginx: worker (x)) S 1 812 812 0 -1 4194624 100 0 0 0 250 50 0 0 20 0 1 0 100 0 0"))
	if !ok || ticks != 300 {
		t.Fatalf("ticks %d %v", ticks, ok)
	}
	for in, want := range map[string]time.Duration{
		"0:01.50":     1500 * time.Millisecond,
		"1:02:03":     time.Hour + 2*time.Minute + 3*time.Second,
		"2-00:00:01":  48*time.Hour + time.Second,
		"  12:00.00 ": 12 * time.Minute,
	} {
		if got, ok := ParsePsTime(in); !ok || got != want {
			t.Errorf("%q: %v %v, want %v", in, got, ok, want)
		}
	}
	if _, ok := ParsePsTime("abc"); ok {
		t.Error("abc parsed")
	}
}
