package platform

import (
	"os"
	"strings"
	"testing"
)

func TestParseProcStat(t *testing.T) {
	// A name with spaces and a ")" in it: fields count from the last ")".
	line := "1534 (my (odd) proc) S 1 1534 1534 0 -1 4194560 100 0 0 0 250 50 0 0 20 0 12 0 4500 123456789 2048 18446744073709551615"
	st, ok := ParseProcStat([]byte(line))
	if !ok || st.Name != "my (odd) proc" || st.State != 'S' || st.PPID != 1 || st.UTime != 250 || st.STime != 50 || st.Threads != 12 || st.StartTicks != 4500 || st.RSSPages != 2048 {
		t.Fatalf("%+v %v", st, ok)
	}
	if _, ok := ParseProcStat([]byte("garbage")); ok {
		t.Fatal("garbage parsed")
	}
	for c, want := range map[byte]string{'R': "running", 'S': "sleeping", 'D': "sleeping", 'I': "idle", 'T': "stopped", 'Z': "zombie", 'W': "other"} {
		if LinuxState(c) != want {
			t.Fatalf("%c: %s", c, LinuxState(c))
		}
	}
}

func TestProcHelpers(t *testing.T) {
	if uid, ok := ParseUID([]byte("Name:\tbash\nUid:\t1000\t1000\t1000\t1000\n")); !ok || uid != 1000 {
		t.Fatal(uid, ok)
	}
	u := UserNames([]byte("root:x:0:0::/root:/bin/sh\npostgres:x:110:118::/var/lib/postgresql:/bin/bash\nbad line\n"))
	if u[0] != "root" || u[110] != "postgres" || len(u) != 2 {
		t.Fatalf("%v", u)
	}
	if c := Cmdline([]byte("/usr/bin/python3\x00-m\x00http.server\x00"), 512); c != "/usr/bin/python3 -m http.server" {
		t.Fatalf("%q", c)
	}
	if s := Truncate("añb", 2); s != "a" {
		t.Fatalf("cut inside a rune: %q", s)
	}
}

// Processes on the machine running the tests (read-only): this test process
// is in the list with its own command line.
func TestProcessesHere(t *testing.T) {
	ps, err := Processes()
	if err != nil || len(ps) < 5 {
		t.Fatalf("%d processes, %v", len(ps), err)
	}
	var me *Proc
	for i := range ps {
		if ps[i].PID == os.Getpid() {
			me = &ps[i]
		}
	}
	if me == nil {
		t.Fatal("this process isn't listed")
	}
	if me.MemBytes == 0 || me.Threads == 0 || me.StartedAt.IsZero() || me.User == "" {
		t.Fatalf("%+v", *me)
	}
	if !strings.Contains(me.Command, ".test") {
		t.Fatalf("command %q", me.Command)
	}
}
