package agent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// fakePmset stands in for pmset: tests never run the real one (it would
// change the developer's power settings).
type fakePmset struct {
	mu      sync.Mutex
	capable bool // pmset -g cap lists autorestart (a desktop Mac)
	on      bool
	stuck   bool  // pmset -a succeeds but nothing changes
	fail    error // every call fails
	calls   [][]string
}

func (f *fakePmset) run(_ context.Context, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string(nil), args...))
	if f.fail != nil {
		return nil, f.fail
	}
	switch strings.Join(args, " ") {
	case "-g cap":
		out := "Capabilities for AC Power:\n displaysleep\n disksleep\n sleep\n womp\n"
		if f.capable {
			out += " autorestart\n"
		}
		return []byte(out + " standby\n"), nil
	case "-g":
		out := "System-wide power settings:\nCurrently in use:\n sleep                0\n"
		if f.capable {
			v := "0"
			if f.on {
				v = "1"
			}
			out += " autorestart          " + v + "\n"
		}
		return []byte(out), nil
	case "-a autorestart 1", "-a autorestart 0":
		if !f.stuck {
			f.on = args[2] == "1"
		}
		return nil, nil
	}
	return nil, errors.New("fake pmset: unexpected " + strings.Join(args, " "))
}

func (f *fakePmset) writes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var w []string
	for _, c := range f.calls {
		if c[0] == "-a" {
			w = append(w, strings.Join(c, " "))
		}
	}
	return w
}

func fakeAutoRestartOS(goos string, p *fakePmset, model string, container bool) autoRestartOS {
	if p == nil {
		p = &fakePmset{fail: errors.New("pmset must not run on " + goos)}
	}
	return autoRestartOS{goos: goos, pmset: p.run, boardModel: func() string { return model }, inContainer: func() bool { return container }}
}

func TestAutoRestartMac(t *testing.T) {
	ctx := context.Background()
	p := &fakePmset{capable: true}
	r := newAutoRestart()
	r.os = fakeAutoRestartOS("darwin", p, "", false)

	if st := r.status(ctx, false); !st.Supported || st.On || st.Reason != "" {
		t.Fatalf("off: %+v", st)
	}
	if err := r.set(ctx, true); err != nil {
		t.Fatal(err)
	}
	if st := r.status(ctx, false); !st.Supported || !st.On {
		t.Fatalf("on: %+v", st)
	}
	if err := r.set(ctx, true); err != nil { // already on: nothing to run
		t.Fatal(err)
	}
	if err := r.set(ctx, false); err != nil {
		t.Fatal(err)
	}
	if w := p.writes(); strings.Join(w, "|") != "-a autorestart 1|-a autorestart 0" {
		t.Fatalf("writes %q", w)
	}
	if st := r.status(ctx, true); st.Supported || st.On || st.Reason != protocol.AutoRestartReadOnly {
		t.Fatalf("status is cached until a change or 5 minutes; read-only reads it fresh: %+v", st)
	}
}

func TestAutoRestartMacReadOnlyAndRefusals(t *testing.T) {
	ctx := context.Background()
	p := &fakePmset{capable: true, on: true}
	r := newAutoRestart()
	r.os = fakeAutoRestartOS("darwin", p, "", false)
	if st := r.read(ctx, true); st.Supported || !st.On || st.Reason != protocol.AutoRestartReadOnly {
		t.Fatalf("read-only: %+v", st)
	}

	laptop := &fakePmset{}
	r.os = fakeAutoRestartOS("darwin", laptop, "", false)
	if st := r.read(ctx, false); st.Supported || st.Reason != protocol.AutoRestartNotSupported {
		t.Fatalf("laptop: %+v", st)
	}
	if err := r.set(ctx, true); err == nil || !strings.Contains(err.Error(), "laptops") {
		t.Fatalf("laptop set: %v", err)
	}

	stuck := &fakePmset{capable: true, stuck: true}
	r.os = fakeAutoRestartOS("darwin", stuck, "", false)
	if err := r.set(ctx, true); err == nil || !strings.Contains(err.Error(), "didn't take") {
		t.Fatalf("stuck: %v", err)
	}

	broken := &fakePmset{fail: errors.New("exit status 1\npmset: error")}
	r.os = fakeAutoRestartOS("darwin", broken, "", false)
	if st := r.read(ctx, false); st.Supported || !strings.HasPrefix(st.Reason, "pmset -g cap: exit status 1 pmset") {
		t.Fatalf("broken: %+v", st)
	}
}

func TestAutoRestartFirmwareAndBoards(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		goos, model string
		container   bool
		want        protocol.AutoRestartStatus
	}{
		{"windows", "", false, protocol.AutoRestartStatus{Reason: protocol.AutoRestartFirmware}},
		{"linux", "", false, protocol.AutoRestartStatus{Reason: protocol.AutoRestartFirmware}},
		{"linux", "Pine64 Pinebook Pro", false, protocol.AutoRestartStatus{Reason: protocol.AutoRestartFirmware}},
		{"linux", "Raspberry Pi 4 Model B Rev 1.4", false, protocol.AutoRestartStatus{On: true, Reason: protocol.AutoRestartAlways}},
		{"linux", "Raspberry Pi 4 Model B Rev 1.4", true, protocol.AutoRestartStatus{Reason: protocol.AutoRestartNotSupported}},
		{"freebsd", "", false, protocol.AutoRestartStatus{Reason: protocol.AutoRestartNotSupported}},
	}
	for _, c := range cases {
		r := newAutoRestart()
		r.os = fakeAutoRestartOS(c.goos, nil, c.model, c.container) // pmset fails if called
		for _, ro := range []bool{false, true} {
			if got := *r.status(ctx, ro); got != c.want {
				t.Errorf("%s %q container=%v readOnly=%v: %+v", c.goos, c.model, c.container, ro, got)
			}
			r.at = r.now().Add(-autoRestartEvery - 1)
		}
		err := r.set(ctx, true)
		if err == nil {
			t.Errorf("%s %q: set accepted", c.goos, c.model)
			continue
		}
		if c.want.Reason == protocol.AutoRestartFirmware && !strings.Contains(err.Error(), "BIOS/UEFI") {
			t.Errorf("firmware refusal: %v", err)
		}
	}
}
