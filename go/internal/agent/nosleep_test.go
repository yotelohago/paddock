package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// fakeOS records what No Sleep asked of the OS; never the real power settings.
type fakeOS struct {
	mu       sync.Mutex
	held     int // holds not released
	display  bool
	lidOn    bool // macOS disablesleep
	setLids  []bool
	options  []string
	holdFail error
}

type fakeHold struct {
	o    *fakeOS
	once sync.Once
}

func (h *fakeHold) Release() {
	h.once.Do(func() { h.o.mu.Lock(); h.o.held--; h.o.mu.Unlock() })
}

func (o *fakeOS) noSleepOS() noSleepOS {
	return noSleepOS{
		support: func() (bool, string, []string) { return true, "", o.options },
		hold: func(display, lid bool) (platform.AwakeHold, error) {
			o.mu.Lock()
			defer o.mu.Unlock()
			if o.holdFail != nil {
				return nil, o.holdFail
			}
			o.held++
			o.display = display
			return &fakeHold{o: o}, nil
		},
		setLid: func(_ context.Context, on bool) error {
			o.mu.Lock()
			defer o.mu.Unlock()
			o.lidOn = on
			o.setLids = append(o.setLids, on)
			return nil
		},
		settings: func(context.Context) (*int, string, bool) {
			o.mu.Lock()
			defer o.mu.Unlock()
			ten := 10
			return &ten, "", o.lidOn
		},
	}
}

func newTestNoSleep(t *testing.T, o *fakeOS) *noSleep {
	n := newNoSleep(Paths{StateDir: t.TempDir()})
	n.os = o.noSleepOS()
	return n
}

func TestNoSleepOnOffAndLid(t *testing.T) {
	ctx := context.Background()
	o := &fakeOS{options: []string{protocol.NoSleepOptionDisplay, protocol.NoSleepOptionLid}}
	n := newTestNoSleep(t, o)

	if err := n.set(ctx, protocol.NoSleepArgs{Enabled: true, Display: true, Lid: true}); err != nil {
		t.Fatal(err)
	}
	st := n.status(ctx, false)
	if !st.Active || !st.Display || !st.Lid || st.Until != nil || st.Since == nil || o.held != 1 || !o.lidOn {
		t.Fatalf("on: %+v held=%d lid=%v", st, o.held, o.lidOn)
	}
	if _, err := os.Stat(n.path); err != nil {
		t.Fatal("session not saved")
	}
	// Changing the session replaces the hold (never two).
	if err := n.set(ctx, protocol.NoSleepArgs{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if o.held != 1 || o.lidOn {
		t.Fatalf("change: held=%d lid=%v (the lid setting goes back when lid is dropped)", o.held, o.lidOn)
	}
	if err := n.set(ctx, protocol.NoSleepArgs{}); err != nil {
		t.Fatal(err)
	}
	if st := n.status(ctx, false); st.Active || o.held != 0 {
		t.Fatalf("off: %+v held=%d", st, o.held)
	}
	if _, err := os.Stat(n.path); !os.IsNotExist(err) {
		t.Fatal("session file left behind")
	}
}

func TestNoSleepLeavesAnAdminsLidSettingAlone(t *testing.T) {
	ctx := context.Background()
	o := &fakeOS{options: []string{protocol.NoSleepOptionLid}, lidOn: true} // already disabled by someone else
	n := newTestNoSleep(t, o)
	n.set(ctx, protocol.NoSleepArgs{Enabled: true, Lid: true})
	n.set(ctx, protocol.NoSleepArgs{})
	if len(o.setLids) != 0 || !o.lidOn {
		t.Fatalf("touched a lid setting it didn't make: %v", o.setLids)
	}
}

func TestNoSleepRefusesUnsupportedOptions(t *testing.T) {
	o := &fakeOS{} // Linux-like without lid, Windows-like without display: none here
	n := newTestNoSleep(t, o)
	if err := n.set(context.Background(), protocol.NoSleepArgs{Enabled: true, Display: true}); err == nil {
		t.Fatal("display accepted without the option")
	}
	if err := n.set(context.Background(), protocol.NoSleepArgs{Enabled: true, Lid: true}); err == nil {
		t.Fatal("lid accepted without the option")
	}
	if o.held != 0 {
		t.Fatal("held after a refusal")
	}
}

func TestNoSleepEndsAtUntil(t *testing.T) {
	ctx := context.Background()
	o := &fakeOS{}
	n := newTestNoSleep(t, o)
	until := time.Now().Add(150 * time.Millisecond)
	if err := n.set(ctx, protocol.NoSleepArgs{Enabled: true, Until: &until}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for n.status(ctx, false).Active {
		if time.Now().After(deadline) {
			t.Fatal("still on after until")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if o.held != 0 {
		t.Fatal("hold not released at until")
	}
}

func TestNoSleepRestore(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	write := func(f noSleepFile) {
		raw, _ := json.Marshal(f)
		os.WriteFile(filepath.Join(dir, "nosleep.json"), raw, 0o600)
	}
	// A saved indefinite session comes back after a restart.
	o := &fakeOS{options: []string{protocol.NoSleepOptionDisplay}}
	write(noSleepFile{Args: protocol.NoSleepArgs{Enabled: true, Display: true}, Since: time.Now().Add(-time.Hour)})
	n := newNoSleep(Paths{StateDir: dir})
	n.os = o.noSleepOS()
	n.restore(ctx)
	if st := n.status(ctx, false); !st.Active || !st.Display || o.held != 1 {
		t.Fatalf("restore: %+v held=%d", st, o.held)
	}
	n.stop()
	if o.held != 0 {
		t.Fatal("stop didn't release")
	}

	// One that ended while the agent was down: lid setting restored, file gone.
	o = &fakeOS{lidOn: true}
	past := time.Now().Add(-time.Minute)
	write(noSleepFile{Args: protocol.NoSleepArgs{Enabled: true, Lid: true, Until: &past}, LidSet: true})
	n = newNoSleep(Paths{StateDir: dir})
	n.os = o.noSleepOS()
	n.restore(ctx)
	if o.lidOn || o.held != 0 || n.status(ctx, false).Active {
		t.Fatalf("expired session: lid=%v held=%d", o.lidOn, o.held)
	}
	if _, err := os.Stat(filepath.Join(dir, "nosleep.json")); !os.IsNotExist(err) {
		t.Fatal("expired session file left behind")
	}
}

func TestNoSleepReadOnlyStatus(t *testing.T) {
	n := newTestNoSleep(t, &fakeOS{})
	if st := n.status(context.Background(), true); st.Supported || st.Reason == "" {
		t.Fatalf("%+v", st)
	}
}

// A session's Until timer that fires just as an admin starts a new session
// (Stop comes too late) doesn't end the new one.
func TestNoSleepOldTimerDoesntEndNewSession(t *testing.T) {
	o := &fakeOS{}
	n := newTestNoSleep(t, o)
	var fired []func()
	n.afterFunc = func(_ time.Duration, f func()) *time.Timer {
		fired = append(fired, f)
		return time.NewTimer(time.Hour)
	}
	soon := n.now().Add(time.Minute)
	if err := n.set(context.Background(), protocol.NoSleepArgs{Enabled: true, Until: &soon}); err != nil {
		t.Fatal(err)
	}
	later := n.now().Add(2 * time.Hour)
	if err := n.set(context.Background(), protocol.NoSleepArgs{Enabled: true, Until: &later}); err != nil {
		t.Fatal(err)
	}
	fired[0]() // the first session's timer, already running
	if st := n.status(context.Background(), false); !st.Active || st.Until == nil || !st.Until.Equal(later) {
		t.Fatalf("the new session ended: %+v", st)
	}
	fired[1]()
	if st := n.status(context.Background(), false); st.Active {
		t.Fatalf("its own timer didn't end it: %+v", st)
	}
}
