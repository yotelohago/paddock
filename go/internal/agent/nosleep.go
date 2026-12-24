package agent

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// No Sleep (SPEC §31): the agent holds the OS's stay-awake request while an
// admin's session lasts. The session is saved in the state folder, so it
// comes back after an agent restart or a reboot, and ends by itself at
// Until. The OS requests die with the agent; macOS's lid setting
// (pmset disablesleep) is the one change that outlives it, so the agent
// records whether it set it and restores it when the session ends, at the
// next start if the session ended while it wasn't running, and on uninstall.

// noSleepOS is what No Sleep asks of the OS (tests swap it).
type noSleepOS struct {
	support  func() (bool, string, []string)
	hold     func(display, lid bool) (platform.AwakeHold, error)
	setLid   func(ctx context.Context, on bool) error
	settings func(ctx context.Context) (*int, string, bool)
}

func defaultNoSleepOS() noSleepOS {
	return noSleepOS{support: platform.NoSleepSupport, hold: platform.HoldAwake,
		setLid: platform.SetLidAwake, settings: platform.SleepSettings}
}

// noSleepFile is the saved session.
type noSleepFile struct {
	Args  protocol.NoSleepArgs `json:"args"`
	Since time.Time            `json:"since"`
	// LidSet: the agent turned macOS's disablesleep on (it was off), so it
	// must turn it off again.
	LidSet bool `json:"lidSet,omitempty"`
}

type noSleep struct {
	os   noSleepOS
	path string
	now  func() time.Time
	// afterFunc: time.AfterFunc (tests swap it).
	afterFunc func(time.Duration, func()) *time.Timer

	mu    sync.Mutex
	file  noSleepFile
	on    bool
	hold  platform.AwakeHold
	err   string
	timer *time.Timer
	// gen counts sessions applied: a session's Until timer ends only the
	// session that set it, even if it fired just as a new one began.
	gen uint64

	settingsAt time.Time
	sleepAfter *int
	idleAction string
}

func noSleepPath(p Paths) string { return filepath.Join(p.StateDir, "nosleep.json") }

func newNoSleep(p Paths) *noSleep {
	return &noSleep{os: defaultNoSleepOS(), path: noSleepPath(p), now: time.Now, afterFunc: time.AfterFunc}
}

// restore re-applies a saved session at agent start, or cleans up after one
// that ended while the agent wasn't running.
func (n *noSleep) restore(ctx context.Context) {
	if n == nil {
		return
	}
	raw, err := os.ReadFile(n.path)
	if err != nil {
		return
	}
	var f noSleepFile
	if json.Unmarshal(raw, &f) != nil {
		os.Remove(n.path)
		return
	}
	if f.Args.Enabled && (f.Args.Until == nil || f.Args.Until.After(n.now())) {
		n.mu.Lock()
		n.file = f
		n.mu.Unlock()
		n.apply(ctx, f.Args, false)
		return
	}
	if f.LidSet {
		n.os.setLid(ctx, false)
	}
	os.Remove(n.path)
}

// set starts, changes or ends the session (a verified noSleep command).
func (n *noSleep) set(ctx context.Context, a protocol.NoSleepArgs) error {
	if n == nil {
		return errors.New("No Sleep isn't set up in this agent")
	}
	if ok, why, opts := n.os.support(); !ok {
		return errors.New(why)
	} else if a.Enabled {
		has := func(o string) bool {
			for _, x := range opts {
				if x == o {
					return true
				}
			}
			return false
		}
		if a.Display && !has(protocol.NoSleepOptionDisplay) {
			return errors.New("keeping the display on isn't supported on this system")
		}
		if a.Lid && !has(protocol.NoSleepOptionLid) {
			return errors.New("staying awake with the lid closed isn't supported on this system")
		}
	}
	return n.apply(ctx, a, true)
}

func (n *noSleep) apply(ctx context.Context, a protocol.NoSleepArgs, fresh bool) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.applyLocked(ctx, a, fresh)
}

// expire ends session gen at its Until, unless another has replaced it.
func (n *noSleep) expire(gen uint64) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.gen != gen {
		return
	}
	n.applyLocked(context.Background(), protocol.NoSleepArgs{}, true)
}

func (n *noSleep) applyLocked(ctx context.Context, a protocol.NoSleepArgs, fresh bool) error {
	n.gen++
	if n.timer != nil {
		n.timer.Stop()
		n.timer = nil
	}
	if n.hold != nil {
		n.hold.Release()
		n.hold = nil
	}
	n.err = ""
	if !a.Enabled {
		n.endLocked(ctx)
		return nil
	}
	h, err := n.os.hold(a.Display, a.Lid)
	if h == nil {
		n.on = false
		n.endLocked(ctx)
		return err
	}
	n.hold, n.on = h, true
	if err != nil {
		n.err = err.Error() // partly held (e.g. the display request failed)
	}
	if fresh {
		// Keep whether an earlier session set the lid: below turns it back off if this one drops it.
		n.file = noSleepFile{Args: a, Since: n.now().UTC(), LidSet: n.file.LidSet}
	}
	// macOS: the lid is a system setting; set it only if it was off.
	if a.Lid && !n.file.LidSet {
		if _, _, already := n.os.settings(ctx); !already {
			if err := n.os.setLid(ctx, true); err != nil {
				n.err = joinErr(n.err, err.Error())
			} else if _, _, now := n.os.settings(ctx); now {
				n.file.LidSet = true
			}
		}
	} else if !a.Lid && n.file.LidSet {
		if err := n.os.setLid(ctx, false); err != nil {
			n.err = joinErr(n.err, err.Error())
		} else {
			n.file.LidSet = false
		}
	}
	n.settingsAt = time.Time{}
	n.saveLocked()
	if a.Until != nil {
		gen, after := n.gen, n.afterFunc
		if after == nil {
			after = time.AfterFunc
		}
		n.timer = after(a.Until.Sub(n.now()), func() { n.expire(gen) })
	}
	return nil
}

// endLocked: no session; the lid setting back as it was; nothing saved.
func (n *noSleep) endLocked(ctx context.Context) {
	if n.file.LidSet {
		if err := n.os.setLid(ctx, false); err != nil {
			n.err = err.Error()
			n.saveLocked() // keep LidSet so the next start tries again
			n.on = false
			return
		}
	}
	n.file, n.on = noSleepFile{}, false
	n.settingsAt = time.Time{}
	os.Remove(n.path)
}

func (n *noSleep) saveLocked() {
	raw, _ := json.Marshal(n.file)
	tmp := n.path + ".tmp"
	if os.WriteFile(tmp, raw, 0o600) == nil {
		os.Rename(tmp, n.path)
	}
}

// stop releases the OS request (agent exit); the saved session stays.
func (n *noSleep) stop() {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.timer != nil {
		n.timer.Stop()
	}
	if n.hold != nil {
		n.hold.Release()
		n.hold = nil
	}
}

// status is the heartbeat's report.
func (n *noSleep) status(ctx context.Context, readOnly bool) *protocol.NoSleepStatus {
	if n == nil {
		return nil
	}
	if readOnly {
		return &protocol.NoSleepStatus{Reason: "read-only agent: it can't change the machine"}
	}
	ok, why, opts := n.os.support()
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.settingsAt.IsZero() || n.now().Sub(n.settingsAt) > 5*time.Minute {
		n.sleepAfter, n.idleAction, _ = n.os.settings(ctx)
		n.settingsAt = n.now()
	}
	s := &protocol.NoSleepStatus{Supported: ok, Reason: why, Options: opts, Active: n.on, Error: n.err,
		SleepAfterMin: n.sleepAfter, IdleAction: n.idleAction}
	if n.on {
		a := n.file.Args
		s.Until, s.Display, s.Lid = a.Until, a.Display, a.Lid
		since := n.file.Since
		s.Since = &since
	}
	return s
}

// RestoreNoSleepLid undoes macOS's lid setting if a session left it on
// (agent uninstall).
func RestoreNoSleepLid(ctx context.Context, p Paths) {
	raw, err := os.ReadFile(noSleepPath(p))
	if err != nil {
		return
	}
	var f noSleepFile
	if json.Unmarshal(raw, &f) == nil && f.LidSet {
		platform.SetLidAwake(ctx, false)
	}
	os.Remove(noSleepPath(p))
}

func joinErr(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}
