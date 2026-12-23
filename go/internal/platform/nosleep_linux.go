//go:build linux

package platform

import (
	"context"
	"fmt"
	"os"
	"sync"

	"github.com/godbus/dbus/v5"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// NoSleepSupport: logind inhibitors, so systemd only, and never in a container.
func NoSleepSupport() (ok bool, reason string, options []string) {
	// A container never sleeps by itself: the machine it runs on does, and a
	// container can't hold that machine awake (even with its own logind).
	if inContainer() {
		return false, "runs in a container: sleep is up to the machine the container runs on. Install the agent on that machine to keep it awake", nil
	}
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return false, "no system D-Bus here (no systemd): nothing to ask to stay awake", nil
	}
	defer conn.Close()
	var owner string
	if err := conn.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, login1).Store(&owner); err != nil {
		return false, "systemd-logind isn't running (OpenRC or another init): nothing to ask to stay awake", nil
	}
	return true, "", []string{protocol.NoSleepOptionLid}
}

// SleepSettings reports logind's idle action (suspend, poweroff…) and after
// how long; lidAwake is always false (the lid is a held inhibitor here).
func SleepSettings(ctx context.Context) (sleepAfterMin *int, idleAction string, lidAwake bool) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, "", false
	}
	defer conn.Close()
	mgr := conn.Object(login1, login1Path)
	act, err := mgr.GetProperty(login1Mgr + ".IdleAction")
	if err != nil {
		return nil, "", false
	}
	a, _ := act.Value().(string)
	if a == "" || a == "ignore" {
		zero := 0
		return &zero, "", false
	}
	if v, err := mgr.GetProperty(login1Mgr + ".IdleActionUSec"); err == nil {
		if us, ok := v.Value().(uint64); ok {
			m := int(us / 60_000_000)
			return &m, a, false
		}
	}
	return nil, a, false
}

// SetLidAwake: nothing to change on Linux (HoldAwake's inhibitor covers the lid).
func SetLidAwake(context.Context, bool) error { return nil }

type linuxHold struct {
	once sync.Once
	f    *os.File
}

func (h *linuxHold) Release() { h.once.Do(func() { h.f.Close() }) }

// HoldAwake takes a logind "block" inhibitor on idle and sleep (and the lid
// switch with lid): idle suspend or power-off (logind IdleAction, desktop
// power managers) can't happen while the agent holds it. Closing the file
// descriptor, or the agent exiting, gives it back.
func HoldAwake(display, lid bool) (AwakeHold, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, err
	}
	defer conn.Close() // the inhibitor lives as long as the fd, not the connection
	what := "idle:sleep"
	if lid {
		what += ":handle-lid-switch"
	}
	var fd dbus.UnixFD
	if err := conn.Object(login1, login1Path).Call(login1Mgr+".Inhibit", 0, what, "Paddock", "No Sleep (set from Paddock)", "block").Store(&fd); err != nil {
		return nil, fmt.Errorf("logind Inhibit(%s): %v", what, err)
	}
	return &linuxHold{f: os.NewFile(uintptr(fd), "paddock-nosleep")}, nil
}

// InContainer: the agent runs in a container (power is the host's business).
func InContainer() bool { return inContainer() }
