package agent

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Start up automatically after a power failure (SPEC §31, powerSettings):
// a persistent machine setting, not part of a No Sleep session. macOS sets
// it with `pmset -a autorestart 1|0` where `pmset -g cap` lists it (desktop
// Macs). It is the admin's choice, so unlike the lid setting it is never
// restored: not when a session ends, not at start, not on uninstall.
// Windows and Linux leave it to the firmware (BIOS/UEFI "Restore on AC
// power loss"); single-board computers that start whenever they get power
// report that instead.

// autoRestartOS is what the setting asks of the OS (tests swap it: they must
// never change this machine's power settings).
type autoRestartOS struct {
	goos        string
	pmset       func(ctx context.Context, args ...string) ([]byte, error)
	boardModel  func() string
	inContainer func() bool
}

func defaultAutoRestartOS() autoRestartOS {
	return autoRestartOS{
		goos: runtime.GOOS,
		pmset: func(ctx context.Context, args ...string) ([]byte, error) {
			return platform.Run(ctx, "", "pmset", args...) // argv, never a shell string
		},
		boardModel:  platform.BoardModel,
		inContainer: platform.InContainer,
	}
}

type autoRestart struct {
	os  autoRestartOS
	now func() time.Time

	mu     sync.Mutex
	at     time.Time
	cached protocol.AutoRestartStatus
}

func newAutoRestart() *autoRestart {
	return &autoRestart{os: defaultAutoRestartOS(), now: time.Now}
}

// autoRestartEvery: how long a read is reused by heartbeats (pmset is a process).
const autoRestartEvery = 5 * time.Minute

// status is the heartbeat's noSleep.autoRestart.
func (r *autoRestart) status(ctx context.Context, readOnly bool) *protocol.AutoRestartStatus {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.at.IsZero() || r.now().Sub(r.at) > autoRestartEvery {
		r.cached = r.read(ctx, readOnly)
		r.at = r.now()
	}
	s := r.cached
	return &s
}

// read asks the OS (macOS) or works out what the firmware does (the rest).
func (r *autoRestart) read(ctx context.Context, readOnly bool) protocol.AutoRestartStatus {
	switch r.os.goos {
	case "darwin":
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		capOut, err := r.os.pmset(ctx, "-g", "cap")
		if err != nil {
			return protocol.AutoRestartStatus{Reason: "pmset -g cap: " + oneLine(err)}
		}
		if !platform.PmsetCanAutoRestart(string(capOut)) {
			return protocol.AutoRestartStatus{Reason: protocol.AutoRestartNotSupported}
		}
		out, err := r.os.pmset(ctx, "-g")
		if err != nil {
			return protocol.AutoRestartStatus{Reason: "pmset -g: " + oneLine(err)}
		}
		on, _ := platform.ParsePmsetAutoRestart(string(out))
		if readOnly {
			return protocol.AutoRestartStatus{On: on, Reason: protocol.AutoRestartReadOnly}
		}
		return protocol.AutoRestartStatus{Supported: true, On: on}
	case "linux":
		if r.os.inContainer() {
			return protocol.AutoRestartStatus{Reason: protocol.AutoRestartNotSupported}
		}
		if platform.AlwaysOnBoard(r.os.boardModel()) {
			return protocol.AutoRestartStatus{On: true, Reason: protocol.AutoRestartAlways}
		}
		return protocol.AutoRestartStatus{Reason: protocol.AutoRestartFirmware}
	case "windows":
		return protocol.AutoRestartStatus{Reason: protocol.AutoRestartFirmware}
	}
	return protocol.AutoRestartStatus{Reason: protocol.AutoRestartNotSupported}
}

// set turns it on or off (a verified powerSettings command) and reads it back.
func (r *autoRestart) set(ctx context.Context, on bool) error {
	if r == nil {
		return errors.New("power settings aren't set up in this agent")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.at = time.Time{} // whatever happens, the next heartbeat reads it again
	st := r.read(ctx, false)
	if !st.Supported {
		return errors.New(autoRestartRefusal(r.os.goos, st.Reason))
	}
	if st.On == on {
		return nil
	}
	v := "0"
	if on {
		v = "1"
	}
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := r.os.pmset(sctx, "-a", "autorestart", v); err != nil {
		return fmt.Errorf("pmset autorestart %s: %s", v, oneLine(err))
	}
	if back := r.read(ctx, false); back.On != on {
		return fmt.Errorf("pmset autorestart %s didn't take: the Mac still reports %s", v, onOff(back.On))
	}
	return nil
}

func autoRestartRefusal(goos, reason string) string {
	switch reason {
	case protocol.AutoRestartFirmware:
		return "this machine's firmware decides it: set Restore on AC power loss to Power On in its BIOS/UEFI"
	case protocol.AutoRestartAlways:
		return "this board always starts when it gets power: there is nothing to change"
	case protocol.AutoRestartNotSupported:
		if goos == "darwin" {
			return "this Mac can't start up automatically after a power failure (laptops can't)"
		}
		return "this machine has no setting to start up after a power failure"
	case protocol.AutoRestartReadOnly:
		return "read-only agent: it can't change the machine"
	}
	return reason
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func oneLine(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}
