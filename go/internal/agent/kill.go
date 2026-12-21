package agent

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/yotelohago/paddock/go/internal/platform"
)

// killArgs: the process (PID and, to tell it from a later process reusing
// the PID, its start time) and how (term asks it to quit, kill ends it).
type killArgs struct {
	PID       int    `json:"pid"`
	StartedAt *int64 `json:"startedAt"`
	Signal    string `json:"signal"`
}

// findProc looks a PID up in the current process list.
var findProc = func(pid int) (platform.Proc, bool) {
	ps, err := platform.Processes()
	if err != nil {
		return platform.Proc{}, false
	}
	for _, p := range ps {
		if p.PID == pid {
			return p, true
		}
	}
	return platform.Proc{}, false
}

var (
	signalProcess = platform.SignalProcess
	processAlive  = platform.ProcessAlive
)

// killProcess checks the target and signals it; for term it waits up to
// wait for the process to exit and says whether it did.
func killProcess(ctx context.Context, o killArgs, wait time.Duration, out func(string)) error {
	if o.PID <= 1 || o.PID == os.Getpid() {
		return fmt.Errorf("refusing to signal PID %d", o.PID)
	}
	force := false
	switch o.Signal {
	case "", "term":
	case "kill":
		force = true
	default:
		return fmt.Errorf("args.signal must be term or kill")
	}
	p, ok := findProc(o.PID)
	if !ok {
		return fmt.Errorf("no process with PID %d (it may have exited)", o.PID)
	}
	if o.StartedAt != nil && !p.StartedAt.IsZero() {
		if d := p.StartedAt.Unix() - *o.StartedAt; d > 1 || d < -1 {
			return fmt.Errorf("PID %d now belongs to another process (%s, started %s); nothing was signalled", o.PID, p.Name, p.StartedAt.UTC().Format(time.RFC3339))
		}
	}
	if err := signalProcess(o.PID, force); err != nil {
		return fmt.Errorf("signal %s: %v", p.Name, err)
	}
	how := "asked to quit"
	if force {
		how = "ended"
	}
	out(fmt.Sprintf("%s (PID %d) %s\n", p.Name, o.PID, how))
	if force {
		return nil
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if !processAlive(o.PID) {
			out("it exited\n")
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	out("it's still running; use kill to end it\n")
	return nil
}
