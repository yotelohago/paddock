package agentws

import (
	"net"
	"sort"
	"sync"
	"time"
)

// Two agents using one identity (a cloned VM, a reinstall next to an old
// service) keep replacing each other's connection. A normal reconnect replaces
// a dead socket; a duplicate replaces a live one, again and again. Duplicates
// counts those replacements and flags the machine, so the admin app can say
// what is going on instead of the machine silently flapping.
const (
	// A replaced session counts only if it received a message this recently
	// (agents heartbeat every 15 s), i.e. it was still alive.
	dupAliveWithin = 30 * time.Second
	// This many live replacements within dupWindow flag the machine…
	dupThreshold = 5
	dupWindow    = 10 * time.Minute
	// …and it is cleared after dupWindow without one.
)

type dupState struct {
	replacements []time.Time
	since        *time.Time
	remotes      map[string]struct{}
}

type Duplicates struct {
	mu sync.Mutex
	m  map[string]*dupState
}

// Replaced records that machineID's live session (from oldRemote) was replaced
// by a new one (from newRemote). It returns true when this flags the machine.
func (d *Duplicates) Replaced(machineID, oldRemote, newRemote string, now time.Time) (flagged bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m == nil {
		d.m = map[string]*dupState{}
	}
	st := d.m[machineID]
	if st == nil {
		st = &dupState{remotes: map[string]struct{}{}}
		d.m[machineID] = st
	}
	kept := st.replacements[:0]
	for _, t := range st.replacements {
		if now.Sub(t) < dupWindow {
			kept = append(kept, t)
		}
	}
	st.replacements = append(kept, now)
	st.remotes[host(oldRemote)] = struct{}{}
	st.remotes[host(newRemote)] = struct{}{}
	if st.since == nil && len(st.replacements) >= dupThreshold {
		t := now
		st.since = &t
		return true
	}
	return false
}

// Since returns when machineID was flagged, or nil (also once it calmed down).
func (d *Duplicates) Since(machineID string, now time.Time) *time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.m[machineID]
	if st == nil {
		return nil
	}
	if n := len(st.replacements); n == 0 || now.Sub(st.replacements[n-1]) >= dupWindow {
		delete(d.m, machineID)
		return nil
	}
	if st.since == nil {
		return nil
	}
	t := *st.since
	return &t
}

// Remotes lists the addresses seen for machineID's competing connections.
func (d *Duplicates) Remotes(machineID string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.m[machineID]
	if st == nil {
		return nil
	}
	out := make([]string, 0, len(st.remotes))
	for r := range st.remotes {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// host drops the port: each reconnect uses a new source port.
func host(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}
