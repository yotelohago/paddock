// Package svcstate keeps the latest state of each machine's watched services
// (SPEC C1) in memory. Agents report them in every heartbeat, so after a hub
// restart the states are back within one heartbeat interval.
package svcstate

import (
	"context"
	"sort"
	"sync"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

type Tracker struct {
	mu sync.RWMutex
	m  map[string][]protocol.ServiceState
}

// Update replaces a machine's watched-service states (nil: none watched).
func (t *Tracker) Update(machineID string, states []protocol.ServiceState) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string][]protocol.ServiceState{}
	}
	if len(states) == 0 {
		delete(t.m, machineID)
		return
	}
	cp := append([]protocol.ServiceState(nil), states...)
	sort.Slice(cp, func(i, j int) bool { return cp[i].Name < cp[j].Name })
	t.m[machineID] = cp
}

// States returns a copy of a machine's watched-service states.
func (t *Tracker) States(machineID string) []protocol.ServiceState {
	if t == nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return append([]protocol.ServiceState(nil), t.m[machineID]...)
}

// WatchList is what a machine's agent should watch: the services of its
// enabled service rules, with the longest stall time any of them asks for.
func WatchList(ctx context.Context, st store.Store, machineID string) (protocol.Watch, error) {
	rules, err := st.ListAlarmRules(ctx)
	if err != nil {
		return protocol.Watch{}, err
	}
	stall := map[string]int{}
	var names []string
	for _, r := range rules {
		if r.Metric != protocol.MetricService || !r.Enabled || r.Target == nil || r.MachineID == nil || *r.MachineID != machineID {
			continue
		}
		if _, ok := stall[*r.Target]; !ok {
			names = append(names, *r.Target)
		}
		stall[*r.Target] = max(stall[*r.Target], r.StallSec)
	}
	sort.Strings(names)
	w := protocol.Watch{Services: []protocol.WatchService{}}
	for _, n := range names {
		w.Services = append(w.Services, protocol.WatchService{Name: n, StallSec: stall[n]})
	}
	return w, nil
}
