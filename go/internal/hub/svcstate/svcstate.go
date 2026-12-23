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
	m  map[string]Snapshot
}

// Snapshot is what a machine's last heartbeat said about its watched things.
type Snapshot struct {
	Services []protocol.ServiceState
	Files    []protocol.FileState
	Ports    []protocol.PortState
	// The latest CPU, memory and disks (SPEC §29), for the machine views.
	CPU    *protocol.CPUUsage
	Memory *protocol.MemoryUsage
	Disks  []protocol.DiskUsage
	Net    *protocol.NetCounters
	// Load5, Load15 and DiskIO: the latest heartbeat's (nil from older agents).
	Load5, Load15 *float64
	DiskIO        *protocol.DiskIO
	// Thermal: the latest heartbeat's temperatures and fans.
	Thermal *protocol.Thermal
	// NoSleep: the latest heartbeat's No Sleep session.
	NoSleep *protocol.NoSleepStatus
}

// Update replaces a machine's watched states from a heartbeat.
func (t *Tracker) Update(machineID string, hb protocol.Heartbeat) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]Snapshot{}
	}
	if len(hb.Services)+len(hb.Files)+len(hb.Ports)+len(hb.Disks) == 0 && hb.CPU == nil && hb.Memory == nil && hb.Net == nil &&
		hb.Load5 == nil && hb.Load15 == nil && hb.DiskIO == nil && hb.Thermal == nil && hb.NoSleep == nil {
		delete(t.m, machineID)
		return
	}
	s := Snapshot{
		Services: append([]protocol.ServiceState(nil), hb.Services...),
		Files:    append([]protocol.FileState(nil), hb.Files...),
		Ports:    append([]protocol.PortState(nil), hb.Ports...),
		Disks:    append([]protocol.DiskUsage(nil), hb.Disks...),
	}
	if hb.CPU != nil {
		c := *hb.CPU
		s.CPU = &c
	}
	if hb.Memory != nil {
		m := *hb.Memory
		s.Memory = &m
	}
	if hb.Load5 != nil {
		v := *hb.Load5
		s.Load5 = &v
	}
	if hb.Load15 != nil {
		v := *hb.Load15
		s.Load15 = &v
	}
	if hb.DiskIO != nil {
		d := *hb.DiskIO
		s.DiskIO = &d
	}
	s.NoSleep = hb.NoSleep // replaced, never mutated in place
	s.Thermal = hb.Thermal // replaced, never mutated in place; nil when the machine stopped reporting it
	if hb.Net != nil {
		// Never nil: "interfaces" is required, and clients refuse null.
		n := protocol.NetCounters{Interfaces: append(make([]protocol.InterfaceCounters, 0, len(hb.Net.Interfaces)), hb.Net.Interfaces...)}
		s.Net = &n
	}
	sort.Slice(s.Services, func(i, j int) bool { return s.Services[i].Name < s.Services[j].Name })
	sort.Slice(s.Files, func(i, j int) bool { return s.Files[i].Path < s.Files[j].Path })
	sort.Slice(s.Ports, func(i, j int) bool { return s.Ports[i].Port < s.Ports[j].Port })
	t.m[machineID] = s
}

// Get returns a machine's watched states (slices are copies).
func (t *Tracker) Get(machineID string) Snapshot {
	if t == nil {
		return Snapshot{}
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	s := t.m[machineID]
	return Snapshot{
		Services: append([]protocol.ServiceState(nil), s.Services...),
		Files:    append([]protocol.FileState(nil), s.Files...),
		Ports:    append([]protocol.PortState(nil), s.Ports...),
		CPU:      s.CPU, // replaced, never mutated in place
		Memory:   s.Memory,
		Disks:    append([]protocol.DiskUsage(nil), s.Disks...),
		Net:      s.Net, // replaced, never mutated in place
		Load5:    s.Load5,
		Load15:   s.Load15,
		DiskIO:   s.DiskIO,
		Thermal:  s.Thermal,
		NoSleep:  s.NoSleep,
	}
}

// States returns a machine's watched-service states.
func (t *Tracker) States(machineID string) []protocol.ServiceState { return t.Get(machineID).Services }

// WatchList is what a machine's agent should watch: the services of its
// enabled service rules, with the longest stall time any of them asks for.
func WatchList(ctx context.Context, st store.Store, machineID string) (protocol.Watch, error) {
	rules, err := st.ListAlarmRules(ctx)
	if err != nil {
		return protocol.Watch{}, err
	}
	stall := map[string]int{}
	var names []string
	files, ports := map[string]bool{}, map[int]bool{}
	w := protocol.Watch{Services: []protocol.WatchService{}}
	for _, r := range rules {
		if !r.Enabled || r.Target == nil || r.MachineID == nil || *r.MachineID != machineID {
			continue
		}
		switch r.Metric {
		case protocol.MetricFileAge:
			if !files[*r.Target] {
				files[*r.Target] = true
				w.Files = append(w.Files, protocol.WatchFile{Path: *r.Target})
			}
			continue
		case protocol.MetricPort:
			if p, err := protocol.ParsePort(*r.Target); err == nil && !ports[p] {
				ports[p] = true
				w.Ports = append(w.Ports, protocol.WatchPort{Port: p})
			}
			continue
		case protocol.MetricService:
		default:
			continue
		}
		if _, ok := stall[*r.Target]; !ok {
			names = append(names, *r.Target)
		}
		stall[*r.Target] = max(stall[*r.Target], r.StallSec)
	}
	sort.Strings(names)
	for _, n := range names {
		w.Services = append(w.Services, protocol.WatchService{Name: n, StallSec: stall[n]})
	}
	return w, nil
}
