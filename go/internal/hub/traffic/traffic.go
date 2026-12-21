// Package traffic runs live traffic on the hub (SPEC §22): it keeps agents
// streaming 1-second samples while at least one admin watches them, relays
// those samples to admins (never stored), and turns the counters stored with
// heartbeats into per-minute history.
package traffic

import (
	"context"
	"math"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/events"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// RenewEvery: how often the hub renews each watch with the agents (the
// agent's watch lasts protocol.TrafficWatchSeconds).
const RenewEvery = 10 * time.Second

type Manager struct {
	Send      func(machineID, typ string, payload any) bool
	Connected func(machineID string) bool
	Bus       *events.Bus
	Now       func() time.Time

	mu     sync.Mutex
	leases map[string]lease // admin → what it watches
	active map[string][]int // machine → ports the agent was last told
}

type lease struct {
	machines []string
	ports    []int
	until    time.Time
}

// Watch replaces what one admin watches (empty: stop) for TrafficWatchSeconds.
// unknown says why a machine can't stream ("" when it can, if connected).
func (m *Manager) Watch(admin string, req protocol.TrafficWatchRequest, unknown func(id string) string) protocol.TrafficWatchResponse {
	resp := protocol.TrafficWatchResponse{Watching: []string{}, Unavailable: map[string]string{}, Seconds: protocol.TrafficWatchSeconds}
	// Offline machines stay in the watch: one that connects while it lasts starts streaming.
	var keep []string
	for _, id := range req.MachineIDs {
		if why := unknown(id); why != "" {
			resp.Unavailable[id] = why
			continue
		}
		keep = append(keep, id)
		if !m.Connected(id) {
			resp.Unavailable[id] = "offline"
			continue
		}
		resp.Watching = append(resp.Watching, id)
	}
	m.mu.Lock()
	if m.leases == nil {
		m.leases = map[string]lease{}
	}
	if len(keep) == 0 {
		delete(m.leases, admin)
	} else {
		m.leases[admin] = lease{machines: keep, ports: slices.Clone(req.Ports),
			until: m.Now().Add(protocol.TrafficWatchSeconds * time.Second)}
	}
	m.mu.Unlock()
	m.sync()
	return resp
}

// Run renews watches with the agents and stops the ones nobody watches any more.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(RenewEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.sync()
		}
	}
}

// sync tells every watched machine (again) to stream, and the rest to stop.
func (m *Manager) sync() {
	now := m.Now()
	m.mu.Lock()
	want := map[string][]int{}
	for admin, l := range m.leases {
		if !now.Before(l.until) {
			delete(m.leases, admin)
			continue
		}
		for _, id := range l.machines {
			want[id] = union(want[id], l.ports)
		}
	}
	if m.active == nil {
		m.active = map[string][]int{}
	}
	var stop []string
	for id := range m.active {
		if _, ok := want[id]; !ok {
			stop = append(stop, id)
			delete(m.active, id)
		}
	}
	for id, ports := range want {
		m.active[id] = ports
	}
	m.mu.Unlock()
	for id, ports := range want {
		if ports == nil {
			ports = []int{}
		}
		m.Send(id, protocol.TypeTrafficWatch, protocol.TrafficWatch{Seconds: protocol.TrafficWatchSeconds, Ports: ports})
	}
	for _, id := range stop {
		m.Send(id, protocol.TypeTrafficWatch, protocol.TrafficWatch{Seconds: 0, Ports: []int{}})
	}
}

func union(a, b []int) []int {
	out := slices.Clone(a)
	for _, p := range b {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	sort.Ints(out)
	if len(out) > protocol.MaxTrafficPorts {
		out = out[:protocol.MaxTrafficPorts]
	}
	return out
}

// Sample relays a live sample from a watched machine; others are dropped
// (an agent finishing an old watch). Samples with impossible numbers are dropped.
func (m *Manager) Sample(machineID string, s protocol.TrafficSample) bool {
	m.mu.Lock()
	_, watched := m.active[machineID]
	m.mu.Unlock()
	if !watched || !sane(s) {
		return false
	}
	if m.Bus != nil {
		m.Bus.Publish(protocol.TypeMachineTraffic, protocol.MachineTraffic{MachineID: machineID, Sample: s})
	}
	return true
}

func sane(s protocol.TrafficSample) bool {
	ok := func(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }
	opt := func(v *float64) bool { return v == nil || ok(*v) }
	if !ok(s.RxBytesPerSec) || !ok(s.TxBytesPerSec) || !ok(s.RxPacketsPerSec) || !ok(s.TxPacketsPerSec) ||
		!opt(s.AcceptsPerSec) || !opt(s.ListenDropsPerSec) || !opt(s.CPUPercent) || !opt(s.MemUsedPercent) || !opt(s.Load1) {
		return false
	}
	for _, i := range s.Interfaces {
		if !ok(i.RxBytesPerSec) || !ok(i.TxBytesPerSec) {
			return false
		}
	}
	for _, p := range s.Ports {
		if p.Established < 0 || !opt(p.NewPerSec) {
			return false
		}
	}
	return len(s.Interfaces) <= protocol.MaxInterfaces && len(s.Ports) <= protocol.MaxTrafficPorts
}

// Aggregator turns heartbeat counters into per-minute traffic: for each
// heartbeat, the bytes every interface moved since the machine's previous
// one (intervals with a counter reset, or longer than 5 minutes, are
// skipped) go to the minute the heartbeat fell in. Finished minutes are
// written once a minute; the current one is served from memory.
type Aggregator struct {
	Store store.Store
	Now   func() time.Time

	mu      sync.Mutex
	last    map[string]lastCounters
	pending map[minuteKey]*store.TrafficMinute
}

type lastCounters struct {
	net protocol.NetCounters
	at  time.Time
}

type minuteKey struct {
	machine string
	minute  int64
}

// MaxGap: a longer interval between heartbeats isn't counted (the machine
// was asleep or away; spreading its bytes over the gap would invent a rate).
const MaxGap = 5 * time.Minute

// Heartbeat records one heartbeat's counters (nil from older agents).
func (a *Aggregator) Heartbeat(machineID string, at time.Time, net *protocol.NetCounters) {
	if net == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.last == nil {
		a.last, a.pending = map[string]lastCounters{}, map[minuteKey]*store.TrafficMinute{}
	}
	prev, ok := a.last[machineID]
	if ok && !at.After(prev.at) {
		return // out of order (a late backfill): ignore
	}
	a.last[machineID] = lastCounters{net: *net, at: at}
	if !ok {
		return
	}
	dt := at.Sub(prev.at)
	if dt > MaxGap {
		return
	}
	rx, tx, okDelta := delta(prev.net, *net)
	if !okDelta {
		return
	}
	k := minuteKey{machineID, at.Truncate(time.Minute).Unix()}
	row := a.pending[k]
	if row == nil {
		row = &store.TrafficMinute{MachineID: machineID, Minute: time.Unix(k.minute, 0).UTC()}
		a.pending[k] = row
	}
	row.RxBytes += int64(rx)
	row.TxBytes += int64(tx)
	row.Secs += dt.Seconds()
}

// delta: bytes moved between two readings; false when a counter went back.
func delta(prev, cur protocol.NetCounters) (rx, tx uint64, ok bool) {
	for _, i := range cur.Interfaces {
		j := slices.IndexFunc(prev.Interfaces, func(p protocol.InterfaceCounters) bool { return p.Name == i.Name })
		if j < 0 {
			continue // a new interface: counted from the next heartbeat
		}
		p := prev.Interfaces[j]
		if i.RxBytes < p.RxBytes || i.TxBytes < p.TxBytes {
			return 0, 0, false
		}
		rx += i.RxBytes - p.RxBytes
		tx += i.TxBytes - p.TxBytes
	}
	return rx, tx, true
}

// Forget drops a removed machine's state.
func (a *Aggregator) Forget(machineID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.last, machineID)
	for k := range a.pending {
		if k.machine == machineID {
			delete(a.pending, k)
		}
	}
}

// Flush writes finished minutes (all of them when final).
func (a *Aggregator) Flush(ctx context.Context, final bool) error {
	cur := a.Now().Truncate(time.Minute).Unix()
	a.mu.Lock()
	var rows []store.TrafficMinute
	for k, r := range a.pending {
		if final || k.minute < cur {
			rows = append(rows, *r)
			delete(a.pending, k)
		}
	}
	a.mu.Unlock()
	return a.Store.AddTrafficMinutes(ctx, rows)
}

// Run flushes every 30 seconds, and everything when ctx ends.
func (a *Aggregator) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			// Shutdown: the store is still open until the server returns.
			a.Flush(context.Background(), true)
			return
		case <-t.C:
			a.Flush(ctx, false)
		}
	}
}

// History: per-minute throughput since a time, stored minutes plus the ones still in memory.
func (a *Aggregator) History(ctx context.Context, machineID string, since, now time.Time) ([]protocol.TrafficPoint, error) {
	rows, err := a.Store.ListTrafficMinutes(ctx, machineID, since, now)
	if err != nil {
		return nil, err
	}
	byMinute := map[int64]*store.TrafficMinute{}
	for i := range rows {
		byMinute[rows[i].Minute.Unix()] = &rows[i]
	}
	a.mu.Lock()
	for k, r := range a.pending {
		if k.machine != machineID || r.Minute.Before(since) {
			continue
		}
		if x := byMinute[k.minute]; x != nil {
			x.RxBytes += r.RxBytes
			x.TxBytes += r.TxBytes
			x.Secs += r.Secs
		} else {
			c := *r
			byMinute[k.minute] = &c
		}
	}
	a.mu.Unlock()
	keys := make([]int64, 0, len(byMinute))
	for k := range byMinute {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]protocol.TrafficPoint, 0, len(keys))
	for _, k := range keys {
		r := byMinute[k]
		if r.Secs <= 0 {
			continue
		}
		out = append(out, protocol.TrafficPoint{At: r.Minute, RxBytesPerSec: round(float64(r.RxBytes) / r.Secs), TxBytesPerSec: round(float64(r.TxBytes) / r.Secs)})
	}
	return out, nil
}

// LongHistory: ranges beyond a week come from the hourly rollup, averaged
// into steps (an hour up to 30 days, a day beyond).
func (a *Aggregator) LongHistory(ctx context.Context, machineID string, since, now time.Time) ([]protocol.TrafficPoint, error) {
	step := time.Hour
	if now.Sub(since) > 30*24*time.Hour {
		step = 24 * time.Hour
	}
	rows, err := a.Store.ListTrafficHours(ctx, machineID, since.Truncate(step), now)
	if err != nil {
		return nil, err
	}
	out := []protocol.TrafficPoint{}
	var cur time.Time
	var rx, tx int64
	var secs float64
	flush := func() {
		if !cur.IsZero() && secs > 0 {
			out = append(out, protocol.TrafficPoint{At: cur, RxBytesPerSec: round(float64(rx) / secs), TxBytesPerSec: round(float64(tx) / secs)})
		}
	}
	for _, r := range rows {
		b := r.Minute.Truncate(step)
		if !b.Equal(cur) {
			flush()
			cur, rx, tx, secs = b, 0, 0, 0
		}
		rx += r.RxBytes
		tx += r.TxBytes
		secs += r.Secs
	}
	flush()
	return out, nil
}

func round(v float64) float64 { return math.Round(v*10) / 10 }
