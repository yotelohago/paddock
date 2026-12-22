// Package live runs live mode on the hub: while at least one app shows a
// machine's detail, its agent sends heartbeats every few seconds instead of
// the configured interval. Apps hold per-admin leases (renewed every
// protocol.LiveRenewSeconds, lapsing after protocol.LiveWatchSeconds); the
// hub renews the agents every RenewEvery and tells them to stop when the
// last lease for them ends. It is the traffic watch's pattern (SPEC §22)
// applied to heartbeats.
//
// Fast heartbeats need nothing special downstream: history averages them
// into the same minute, status only gets fresher, and alarms are evaluated
// on their own schedule.
package live

import (
	"context"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// RenewEvery: how often the hub renews live mode with the agents (it lasts
// protocol.LiveWatchSeconds on the agent).
const RenewEvery = 10 * time.Second

type Manager struct {
	Send      func(machineID, typ string, payload any) bool
	Connected func(machineID string) bool
	Now       func() time.Time

	mu     sync.Mutex
	leases map[string]lease // admin → what it watches
	active map[string]int   // machine → interval the agent was last told
}

type lease struct {
	machines []string
	interval int
	until    time.Time
}

// Watch replaces what one admin watches live (empty: stop) for
// protocol.LiveWatchSeconds. unknown says why a machine can't (""
// when it can, if connected). The request must be valid.
func (m *Manager) Watch(admin string, req protocol.LiveWatchRequest, unknown func(id string) string) protocol.LiveWatchResponse {
	interval := req.Interval()
	resp := protocol.LiveWatchResponse{Watching: []string{}, Unavailable: map[string]string{},
		Seconds: protocol.LiveWatchSeconds, IntervalSec: interval}
	// Offline machines stay in the lease: one that connects while it lasts goes live.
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
		m.leases[admin] = lease{machines: keep, interval: interval, until: m.Now().Add(protocol.LiveWatchSeconds * time.Second)}
	}
	m.mu.Unlock()
	m.sync()
	return resp
}

// Run renews live mode with the agents and stops it where nobody watches any more.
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

// Watching: the interval a machine is live at, 0 when it isn't.
func (m *Manager) Watching(machineID string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active[machineID]
}

// sync tells every watched machine (again) to stay live at the shortest
// interval any viewer asked for, and the rest to stop.
func (m *Manager) sync() {
	now := m.Now()
	m.mu.Lock()
	want := map[string]int{}
	for admin, l := range m.leases {
		if !now.Before(l.until) {
			delete(m.leases, admin)
			continue
		}
		for _, id := range l.machines {
			if cur, ok := want[id]; !ok || l.interval < cur {
				want[id] = l.interval
			}
		}
	}
	if m.active == nil {
		m.active = map[string]int{}
	}
	var stop []string
	for id := range m.active {
		if _, ok := want[id]; !ok {
			stop = append(stop, id)
			delete(m.active, id)
		}
	}
	for id, iv := range want {
		m.active[id] = iv
	}
	m.mu.Unlock()
	for id, iv := range want {
		if m.Connected(id) {
			m.Send(id, protocol.TypeLiveHeartbeat, protocol.LiveHeartbeat{Seconds: protocol.LiveWatchSeconds, IntervalSec: iv})
		}
	}
	for _, id := range stop {
		m.Send(id, protocol.TypeLiveHeartbeat, protocol.LiveHeartbeat{Seconds: 0, IntervalSec: protocol.DefaultLiveIntervalSec})
	}
}
