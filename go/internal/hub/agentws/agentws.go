// Package agentws serves GET /agent/v1/connect: the persistent agent WebSocket.
package agentws

import (
	"context"
	"encoding/json"
	"errors"
	"hash/fnv"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/yotelohago/paddock/go/internal/clock"
	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/commands"
	"github.com/yotelohago/paddock/go/internal/hub/events"
	"github.com/yotelohago/paddock/go/internal/hub/status"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/hub/svcstate"
	"github.com/yotelohago/paddock/go/internal/hub/views"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

const (
	pingInterval    = 30 * time.Second
	maxMessageBytes = 4 << 20 // inventory can be large
	dedupeWindow    = 512
	// maxBackfillRecords: records taken from one backfill message (agents
	// send 500); the rest come again in the next one.
	maxBackfillRecords = 1000
	// futureSlack: a sample dated (after the clock offset) further ahead of
	// the hub's clock is no measurement: it would outlive every retention.
	futureSlack = 5 * time.Minute
	// Samples one session may store (heartbeats, power events, backfilled
	// records): a burst, then a steady rate. Real agents stay far below
	// (one heartbeat a second at most); an agent above it is slowed down,
	// its messages wait, rather than cut off.
	defaultSampleBurst = 10000
	defaultSampleRate  = 50 // a second
)

type Handler struct {
	procs procWaiters // process list requests in flight (SPEC §29)
	// containers: container requests in flight.
	containers containerWaiters

	Store store.Store
	Clock clock.Clock
	// SampleBurst, SampleRate: a session's sample budget (0: the defaults).
	SampleBurst, SampleRate float64
	Engine                  *status.Engine
	Bus                     *events.Bus
	Views                   views.Loader
	// Commands relays command messages; HubID and admin keys go into welcome.
	Commands *commands.Service
	// Dups flags machines whose identity is used by two agents at once.
	Dups *Duplicates
	// Services holds the watched services' states from heartbeats (optional).
	Services *svcstate.Tracker
	// OnTraffic receives live traffic samples (SPEC §22; optional). They're
	// relayed, never stored, and don't count as "seen" (no write per second).
	OnTraffic func(machineID string, s protocol.TrafficSample)
	// OnCounters receives each new heartbeat's interface counters, live or
	// backfilled, in order (traffic history; optional).
	OnCounters func(machineID string, at time.Time, net *protocol.NetCounters)
	// OnMetrics receives each new heartbeat (live or backfilled) for the
	// CPU/memory/disk history (SPEC §29).
	OnMetrics func(ctx context.Context, machineID string, at time.Time, hb protocol.Heartbeat)
	// PublicIP reports the hub setting publicIPLookup, sent to agents in watch (optional: off).
	PublicIP func() bool
	// HubAddresses returns every address on which the hub presents its own
	// key, sent in welcome (SPEC §4.3; nil: none sent, as older hubs).
	HubAddresses func() []protocol.HubAddress

	mu       sync.Mutex
	sessions map[string]*session // machineID -> current session
	// conn orders one machine's session swaps with their connectedAt /
	// disconnectedAt writes (striped by machine id), so the database work
	// and closing a replaced socket never hold mu.
	conn   [64]sync.Mutex
	active sync.WaitGroup // running connection handlers
}

// Wait blocks until every agent connection handler has finished (used on shutdown,
// after the request contexts are cancelled, before the store is closed).
func (h *Handler) Wait(timeout time.Duration) {
	done := make(chan struct{})
	go func() { h.active.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(timeout):
		slog.Warn("agent handlers still running at shutdown")
	}
}

type session struct {
	machineID string
	remote    string
	lastMsg   atomic.Int64 // unix nanos of the last message received
	conn      *websocket.Conn
	writeMu   sync.Mutex
	hello     bool
	skew      time.Duration // hub time - agent time, measured at hello
	seen      map[string]struct{}
	seenOrder []string
	// The sample budget (read loop only).
	budget   float64
	budgetAt time.Time
}

// Send writes a message to the agent (used by commands in M3).
func (s *session) Send(ctx context.Context, typ string, payload any) error {
	env, err := protocol.NewEnvelope(typ, time.Now(), payload)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(env)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.conn.Write(ctx, websocket.MessageText, b)
}

// Send delivers a message to a machine's open session; false if not connected.
func (h *Handler) Send(machineID, typ string, payload any) bool {
	h.mu.Lock()
	s := h.sessions[machineID]
	h.mu.Unlock()
	if s == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.Send(ctx, typ, payload); err != nil {
		slog.Warn("send to agent", "machine", machineID, "type", typ, "err", err)
		return false
	}
	return true
}

// Broadcast sends a message to every connected agent; it returns how many got it.
func (h *Handler) Broadcast(typ string, payload any) int {
	h.mu.Lock()
	ids := make([]string, 0, len(h.sessions))
	for id := range h.sessions {
		ids = append(ids, id)
	}
	h.mu.Unlock()
	n := 0
	for _, id := range ids {
		if h.Send(id, typ, payload) {
			n++
		}
	}
	return n
}

// take spends n of the session's sample budget, waiting (this agent's
// messages only) when it is used up.
func (h *Handler) take(ctx context.Context, s *session, n int) error {
	burst, rate := h.SampleBurst, h.SampleRate
	if burst <= 0 {
		burst = defaultSampleBurst
	}
	if rate <= 0 {
		rate = defaultSampleRate
	}
	now := h.Clock.Now()
	if s.budgetAt.IsZero() {
		s.budget, s.budgetAt = burst, now
	}
	if d := now.Sub(s.budgetAt); d > 0 {
		s.budget, s.budgetAt = min(burst, s.budget+d.Seconds()*rate), now
	}
	s.budget -= float64(n)
	if s.budget >= 0 {
		return nil
	}
	wait := time.Duration(-s.budget / rate * float64(time.Second))
	slog.Warn("agent sends more samples than any agent should: slowing it down", "machine", s.machineID, "wait", wait.Round(time.Millisecond))
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
	}
	s.budget, s.budgetAt = 0, h.Clock.Now()
	return nil
}

// connLock is the machine's stripe of h.conn.
func (h *Handler) connLock(machineID string) *sync.Mutex {
	f := fnv.New32a()
	f.Write([]byte(machineID))
	return &h.conn[f.Sum32()%uint32(len(h.conn))]
}

// Connected reports whether a machine has an open session.
func (h *Handler) Connected(machineID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.sessions[machineID]
	return ok
}

// Disconnect closes a machine's session (e.g. on DELETE /machines/{id}).
func (h *Handler) Disconnect(machineID string) {
	h.mu.Lock()
	s := h.sessions[machineID]
	h.mu.Unlock()
	if s != nil {
		s.conn.Close(websocket.StatusPolicyViolation, "revoked")
	}
}

// Authenticate returns the machine id for a valid agent token.
func (h *Handler) Authenticate(r *http.Request) (string, bool) { return h.authenticate(r) }

func (h *Handler) authenticate(r *http.Request) (string, bool) {
	id, secret, ok := auth.ParseToken(auth.PrefixAgent, auth.BearerToken(r))
	if !ok {
		return "", false
	}
	tok, err := h.Store.GetAgentToken(r.Context(), id)
	if err != nil || tok.RevokedAt != nil || !auth.Verify(tok.TokenRecord, secret) {
		return "", false
	}
	return tok.MachineID, true
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.active.Add(1)
	defer h.active.Done()
	machineID, ok := h.authenticate(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		slog.Warn("agent ws accept", "machine", machineID, "err", err)
		return
	}
	conn.SetReadLimit(maxMessageBytes)
	s := &session{machineID: machineID, remote: r.RemoteAddr, conn: conn, seen: map[string]struct{}{}}
	s.lastMsg.Store(h.Clock.Now().UnixNano())

	ctx := r.Context()

	// Session registration and the connectedAt/disconnectedAt writes happen under
	// the machine's conn lock, so a reconnect racing with the old socket's cleanup
	// (e.g. on wake) can never leave disconnectedAt >= connectedAt for a live
	// session. h.mu is held only to swap the map entry: a stuck socket (its
	// close handshake waits up to 5 s) or a slow write never stalls the others.
	ml := h.connLock(machineID)
	ml.Lock()
	h.mu.Lock()
	if h.sessions == nil {
		h.sessions = map[string]*session{}
	}
	old := h.sessions[machineID]
	h.sessions[machineID] = s
	h.mu.Unlock()
	flagged := false
	if old != nil {
		now := h.Clock.Now()
		if h.Dups != nil && now.Sub(time.Unix(0, old.lastMsg.Load())) < dupAliveWithin {
			flagged = h.Dups.Replaced(machineID, old.remote, r.RemoteAddr, now)
		}
		go old.conn.Close(websocket.StatusGoingAway, protocol.CloseReasonReplaced)
	}
	_, err = h.Store.UpdateMachine(ctx, machineID, func(m *store.Machine) error {
		now := h.Clock.Now()
		// Times are stored with millisecond precision: keep connectedAt strictly
		// after the previous disconnect so Machine.Connected() is unambiguous.
		if m.DisconnectedAt != nil && !now.Truncate(time.Millisecond).After(*m.DisconnectedAt) {
			now = m.DisconnectedAt.Add(time.Millisecond)
		}
		m.ConnectedAt, m.LastSeenAt = &now, &now
		return nil
	})
	if err != nil {
		h.mu.Lock()
		if h.sessions[machineID] == s {
			delete(h.sessions, machineID)
		}
		h.mu.Unlock()
	}
	ml.Unlock()
	if err != nil {
		slog.Error("agent connect", "machine", machineID, "err", err)
		conn.Close(websocket.StatusInternalError, "")
		return
	}
	slog.Info("agent connected", "machine", machineID, "remote", r.RemoteAddr)
	if flagged {
		h.reportDuplicate(ctx, machineID)
	}
	h.Engine.Recompute(ctx, machineID)

	// Ping every 30 s: load balancers drop idle connections (an AWS ALB after
	// 60 s by default), and agents may heartbeat as rarely as every 5 minutes.
	pingCtx, stopPing := context.WithCancel(ctx)
	defer stopPing()
	go func() {
		t := time.NewTicker(pingInterval)
		defer t.Stop()
		for {
			select {
			case <-pingCtx.Done():
				return
			case <-t.C:
				pctx, cancel := context.WithTimeout(pingCtx, 10*time.Second)
				_ = conn.Ping(pctx) // a dead connection ends readLoop on its own
				cancel()
			}
		}
	}()

	err = h.readLoop(ctx, s)

	// If the hub itself is shutting down (request context cancelled), the machine did
	// nothing wrong: record the disconnect time but no status transition. The next hub
	// start records the gap as "unknown" (hubOffline).
	hubStopping := ctx.Err() != nil
	bg := context.WithoutCancel(ctx)

	// Only the current session may mark the machine disconnected.
	ml.Lock()
	h.mu.Lock()
	current := h.sessions[machineID] == s
	if current {
		delete(h.sessions, machineID)
	}
	h.mu.Unlock()
	if current {
		now := h.Clock.Now()
		if _, err := h.Store.UpdateMachine(bg, machineID, func(m *store.Machine) error {
			m.DisconnectedAt = &now
			return nil
		}); err != nil && !errors.Is(err, store.ErrNotFound) {
			slog.Error("agent disconnect", "machine", machineID, "err", err)
		}
	}
	ml.Unlock()
	if current && !hubStopping {
		// Re-evaluate once the reconnect grace period has passed (the sweeper would too).
		grace := h.Engine.CurrentConfig().DisconnectGrace
		time.AfterFunc(grace+100*time.Millisecond, func() { h.Engine.Recompute(bg, machineID) })
	}
	slog.Info("agent disconnected", "machine", machineID, "reason", err)
	conn.CloseNow()
}

func (h *Handler) readLoop(ctx context.Context, s *session) error {
	timeout := h.Engine.CurrentConfig().OfflineAfter
	for {
		rctx, cancel := context.WithTimeout(ctx, timeout)
		typ, data, err := s.conn.Read(rctx)
		cancel()
		if err != nil {
			return err
		}
		s.lastMsg.Store(h.Clock.Now().UnixNano())
		if typ != websocket.MessageText {
			continue
		}
		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil || env.V != protocol.Version {
			slog.Warn("agent sent bad envelope", "machine", s.machineID, "err", err)
			continue
		}
		if s.duplicate(env.ID) {
			continue
		}
		if err := h.handle(ctx, s, env); err != nil {
			slog.Warn("agent message", "machine", s.machineID, "type", env.Type, "err", err)
		}
	}
}

func (s *session) duplicate(id string) bool {
	if _, ok := s.seen[id]; ok {
		return true
	}
	s.seen[id] = struct{}{}
	s.seenOrder = append(s.seenOrder, id)
	if len(s.seenOrder) > dedupeWindow {
		delete(s.seen, s.seenOrder[0])
		s.seenOrder = s.seenOrder[1:]
	}
	return false
}

func (h *Handler) handle(ctx context.Context, s *session, env protocol.Envelope) error {
	now := h.Clock.Now()
	id := s.machineID
	touch := func(fn func(m *store.Machine)) (store.Machine, error) {
		return h.Store.UpdateMachine(ctx, id, func(m *store.Machine) error {
			m.LastSeenAt = &now
			if fn != nil {
				fn(m)
			}
			return nil
		})
	}

	switch env.Type {
	case protocol.TypeHello:
		var p protocol.Hello
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return err
		}
		s.skew = now.Sub(env.TS)
		var ackSeq int64
		m, err := touch(func(m *store.Machine) {
			m.Hostname = p.Hostname
			m.OSVersion, m.OSBuild, m.AgentVersion = &p.OSVersion, &p.OSBuild, &p.AgentVersion
			if p.OS != "" {
				m.OS = &p.OS
			}
			bt := p.BootTime.UTC()
			m.LastBootAt = &bt
			// A new epoch means the agent's local state was reset: its seq restarted.
			if m.SeqEpoch == nil || *m.SeqEpoch != p.Epoch || p.LastSeq < m.LastSeq {
				m.SeqEpoch, m.LastSeq = &p.Epoch, 0
			}
			ackSeq = m.LastSeq
		})
		if err != nil {
			return err
		}
		s.hello = true
		h.publishMachine(ctx, m)
		_, keySet, err := h.Store.CurrentKeySet(ctx)
		if err != nil {
			return err
		}
		var addrs []protocol.HubAddress
		if h.HubAddresses != nil {
			addrs = h.HubAddresses()
		}
		if err := s.Send(ctx, protocol.TypeWelcome, protocol.Welcome{AckSeq: ackSeq, ServerTime: now,
			HubID: h.Commands.HubID, AdminKeys: h.Commands.ApprovedKeys(ctx), KeySet: keySet, HubAddresses: addrs}); err != nil {
			return err
		}
		// A change pushed while this welcome was on its way may have reached
		// the agent before it (and been dropped): send the list again.
		if h.HubAddresses != nil {
			if cur := h.HubAddresses(); !protocol.SameHubAddresses(addrs, cur) {
				if err := s.Send(ctx, protocol.TypeHubAddresses, protocol.HubAddresses{Addresses: cur}); err != nil {
					return err
				}
			}
		}
		go h.Commands.DeliverQueued(context.WithoutCancel(ctx), id)
		h.SendWatch(ctx, id)
		h.SendSecrets(ctx, id)
		return nil

	case protocol.TypeHeartbeat:
		var p protocol.Heartbeat
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return err
		}
		if err := h.take(ctx, s, 1); err != nil {
			return err
		}
		stale := false
		m, err := touch(func(m *store.Machine) {
			if p.Seq <= m.LastSeq {
				stale = true // duplicate or out of order
				return
			}
			m.LastSeq = p.Seq
			m.LastHeartbeatAt = &now
			m.ConsoleUser = p.ConsoleUser
			m.IdleSeconds, m.UptimeSec, m.Load1, m.DiskFreeBytes = &p.IdleSeconds, &p.UptimeSec, &p.Load1, &p.DiskFreeBytes
			m.MemoryPressure = &p.MemoryPressure
			if p.ConsoleUser != nil {
				act := now.Add(-time.Duration(p.IdleSeconds) * time.Second)
				m.LastUserActivityAt = &act
			}
			// Derive boot time from uptime; ignore jitter under a minute.
			boot := now.Add(-time.Duration(p.UptimeSec) * time.Second).Truncate(time.Second)
			if m.LastBootAt == nil || absDur(m.LastBootAt.Sub(boot)) > time.Minute {
				m.LastBootAt = &boot
			}
		})
		if err != nil {
			return err
		}
		if err := s.Send(ctx, protocol.TypeAck, protocol.Ack{AckSeq: m.LastSeq}); err != nil {
			return err
		}
		if stale {
			return nil
		}
		// Re-measure the clock offset on every live heartbeat (the envelope is
		// stamped when sent): a VM's clock drifts or steps after a resume, and
		// a skew measured only at hello goes stale. Jitter under a second is
		// ignored so intervals between samples stay exact.
		if d := now.Sub(env.TS); absDur(d-s.skew) > time.Second {
			s.skew = d
		}
		if h.Services != nil {
			h.Services.Update(id, p)
		}
		at := p.SampledAt.Add(s.skew).UTC()
		if at.After(now.Add(futureSlack)) {
			at = now
		}
		if h.OnCounters != nil {
			h.OnCounters(id, at, p.Net)
		}
		if h.OnMetrics != nil {
			h.OnMetrics(ctx, id, at, p)
		}
		h.Engine.Recompute(ctx, id)
		if m, err = h.Store.GetMachine(ctx, id); err == nil {
			h.publishMachine(ctx, m)
		}
		return err

	case protocol.TypePower:
		var p protocol.Power
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return err
		}
		if err := h.take(ctx, s, 1); err != nil {
			return err
		}
		stale := false
		m, err := touch(func(m *store.Machine) {
			if p.Seq <= m.LastSeq {
				stale = true
				return
			}
			m.LastSeq = p.Seq
			m.LastPowerEvent, m.LastPowerEventAt = &p.Event, &now
		})
		if err != nil {
			return err
		}
		if err := s.Send(ctx, protocol.TypeAck, protocol.Ack{AckSeq: m.LastSeq}); err != nil {
			return err
		}
		if stale {
			return nil
		}
		return h.Engine.Recompute(ctx, id)

	case protocol.TypeBackfill:
		var p protocol.Backfill
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return err
		}
		if p.Dropped > 0 {
			slog.Warn("agent buffer overflowed while disconnected", "machine", id, "dropped", p.Dropped)
		}
		if len(p.Records) > maxBackfillRecords {
			p.Records = p.Records[:maxBackfillRecords] // acked up to what was kept: the rest comes again
		}
		if err := h.take(ctx, s, len(p.Records)); err != nil {
			return err
		}
		var samples []store.Sample
		var maxSeq int64
		for _, r := range p.Records {
			var hdr struct {
				Seq       int64     `json:"seq"`
				SampledAt time.Time `json:"sampledAt"`
			}
			if (r.Type != protocol.TypeHeartbeat && r.Type != protocol.TypePower) || json.Unmarshal(r.Payload, &hdr) != nil || hdr.Seq <= 0 {
				continue
			}
			maxSeq = max(maxSeq, hdr.Seq)
			at := hdr.SampledAt.Add(s.skew).UTC()
			if at.After(now.Add(futureSlack)) {
				continue // acked, not kept
			}
			samples = append(samples, store.Sample{MachineID: id, Seq: hdr.Seq, Type: r.Type, SampledAt: at, Data: r.Payload})
		}
		// Store first (idempotent), then advance LastSeq, so a failure can't lose records.
		cur, err := h.Store.GetMachine(ctx, id)
		if err != nil {
			return err
		}
		kept := samples[:0]
		for _, x := range samples {
			if x.Seq > cur.LastSeq {
				kept = append(kept, x)
			}
		}
		samples = kept
		if err := h.Store.InsertSamples(ctx, samples); err != nil {
			return err
		}
		if h.OnMetrics != nil {
			for _, x := range samples {
				var hb protocol.Heartbeat
				if x.Type == protocol.TypeHeartbeat && json.Unmarshal(x.Data, &hb) == nil {
					h.OnMetrics(ctx, id, x.SampledAt, hb)
				}
			}
		}
		if h.OnCounters != nil {
			for _, x := range samples {
				var c struct {
					Net *protocol.NetCounters `json:"net"`
				}
				if x.Type == protocol.TypeHeartbeat && json.Unmarshal(x.Data, &c) == nil {
					h.OnCounters(id, x.SampledAt, c.Net)
				}
			}
		}
		m, err := touch(func(m *store.Machine) { m.LastSeq = max(m.LastSeq, maxSeq) })
		if err != nil {
			return err
		}
		if err := s.Send(ctx, protocol.TypeAck, protocol.Ack{AckSeq: m.LastSeq}); err != nil {
			return err
		}
		return h.Engine.Backfill(ctx, id, samples)

	case protocol.TypeInventory:
		var p protocol.Inventory
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return err
		}
		// Re-marshal the typed value so stored JSON only contains known fields.
		data, _ := json.Marshal(p)
		if err := h.Store.SetInventory(ctx, id, p.CollectedAt, data); err != nil {
			return err
		}
		m, err := touch(func(m *store.Machine) { m.LastInventoryAt = &now })
		if err != nil {
			return err
		}
		h.Bus.Publish(protocol.TypeMachineInventory, protocol.MachineInventoryEvent{MachineID: id, CollectedAt: p.CollectedAt})
		h.publishMachine(ctx, m)
		return nil

	case protocol.TypeCommandAccepted:
		var p protocol.CommandAccepted
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return err
		}
		h.Commands.Accepted(ctx, id, p)
		_, err := touch(nil)
		return err

	case protocol.TypeCommandRejected:
		var p protocol.CommandRejected
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return err
		}
		h.Commands.Rejected(ctx, id, p)
		_, err := touch(nil)
		return err

	case protocol.TypeCommandOutput:
		var p protocol.CommandOutput
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return err
		}
		h.Commands.Output(ctx, id, p)
		return nil // output can be chatty; lastSeen is touched by heartbeats

	case protocol.TypeCommandResult:
		var p protocol.CommandResult
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return err
		}
		h.Commands.Result(ctx, id, p)
		_, err := touch(nil)
		return err

	case protocol.TypeProcessList:
		var p protocol.ProcessList
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return err
		}
		h.deliverProcesses(id, p)
		return nil

	case protocol.TypeContainerResponse:
		var p protocol.ContainerResponse
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return err
		}
		h.deliverContainers(id, p)
		return nil

	case protocol.TypeTrafficSample:
		var p protocol.TrafficSample
		if err := json.Unmarshal(env.Payload, &p); err != nil {
			return err
		}
		// On the hub's clock, like heartbeats: an agent whose clock is off
		// (a VM resumed from suspend) would otherwise plot outside the live window.
		p.SampledAt = p.SampledAt.Add(s.skew).UTC()
		if h.OnTraffic != nil {
			h.OnTraffic(id, p)
		}
		return nil

	default:
		_, err := touch(nil)
		slog.Debug("agent sent unknown type", "machine", id, "type", env.Type)
		return err
	}
}

// SendWatch tells a connected agent which services to watch (its machine's
// service rules). Agents that predate service monitoring ignore it.
func (h *Handler) SendWatch(ctx context.Context, machineID string) {
	w, err := svcstate.WatchList(ctx, h.Store, machineID)
	if err != nil {
		slog.Error("service watch list", "machine", machineID, "err", err)
		return
	}
	// Opt-in public IP and location (hub setting publicIPLookup).
	w.PublicIP = h.PublicIP != nil && h.PublicIP()
	// Sent even when empty, so an agent whose last rule was deleted stops reporting.
	h.Send(machineID, protocol.TypeWatch, w)
}

// SendSecrets sends a connected agent every machine secret held for it
// (SPEC §26), in messages of at most ~2 MB (agents read up to 4 MB).
// Agents that predate machine secrets ignore the message.
func (h *Handler) SendSecrets(ctx context.Context, machineID string) {
	rows, err := h.Store.ListMachineSecrets(ctx, machineID)
	if err != nil {
		slog.Error("machine secrets", "machine", machineID, "err", err)
		return
	}
	var batch []protocol.SecretDelivery
	size := 0
	flush := func() {
		if len(batch) > 0 {
			h.Send(machineID, protocol.TypeSecrets, protocol.Secrets{Deliveries: batch})
		}
		batch, size = nil, 0
	}
	for _, m := range rows {
		n := len(m.Bundle.Payload) + len(m.Ciphertext) + 512
		if size+n > 2<<20 {
			flush()
		}
		batch = append(batch, protocol.SecretDelivery{Bundle: m.Bundle, Ciphertext: m.Ciphertext})
		size += n
	}
	flush()
}

func (h *Handler) publishMachine(ctx context.Context, m store.Machine) {
	v, err := h.Views.Machine(ctx, m)
	if err != nil {
		slog.Error("machine view", "machine", m.ID, "err", err)
		return
	}
	h.Bus.Publish(protocol.TypeMachineHeartbeat, protocol.MachineHeartbeatEvent{Machine: v})
}

// reportDuplicate logs, audits and publishes a machine whose identity two agents share.
func (h *Handler) reportDuplicate(ctx context.Context, machineID string) {
	remotes := h.Dups.Remotes(machineID)
	slog.Warn("two agents are using the same machine identity and keep replacing each other's connection; stop one of them (a cloned VM or an old agent service)",
		"machine", machineID, "from", remotes)
	summary := "two agents are using this machine's identity (connections from " + strings.Join(remotes, ", ") + ")"
	h.Store.AddAudit(ctx, store.Audit{At: h.Clock.Now(), Actor: "hub", Action: "machine.duplicateAgent", Targets: []string{machineID}, Summary: &summary})
	if m, err := h.Store.GetMachine(ctx, machineID); err == nil {
		h.publishMachine(ctx, m)
	}
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}
