package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/tlspin"
)

const (
	backfillBatch = 500
	ackTimeout    = 30 * time.Second
)

var (
	errUnauthorized = errors.New("hub rejected the agent token (re-enroll this machine)")
	errWoke         = errors.New("system woke; reconnecting")
)

type session struct {
	conn    *websocket.Conn
	writeMu sync.Mutex
	acks    chan int64
	welcome chan protocol.Welcome
	// hubOK: this session's welcome came from the pinned hub id, so its
	// hubAddresses messages are taken (read loop only).
	hubOK bool
}

func (s *session) send(ctx context.Context, typ string, payload any) error {
	env, err := protocol.NewEnvelope(typ, time.Now(), payload)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(env)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	wctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return s.conn.Write(wctx, websocket.MessageText, b)
}

// connectLoop reconnects forever with exponential backoff + jitter (1 s → reconnectMaxSec, default 60 s).
// The capped retry is the "half-open probe"; the agent never gives up (SPEC §4.3).
func (a *Agent) connectLoop(ctx context.Context) {
	base := a.retryBase
	if base <= 0 {
		base = time.Second
	}
	backoff := base
	for ctx.Err() == nil {
		start := time.Now()
		at := a.addrs.current().URL
		reached, err := a.runSession(ctx, at)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = base // the session was healthy; start over
		}
		if errors.Is(err, errWoke) {
			backoff = base
			continue
		}
		if err != nil && !reached {
			// The hub didn't answer at that address (nothing there, or a
			// server without the pinned key): the next attempt tries the
			// hub's next one. Anything the hub said (401) stays here.
			a.addrs.unreachable(at)
		}
		wait := backoff/2 + time.Duration(rand.Int64N(int64(backoff/2)+1))
		if replacedByOther(err) {
			// Another agent with this identity took over the connection: a cloned
			// VM or an old agent service still running. Back off so the two don't
			// fight every second; the hub flags the machine for the admin.
			wait = max(wait, replacedBackoff+time.Duration(rand.Int64N(int64(replacedBackoff))))
			a.Log.Warn("another agent with this machine's identity connected to the hub; if this keeps happening, stop the other one (a cloned VM or an old agent service)",
				"retryIn", wait.Round(time.Second).String())
		} else {
			a.Log.Warn("hub connection ended", "err", err, "retryIn", wait.Round(time.Millisecond).String())
		}
		select {
		case <-ctx.Done():
			return
		case <-a.wake: // woke from sleep: retry immediately
			backoff = base
		case <-time.After(wait):
			backoff = min(backoff*2, a.Config.ReconnectMax())
		}
	}
}

const replacedBackoff = 30 * time.Second

func replacedByOther(err error) bool {
	var ce websocket.CloseError
	return errors.As(err, &ce) && ce.Code == websocket.StatusGoingAway && ce.Reason == protocol.CloseReasonReplaced
}

func wsURL(hub string) string {
	u := strings.TrimRight(hub, "/") + "/agent/v1/connect"
	if rest, ok := strings.CutPrefix(u, "https://"); ok {
		return "wss://" + rest
	}
	return "ws://" + strings.TrimPrefix(u, "http://")
}

// runSession connects to the hub at hubURL and serves the session until it
// ends. reached reports whether the hub answered there: an attempt that never
// got as far as a TLS handshake, or whose server presented a key that isn't
// the pinned one (not the hub: a reused DHCP address, another hub on the old
// name), moves on to the hub's next address, where the same pin check
// applies. Anything the hub itself said (401, a closed session) stays here.
func (a *Agent) runSession(ctx context.Context, hubURL string) (reached bool, err error) {
	// Pinned hub key, or (hubCA) the hub's certificate authority. The same
	// check on every address: the pin is the identity, not the name.
	client, err := tlspin.Client(a.Config.HubCertFingerprint, a.Config.HubCA, 0)
	if err != nil {
		return false, err
	}
	a.Config.UseProxy(client)
	if a.dial != nil { // tests: a fake network, no proxy
		tr := client.Transport.(*http.Transport)
		tr.DialContext, tr.Proxy = a.dial, nil
	}
	var answered atomic.Bool
	trace := &httptrace.ClientTrace{
		TLSHandshakeStart: func() { answered.Store(true) },
		GotConn:           func(httptrace.GotConnInfo) { answered.Store(true) }, // http:// (this machine only)
	}
	dctx, cancel := context.WithTimeout(httptrace.WithClientTrace(ctx, trace), 15*time.Second)
	conn, resp, err := websocket.Dial(dctx, wsURL(hubURL), &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": {"Bearer " + a.Creds.AgentToken}},
		HTTPClient: client,
	})
	cancel()
	if resp != nil {
		answered.Store(true)
	}
	if resp != nil && resp.StatusCode == http.StatusUnauthorized {
		return true, errUnauthorized
	}
	if resp != nil && resp.StatusCode == http.StatusBadRequest && strings.HasPrefix(hubURL, "http://") {
		return true, errors.New("the hub rejected plain HTTP: it now uses HTTPS. Re-enroll with --hub https://… --hub-fingerprint (paddock hub fingerprint --raw)")
	}
	if err != nil {
		if errors.Is(err, tlspin.ErrPinMismatch) {
			// Not the hub, and it got nothing: the handshake failed before
			// any request. Never accepted, on any address.
			return false, err
		}
		return answered.Load(), err
	}
	return true, a.serveSession(ctx, conn, hubURL)
}

// serveSession runs an open connection: hello, welcome, then the session.
func (a *Agent) serveSession(ctx context.Context, conn *websocket.Conn, hubURL string) error {
	conn.SetReadLimit(4 << 20)
	s := &session{conn: conn, acks: make(chan int64, 64), welcome: make(chan protocol.Welcome, 1)}
	sctx, cancelSession := context.WithCancel(ctx)
	defer func() {
		cancelSession()
		conn.CloseNow()
		a.mu.Lock()
		a.session = nil
		a.mu.Unlock()
	}()
	readErr := make(chan error, 1)
	go func() { readErr <- a.readLoop(sctx, s) }()

	info, _ := a.Platform.Info(sctx)
	if err := s.send(sctx, protocol.TypeHello, protocol.Hello{
		AgentVersion: Version, Hostname: info.Hostname, OS: info.OS, OSVersion: info.OSVersion, OSBuild: info.OSBuild,
		BootTime: info.BootTime, LastSeq: a.Buffer.LastSeq(), Epoch: a.Buffer.Epoch(),
	}); err != nil {
		return err
	}
	var w protocol.Welcome
	select {
	case w = <-s.welcome:
	case err := <-readErr:
		return fmt.Errorf("before welcome: %w", err)
	case <-time.After(15 * time.Second):
		return errors.New("hub did not send welcome")
	}
	a.Buffer.Ack(w.AckSeq)
	a.applyWelcomeTrust(w)
	if w.KeySet != nil {
		a.applyKeySet(*w.KeySet)
	}
	a.addrs.connected(hubURL)
	a.mu.Lock()
	a.sentUpTo, a.session = w.AckSeq, s
	a.mu.Unlock()
	if err := a.flushOutbox(sctx, s); err != nil {
		return err
	}
	a.Log.Info("connected to hub", "address", hubURL, "ackSeq", w.AckSeq, "pending", func() int { n, _ := a.Buffer.Stats(); return n }())

	go a.inventoryLoop(sctx, s)
	senderErr := make(chan error, 1)
	go func() { senderErr <- a.sendLoop(sctx, s) }()
	select {
	case err := <-readErr:
		return err
	case err := <-senderErr:
		return err
	case <-a.wake:
		return errWoke
	}
}

// applyWatch takes the hub's (unsigned) watch list. The heartbeat that
// reports it comes from the one sampling loop, asked once however many
// watches arrive: a hub sending them in a loop can't pile up heartbeats.
func (a *Agent) applyWatch(w protocol.Watch) {
	a.services.set(w.Services)
	a.services.setChecks(w.Files, w.Ports)
	if a.publicIP.set(w.PublicIP) {
		signal(a.invReq) // add or drop the public IP now
	}
	signal(a.hbNow) // report the new list now, not at the next tick
}

// workers runs at most cap(slots) answers of one kind at a time; a request
// that arrives while they're all busy is dropped (the app asks again).
// Process lists and container overviews are asked for unsigned, so a hub
// can't make the agent run any number of them at once.
type workers struct{ slots chan struct{} }

func newWorkers(n int) workers { return workers{slots: make(chan struct{}, n)} }

func (w workers) try(f func()) bool {
	select {
	case w.slots <- struct{}{}:
	default:
		return false
	}
	go func() {
		defer func() { <-w.slots }()
		f()
	}()
	return true
}

// liveWorkers: the bounds per kind of unsigned live request.
type liveWorkers struct{ processes, containers workers }

const maxLiveAnswers = 2

func newLiveWorkers() liveWorkers {
	return liveWorkers{processes: newWorkers(maxLiveAnswers), containers: newWorkers(maxLiveAnswers)}
}

func (a *Agent) readLoop(ctx context.Context, s *session) error {
	for {
		_, data, err := s.conn.Read(ctx)
		if err != nil {
			return err
		}
		var env protocol.Envelope
		if json.Unmarshal(data, &env) != nil {
			continue
		}
		switch env.Type {
		case protocol.TypeWelcome:
			var w protocol.Welcome
			if json.Unmarshal(env.Payload, &w) == nil {
				s.hubOK = a.sameHub(w.HubID)
				// The hub's addresses, learned here so they keep the order
				// they were sent in: a hubAddresses right after welcome must
				// not be overwritten by the welcome's older list. Absent from
				// older hubs: keep what we have.
				if s.hubOK && w.HubAddresses != nil {
					a.addrs.learn(w.HubAddresses, w.HubID)
				}
				select {
				case s.welcome <- w:
				default:
				}
			}
		case protocol.TypeHubAddresses:
			var m protocol.HubAddresses
			if json.Unmarshal(env.Payload, &m) == nil && s.hubOK && m.Addresses != nil {
				a.addrs.learn(m.Addresses, "")
			}
		case protocol.TypeAck:
			var ack protocol.Ack
			if json.Unmarshal(env.Payload, &ack) == nil {
				a.Buffer.Ack(ack.AckSeq)
				select {
				case s.acks <- ack.AckSeq:
				default:
				}
			}
		case protocol.TypeRequestInventory:
			signal(a.invReq)
		case protocol.TypeWatch:
			var w protocol.Watch
			if json.Unmarshal(env.Payload, &w) == nil {
				a.applyWatch(w)
			}
		case protocol.TypeProcessListRequest:
			var r protocol.ProcessListRequest
			if json.Unmarshal(env.Payload, &r) == nil {
				a.liveWork.processes.try(func() { a.answerProcessList(r) })
			}
		case protocol.TypeContainerRequest:
			var r protocol.ContainerRequest
			if json.Unmarshal(env.Payload, &r) == nil {
				a.liveWork.containers.try(func() { a.answerContainers(r) })
			}
		case protocol.TypeLiveHeartbeat:
			var l protocol.LiveHeartbeat
			if json.Unmarshal(env.Payload, &l) == nil {
				a.live.apply(l, time.Now())
			}
		case protocol.TypeTrafficWatch:
			var w protocol.TrafficWatch
			if json.Unmarshal(env.Payload, &w) == nil {
				a.traffic.apply(w, time.Now())
			}
		case protocol.TypeCommand:
			var c protocol.Command
			if json.Unmarshal(env.Payload, &c) == nil {
				go a.handleCommand(c)
			}
		case protocol.TypeCancel:
			var c protocol.Cancel
			if json.Unmarshal(env.Payload, &c) == nil {
				go a.handleCancel(c)
			}
		case protocol.TypeSecrets:
			var m protocol.Secrets
			if json.Unmarshal(env.Payload, &m) == nil {
				go a.handleSecrets(ctx, m)
			}
		case protocol.TypeAdminKeys:
			var u protocol.AdminKeysUpdate
			if json.Unmarshal(env.Payload, &u) == nil {
				a.applyKeySet(u.KeySet)
			}
		}
	}
}

// sendLoop sends records strictly in seq order: a single fresh record goes out
// live; anything older goes as backfill batches, each waiting for its ack.
func (a *Agent) sendLoop(ctx context.Context, s *session) error {
	fresh := 2 * a.Config.HeartbeatInterval()
	for {
		a.mu.Lock()
		from := a.sentUpTo
		a.mu.Unlock()
		pending := a.Buffer.After(from, backfillBatch)
		if len(pending) == 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-a.newRecord:
				continue
			}
		}
		if len(pending) == 1 && time.Since(pending[0].SampledAt) < fresh {
			r := pending[0]
			if err := s.send(ctx, r.Type, r.Payload); err != nil {
				return err
			}
			a.setSent(r.Seq)
			continue
		}
		recs := make([]protocol.Record, len(pending))
		for i, r := range pending {
			recs[i] = protocol.Record{Type: r.Type, Payload: r.Payload}
		}
		last := pending[len(pending)-1].Seq
		if err := s.send(ctx, protocol.TypeBackfill, protocol.Backfill{Records: recs, Dropped: a.Buffer.TakeDropped()}); err != nil {
			return err
		}
		a.setSent(last)
		a.Log.Info("backfill sent", "records", len(recs), "upTo", last)
		if err := waitAck(ctx, s, last); err != nil {
			return err
		}
	}
}

func (a *Agent) setSent(seq int64) {
	a.mu.Lock()
	a.sentUpTo = seq
	a.mu.Unlock()
}

func waitAck(ctx context.Context, s *session, seq int64) error {
	timeout := time.After(ackTimeout)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout:
			return fmt.Errorf("no ack for seq %d", seq)
		case got := <-s.acks:
			if got >= seq {
				return nil
			}
		}
	}
}

func (a *Agent) inventoryLoop(ctx context.Context, s *session) {
	t := time.NewTicker(a.Config.InventoryInterval())
	defer t.Stop()
	for {
		inv := CollectInventory(ctx, a.collectors)
		cfg := a.Config.AgentConfig
		inv.AgentConfig = &cfg
		a.decorateInventory(&inv)
		inv.PublicNetwork = a.publicIP.forInventory(ctx, time.Now())
		if ctx.Err() != nil {
			return
		}
		if err := s.send(ctx, protocol.TypeInventory, inv); err != nil {
			a.Log.Warn("send inventory", "err", err)
			return
		}
		if len(inv.Errors) > 0 {
			a.Log.Info("inventory sent with collector errors", "errors", inv.Errors)
		}
		if !a.waitInventory(ctx, t.C) {
			return
		}
	}
}

// waitInventory blocks until the next inventory is due: the schedule, a
// request, or a change in addresses or desktop servers (checked every
// minute). False when ctx ends.
func (a *Agent) waitInventory(ctx context.Context, due <-chan time.Time) bool {
	check := time.NewTicker(time.Minute)
	defer check.Stop()
	last := platform.NetworkFingerprint(ctx)
	for {
		select {
		case <-ctx.Done():
			return false
		case <-due:
			return true
		case <-a.invReq:
			return true
		case <-check.C:
			if fp := platform.NetworkFingerprint(ctx); fp != last {
				a.Log.Info("network or remote desktop changed; sending inventory")
				return true
			}
		}
	}
}

// sameHub: a welcome's hub id is the pinned one (or nothing is pinned yet).
func (a *Agent) sameHub(id string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.trust.HubID == "" || id == "" || id == a.trust.HubID
}
