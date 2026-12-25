package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/containers"
	"github.com/yotelohago/paddock/go/internal/platform"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/tlspin"
)

var Version = "0.2.0-dev"

// generatedMachineID returns the agent's own persistent machine id, creating it once.
func generatedMachineID(paths Paths) (string, error) {
	p := filepath.Join(paths.StateDir, "machine-id")
	if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) >= 16 {
		return strings.TrimSpace(string(b)), nil
	}
	id := "paddock-" + newEpoch() + newEpoch() // 128 random bits, hex
	return id, writeFileAtomic(p, []byte(id+"\n"), 0o600)
}

// Agent runs sampling, inventory and the hub connection.
type Agent struct {
	Config   Config
	Paths    Paths
	Creds    Credentials
	Platform platform.Platform
	Buffer   *Buffer
	Log      *slog.Logger
	Hooks    Hooks // power actions and self-restart; replaced in tests

	collectors []platform.Collector
	newRecord  chan struct{} // a record was added (non-blocking signal)
	wake       chan struct{} // system woke: reconnect now
	invReq     chan struct{} // inventory requested
	hbNow      chan struct{} // record a heartbeat now (No Sleep changed)

	mu       sync.Mutex
	sentUpTo int64 // highest seq written to the current connection
	session  *session
	trust    Trust
	outbox   []outMsg          // command messages waiting for a connection
	tails    map[string][]byte // last output per running command (error detection)

	services serviceWatch
	publicIP publicIPLookup // opt-in public IP and location (watch.publicIP)
	noSleep  *noSleep       // No Sleep session (SPEC §31)
	// autoRestart: start up after a power failure (SPEC §31, powerSettings).
	autoRestart *autoRestart

	// Live traffic (SPEC §22): what the hub asked to watch, and where counters come from.
	traffic    trafficWatch
	trafficSrc trafficSource

	// Heartbeat metrics (SPEC §29): where they come from (nil: none, e.g. in
	// tests) and the previous CPU reading, so CPU is a share since then.
	readMetrics func() platform.Metrics
	metricsMu   sync.Mutex
	prevCPU     *platform.CPUTimes
	// The previous disk I/O reading and when it was taken (rates are since then).
	prevDiskIO   []platform.DiskCounters
	prevDiskIOAt time.Time

	// Live mode: fast heartbeats while an app shows this machine.
	live liveMode

	// Process list (SPEC §29 step 2): where it comes from (nil: unavailable)
	// and the previous reading.
	readProcs func() ([]platform.Proc, error)
	procMu    sync.Mutex
	procPrev  *procReading

	// containers: Docker and Podman engines (nil: unavailable, e.g. tests).
	containers *containers.Manager
	// liveWork bounds the unsigned live requests answered at once.
	liveWork liveWorkers

	replay *replayCache
	run    *runner
	runCtx context.Context // agent lifetime: commands survive reconnects
	// secrets: machine secrets (SPEC §26); nil when unavailable or read-only.
	secrets *secretStore

	// addrs: the hub's addresses and which one the next attempt uses (SPEC §4.3).
	addrs *hubAddrs
	// dial replaces the TCP dialer (tests: names that don't resolve,
	// refused connections, without the network); nil: the default.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// retryBase is the first reconnect backoff (0: a second; tests shorten it).
	retryBase time.Duration
}

type outMsg struct {
	typ     string
	payload any
}

const maxOutbox = 2000

// New prepares an agent from config and state on disk.
func New(cfg Config, paths Paths, p platform.Platform, log *slog.Logger) (*Agent, error) {
	creds, err := LoadCredentials(paths)
	if err != nil {
		return nil, fmt.Errorf("not enrolled (run `paddock agent enroll`): %w", err)
	}
	if cfg.HubURL == "" {
		return nil, errors.New("hubURL is not configured")
	}
	buf, err := OpenBuffer(paths.StateDir, time.Duration(cfg.BufferMaxHours)*time.Hour, int64(cfg.BufferMaxMB)<<20)
	if err != nil {
		return nil, err
	}
	trust, err := LoadTrust(paths)
	if err != nil {
		return nil, fmt.Errorf("trust.json: %w", err)
	}
	a := &Agent{
		Config: cfg, Paths: paths, Creds: creds, Platform: p, Buffer: buf, Log: log, Hooks: defaultHooks(),
		collectors:  p.Collectors(platform.Options{LimaUser: cfg.LimaUser, BrewUser: cfg.BrewUser}),
		newRecord:   make(chan struct{}, 1),
		wake:        make(chan struct{}, 1),
		invReq:      make(chan struct{}, 1),
		hbNow:       make(chan struct{}, 1),
		noSleep:     newNoSleep(paths),
		autoRestart: newAutoRestart(),
		trust:       trust,
		tails:       map[string][]byte{},
		replay:      openReplayCache(paths),
		runCtx:      context.Background(),
		traffic:     trafficWatch{kick: make(chan struct{}, 1)},
		live:        liveMode{kick: make(chan struct{}, 1)},
		liveWork:    newLiveWorkers(),
		trafficSrc:  platformTraffic{},
		readMetrics: platform.ReadMetrics,
		readProcs:   platform.Processes,
		addrs:       newHubAddrs(paths, cfg, trust.HubID, log),
	}
	a.run = newRunner(a)
	a.containers = containers.NewManager(log)
	a.collectors = append(a.collectors, ContainerCollector(a.containers))
	return a, nil
}

func signal(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// Run blocks until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	defer a.Buffer.Close()
	a.runCtx = ctx
	a.initSecrets()
	cleanupUpdates(a.Paths)
	if !ReadOnly {
		a.noSleep.restore(ctx)
		defer a.noSleep.stop()
	}
	a.Log.Info("agent starting", "version", Version, "hub", a.Config.HubURL, "agentId", a.Creds.AgentID,
		"epoch", a.Buffer.Epoch(), "lastSeq", a.Buffer.LastSeq(), "hubAddresses", a.addrs.count(), "tryFirst", a.addrs.current().URL)
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); a.sampleLoop(ctx) }()
	go func() { defer wg.Done(); a.trafficLoop(ctx) }()
	go func() { defer wg.Done(); a.powerLoop(ctx) }()
	go func() { defer wg.Done(); a.connectLoop(ctx) }()
	wg.Wait()
	return nil
}

// ---- sampling ----

// sampleLoop records a heartbeat every configured interval, or every few
// seconds while the hub keeps live mode on. Starting live mode records one
// at once; when it ends the next comes the usual interval after the last.
func (a *Agent) sampleLoop(ctx context.Context) {
	base := a.Config.HeartbeatInterval()
	for {
		last := time.Now()
		a.recordHeartbeat(ctx)
		for {
			wait := time.Until(last.Add(a.live.interval(time.Now(), base)))
			if wait <= 0 {
				break
			}
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-a.live.kick:
				t.Stop()
				continue // the interval changed: wait again from the last heartbeat
			case <-a.hbNow:
				t.Stop()
				// However often one is asked for (a watch, No Sleep), at
				// most one heartbeat per minHeartbeatGap.
				if gap := minHeartbeatGap - time.Since(last); gap > 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(gap):
					}
				}
			case <-t.C:
			}
			break
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// minHeartbeatGap: the least time between two heartbeats asked for early.
const minHeartbeatGap = time.Second

func (a *Agent) recordHeartbeat(ctx context.Context) {
	s, err := a.Platform.Sample(ctx)
	if err != nil {
		a.Log.Warn("sample", "err", err)
		return
	}
	now := time.Now()
	svcs := a.services.sample(ctx, a.Platform, now)
	files, ports := a.services.sampleChecks(ctx, now)
	net := a.netCounters()
	cpu, mem, disks, dio := a.metrics(time.Now())
	thermal := a.thermal()
	noSleep := a.noSleep.status(ctx, ReadOnly)
	if noSleep != nil {
		noSleep.AutoRestart = a.autoRestart.status(ctx, ReadOnly)
	}
	_, err = a.Buffer.Add(protocol.TypeHeartbeat, func(seq int64, at time.Time) any {
		return protocol.Heartbeat{Seq: seq, SampledAt: at, UptimeSec: s.UptimeSec, IdleSeconds: s.IdleSeconds, ConsoleUser: s.ConsoleUser,
			Load1: s.Load1, Load5: s.Load5, Load15: s.Load15, MemoryPressure: s.MemoryPressure, DiskFreeBytes: s.DiskFreeBytes,
			Services: svcs, Files: files, Ports: ports, Net: net, CPU: cpu, Memory: mem, Disks: disks, DiskIO: dio, Thermal: thermal, NoSleep: noSleep}
	})
	if err != nil {
		a.Log.Error("buffer heartbeat", "err", err)
		return
	}
	signal(a.newRecord)
}

// metrics reads CPU, memory, disks and disk I/O; CPU and disk I/O are rates
// since the previous heartbeat, so nil on the first one (there's no previous
// reading yet) and after counters reset.
func (a *Agent) metrics(now time.Time) (*protocol.CPUUsage, *protocol.MemoryUsage, []protocol.DiskUsage, *protocol.DiskIO) {
	if a.readMetrics == nil {
		return nil, nil, nil, nil
	}
	a.metricsMu.Lock()
	defer a.metricsMu.Unlock()
	m := a.readMetrics()
	var cpu *protocol.CPUUsage
	if m.CPUOK {
		if a.prevCPU != nil {
			cpu = platform.CPUUsageBetween(*a.prevCPU, m.CPU)
		}
		cur := m.CPU
		a.prevCPU = &cur
	}
	var dio *protocol.DiskIO
	if m.DiskIOOK {
		if !a.prevDiskIOAt.IsZero() {
			dio = platform.DiskIOBetween(a.prevDiskIO, m.DiskIO, now.Sub(a.prevDiskIOAt).Seconds())
		}
		a.prevDiskIO, a.prevDiskIOAt = m.DiskIO, now
	}
	return cpu, m.Memory, m.Disks, dio
}

// RecordPower buffers a power event and, for willSleep/shutdown, waits briefly
// so it reaches the hub before the machine goes away.
func (a *Agent) RecordPower(event string) {
	r, err := a.Buffer.Add(protocol.TypePower, func(seq int64, at time.Time) any {
		return protocol.Power{Seq: seq, SampledAt: at, Event: event}
	})
	if err != nil {
		a.Log.Error("buffer power event", "err", err)
		return
	}
	a.Log.Info("power event", "event", event, "seq", r.Seq)
	signal(a.newRecord)
	if event == protocol.PowerDidWake {
		signal(a.wake)
		return
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		a.mu.Lock()
		sent := a.sentUpTo >= r.Seq
		a.mu.Unlock()
		if sent {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (a *Agent) powerLoop(ctx context.Context) {
	warned := false
	for ctx.Err() == nil {
		err := a.Platform.WatchPower(ctx, a.RecordPower)
		if ctx.Err() != nil {
			return
		}
		// Containers and non-systemd systems have no logind: say so once, retry quietly.
		if !warned {
			a.Log.Info("sleep/shutdown notifications unavailable on this system (no logind?); will retry every 10 min", "err", err)
			warned = true
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Minute):
		}
	}
}

// ---- commands ----

// sendCmd sends a command message on the current connection, or keeps it in a
// bounded outbox until the next connection (results survive reconnects).
func (a *Agent) sendCmd(typ string, payload any) {
	a.mu.Lock()
	s := a.session
	a.mu.Unlock()
	if s != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := s.send(ctx, typ, payload)
		cancel()
		if err == nil {
			return
		}
	}
	a.mu.Lock()
	if len(a.outbox) >= maxOutbox {
		a.outbox = a.outbox[1:]
	}
	a.outbox = append(a.outbox, outMsg{typ, payload})
	a.mu.Unlock()
}

func (a *Agent) flushOutbox(ctx context.Context, s *session) error {
	a.mu.Lock()
	pending := a.outbox
	a.outbox = nil
	a.mu.Unlock()
	for i, m := range pending {
		if err := s.send(ctx, m.typ, m.payload); err != nil {
			a.mu.Lock()
			a.outbox = append(pending[i:], a.outbox...)
			a.mu.Unlock()
			return err
		}
	}
	return nil
}

func (a *Agent) handleCommand(c protocol.Command) {
	if ReadOnly {
		a.refuseReadOnly(c)
		return
	}
	v, err := a.verifyCommand(c, time.Now().UTC())
	if err != nil {
		var rj *rejection
		reason, detail := protocol.RejectMalformed, err.Error()
		if errors.As(err, &rj) {
			reason, detail = rj.reason, rj.detail
		}
		a.Log.Warn("rejected command", "command", c.CommandID, "reason", reason, "detail", detail)
		a.sendCmd(protocol.TypeCommandRejected, protocol.CommandRejected{CommandID: c.CommandID, Reason: reason, Detail: &detail})
		return
	}
	a.Log.Info("running command", "command", v.CommandID, "kind", v.Batch.Kind, "runAs", v.Batch.RunAs, "key", v.KeyID[:8])
	a.run.start(a.runCtx, v)
}

func (a *Agent) handleCancel(c protocol.Cancel) {
	trust, err := a.verifyCancel(c, time.Now().UTC())
	if err != nil {
		a.Log.Warn("rejected cancel", "command", c.CommandID, "err", err)
		return
	}
	// A cancel needs the right to run the command it cancels, here.
	found, permitted := a.run.cancel(c.CommandID, func(kind string, args json.RawMessage) error {
		return checkSigner(trust, c.Cancel.KeyID, kind, args, a.Creds.AgentID)
	})
	if !permitted {
		a.Log.Warn("rejected cancel: the signer may not run this command here", "command", c.CommandID, "key", short(c.Cancel.KeyID))
		return
	}
	if !found {
		a.Log.Info("cancel for a command that is not running", "command", c.CommandID)
	}
}

func (a *Agent) invalidateUpdates() {
	for _, c := range a.collectors {
		if u, ok := c.(*platform.UpdatesCollector); ok {
			u.Invalidate()
		}
	}
}

const tailSize = 4096

func (a *Agent) recordTail(id string, b []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t := append(a.tails[id], b...)
	if len(t) > tailSize {
		t = t[len(t)-tailSize:]
	}
	a.tails[id] = t
}

func (a *Agent) takeTail(id string) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	t := a.tails[id]
	delete(a.tails, id)
	return string(t)
}

// ---- inventory ----

// CollectInventory runs every collector concurrently, each with its own timeout.
// A failing collector is reported in errors and never fails the inventory.
func CollectInventory(ctx context.Context, collectors []platform.Collector) protocol.Inventory {
	type result struct {
		name string
		inv  protocol.Inventory
		err  error
	}
	results := make(chan result, len(collectors))
	for _, c := range collectors {
		go func() {
			cctx, cancel := context.WithTimeout(ctx, c.Timeout())
			defer cancel()
			var part protocol.Inventory
			err := c.Collect(cctx, &part)
			if cctx.Err() == context.DeadlineExceeded {
				err = fmt.Errorf("timeout after %s", c.Timeout())
			}
			results <- result{c.Name(), part, err}
		}()
	}
	install := agentInstall()
	inv := protocol.Inventory{AgentVersion: Version, ReadOnly: ReadOnly, AgentInstall: &install, Errors: map[string]string{}}
	for range collectors {
		r := <-results
		if r.err != nil {
			inv.Errors[r.name] = r.err.Error()
			continue
		}
		mergeInventory(&inv, &r.inv)
	}
	inv.CollectedAt = time.Now().UTC()
	return inv
}

// mergeInventory copies every set field of src into dst (collectors fill disjoint fields).
func mergeInventory(dst, src *protocol.Inventory) {
	var m map[string]json.RawMessage
	b, _ := json.Marshal(src)
	json.Unmarshal(b, &m)
	delete(m, "agentVersion")
	delete(m, "collectedAt")
	delete(m, "errors")
	cur, _ := json.Marshal(dst)
	var dm map[string]json.RawMessage
	json.Unmarshal(cur, &dm)
	for k, v := range m {
		if string(v) != "null" {
			dm[k] = v
		}
	}
	merged, _ := json.Marshal(dm)
	json.Unmarshal(merged, dst)
}

// ---- enrollment ----

// Enroll registers this machine with the hub and stores credentials, the hub URL
// and the pinned trust (hub id + admin keys). With fingerprints (--admin-keys),
// enrollment fails unless the hub offers exactly those keys. Enrolling again
// with the same hub proves the machine's record with its current agent
// token (see EnrollAgain).
func Enroll(ctx context.Context, paths Paths, cfg Config, hubURL, token string, fingerprints []string, p platform.Platform) (Credentials, error) {
	return EnrollAgain(ctx, paths, cfg, hubURL, token, fingerprints, p, ReadPrevious(paths))
}

// Previous is what an enrolled machine had, read before enrolling again
// (and before --replace drops its state): its credentials and the addresses
// its hub announced (SPEC §4.3).
type Previous struct {
	Creds     Credentials
	Addresses HubAddressState
}

// ReadPrevious reads them from the state directory (zero values when absent).
func ReadPrevious(paths Paths) Previous {
	var prev Previous
	prev.Creds, _ = LoadCredentials(paths)
	prev.Addresses, _ = LoadHubAddresses(paths)
	return prev
}

// sameHubURL reports whether hubURL reaches the hub the machine was
// enrolled with: its saved hub URL, or (with a pinned key) one of the
// addresses that hub announced while this very key was pinned, so the TLS
// check on hubURL is against the same key as before.
func sameHubURL(cfg Config, known HubAddressState, hubURL string) bool {
	if cfg.HubURL != "" && strings.TrimRight(cfg.HubURL, "/") == hubURL {
		return true
	}
	return known.usableFor(cfg, "") && known.knows(hubURL) && strings.HasPrefix(strings.ToLower(hubURL), "https://")
}

// EnrollAgain is Enroll for a machine that was enrolled with prev (read
// before its state was dropped). The hub lets an enrolled machine's record
// change hands only with proof: a token bound to that record, or the
// record's current agent token, which this sends (Authorization: Bearer)
// to the same hub only (sameHubURL): its saved hub URL, or another of that
// hub's addresses under the same pinned key. Never to another hub: the
// token is that hub's secret.
func EnrollAgain(ctx context.Context, paths Paths, cfg Config, hubURL, token string, fingerprints []string, p platform.Platform, prev Previous) (Credentials, error) {
	info, err := p.Info(ctx)
	if err != nil {
		return Credentials{}, err
	}
	if info.HardwareUUID == "" {
		// No machine-id or firmware UUID (e.g. Alpine): use a stable id of our own.
		id, err := generatedMachineID(paths)
		if err != nil {
			return Credentials{}, fmt.Errorf("no machine id and could not create one: %w", err)
		}
		info.HardwareUUID, info.MachineID = id, id
	}
	enrollReq := protocol.EnrollRequest{EnrollmentToken: token, HardwareUUID: info.HardwareUUID, Serial: info.Serial, Hostname: info.Hostname, OS: info.OS}
	if info.FirmwareUUID != "" {
		enrollReq.FirmwareUUID = &info.FirmwareUUID
	}
	if info.MachineID != "" {
		enrollReq.MachineID = &info.MachineID
	}
	body, _ := json.Marshal(enrollReq)
	hubURL = strings.TrimRight(hubURL, "/")
	req, _ := http.NewRequestWithContext(ctx, "POST", hubURL+"/api/v1/enroll", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if prev.Creds.AgentToken != "" && sameHubURL(cfg, prev.Addresses, hubURL) {
		req.Header.Set("Authorization", "Bearer "+prev.Creds.AgentToken)
	}
	client, err := tlspin.Client(cfg.HubCertFingerprint, cfg.HubCA, 30*time.Second)
	if err != nil {
		return Credentials{}, err
	}
	cfg.UseProxy(client)
	resp, err := client.Do(req)
	if err != nil {
		return Credentials{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		var e struct{ Error string }
		json.NewDecoder(resp.Body).Decode(&e)
		return Credentials{}, fmt.Errorf("enroll failed: %d %s", resp.StatusCode, e.Error)
	}
	var er protocol.EnrollResponse
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
		return Credentials{}, err
	}
	// Roles only from a signed set these keys verify (SPEC §34.2).
	trust, err := PinTrust(er.HubID, er.AdminKeys, fingerprints, er.KeySet, 0)
	if err != nil {
		return Credentials{}, err
	}
	creds := Credentials{AgentID: er.AgentID, AgentToken: er.AgentToken}
	if err := SaveCredentials(paths, creds); err != nil {
		return Credentials{}, err
	}
	trust.EnrolledAt = time.Now().UTC()
	if err := SaveTrust(paths, trust); err != nil {
		return Credentials{}, err
	}
	// The same hub under the same key keeps the addresses it announced; the
	// address given here is tried first. Anything else starts over.
	addrs := HubAddressState{HubID: er.HubID, Fingerprint: pinned(cfg)}
	if prev.Addresses.usableFor(cfg, er.HubID) {
		addrs.Addresses, addrs.UpdatedAt = prev.Addresses.Addresses, prev.Addresses.UpdatedAt
	}
	if err := SaveHubAddresses(paths, addrs); err != nil {
		return Credentials{}, err
	}
	cfg.HubURL = hubURL
	return creds, SaveConfig(paths.ConfigFile, cfg)
}
