// Command fake-agent simulates N enrolled Macs against a hub, with random
// idle time, sleep, restarts and network drops. Use it to develop the admin app.
//
//	fake-agent --hub http://localhost:8080 --admin-token $PADDOCK_ADMIN_TOKEN --count 20
//	fake-agent --hub http://localhost:8080 --token et_... --count 20
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"

	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
	"github.com/yotelohago/paddock/go/internal/tlspin"
)

// client trusts only the pinned hub (or system roots without a fingerprint).
var client = http.DefaultClient

type options struct {
	hub        string
	token      string
	adminToken string
	count      int
	heartbeat  time.Duration
	chaos      float64
	statePath  string
	hubFP      string
	prefix     string
}

func main() {
	var o options
	flag.StringVar(&o.hub, "hub", "http://localhost:8080", "hub base URL")
	flag.StringVar(&o.token, "token", "", "enrollment token (et_...)")
	flag.StringVar(&o.adminToken, "admin-token", os.Getenv("PADDOCK_ADMIN_TOKEN"), "admin token; used to mint an enrollment token if --token is empty")
	flag.IntVar(&o.count, "count", 10, "number of simulated Macs")
	flag.DurationVar(&o.heartbeat, "heartbeat", 15*time.Second, "heartbeat interval")
	flag.Float64Var(&o.chaos, "chaos", 1, "multiplier for random sleep/restart/drop events (0 disables)")
	flag.StringVar(&o.prefix, "prefix", "fake-mini", "hostname prefix")
	flag.StringVar(&o.hubFP, "hub-fingerprint", os.Getenv("PADDOCK_HUB_FINGERPRINT"), "hub TLS key fingerprint (for https hubs)")
	cache, _ := os.UserCacheDir()
	flag.StringVar(&o.statePath, "state", filepath.Join(cache, "paddock", "fake-agents.json"), "where agent credentials are kept between runs")
	pairAdmin := flag.String("pair-admin", "", "instead of running agents: pair a fake second admin Mac (software key) with this pairing code, to try approving/removing admin Macs")
	adminName := flag.String("admin-name", "Test Mac (fake-agent)", "device name for --pair-admin")
	flag.Parse()
	o.hub = strings.TrimRight(o.hub, "/")
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	client = tlspin.HTTPClient(o.hubFP, 30*time.Second)
	if *pairAdmin != "" {
		if err := pairFakeAdmin(o.hub, *pairAdmin, *adminName); err != nil {
			slog.Error("pair fake admin", "err", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st := loadState(o.statePath)
	var wg sync.WaitGroup
	for i := 1; i <= o.count; i++ {
		a := newAgent(i, &o, st)
		wg.Add(1)
		go func() { defer wg.Done(); a.run(ctx) }()
		time.Sleep(50 * time.Millisecond) // stagger
	}
	slog.Info("fake agents running", "count", o.count, "hub", o.hub, "state", o.statePath)
	wg.Wait()
}

// ---- credential state ----

type creds struct {
	AgentID    string `json:"agentId"`
	AgentToken string `json:"agentToken"`
}

type state struct {
	mu    sync.Mutex
	path  string
	Creds map[string]creds `json:"creds"` // hardwareUUID -> creds
}

func loadState(path string) *state {
	s := &state{path: path, Creds: map[string]creds{}}
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, s)
	}
	return s
}

func (s *state) get(hw string) (creds, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.Creds[hw]
	return c, ok
}

func (s *state) put(hw string, c creds) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Creds[hw] = c
	os.MkdirAll(filepath.Dir(s.path), 0o700)
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := os.WriteFile(s.path, b, 0o600); err != nil {
		slog.Error("save state", "err", err)
	}
}

// ---- enrollment token (shared across agents) ----

var tokenMu sync.Mutex

// enrollmentToken returns --token, or mints one with --admin-token (retried on failure).
func enrollmentToken(ctx context.Context, o *options) (string, error) {
	tokenMu.Lock()
	defer tokenMu.Unlock()
	if o.token != "" {
		return o.token, nil
	}
	if o.adminToken == "" {
		return "", errors.New("need --token or --admin-token to enroll")
	}
	var resp protocol.EnrollmentTokenResponse
	if err := postJSON(ctx, o.hub+"/api/v1/enrollment-tokens", o.adminToken,
		protocol.EnrollmentTokenRequest{Uses: o.count, ExpiresInHours: 1}, &resp); err != nil {
		return "", err
	}
	o.token = resp.Token
	return o.token, nil
}

func postJSON(ctx context.Context, url, bearer string, body, out any) error {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		json.NewDecoder(resp.Body).Decode(&e)
		return fmt.Errorf("POST %s: %d %s", url, resp.StatusCode, e.Error)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// ---- simulated agent ----

type agent struct {
	o        *options
	st       *state
	rng      *rand.Rand
	hostname string
	hw       string
	serial   string
	osVer    string
	osBuild  string
	bootTime time.Time
	user     *string
	idle     int64
	inv      protocol.Inventory
	publicIP bool   // the hub's public IP setting (watch.publicIP)
	seq      int64  // persistent across reconnects (protocol v2)
	epoch    string // new per process: the hub resets its seq tracking
	log      *slog.Logger

	conn    *websocket.Conn
	writeMu sync.Mutex

	// Load averages, smoothed like the kernel's (1, 5 and 15 minutes).
	load [3]float64
	// Live mode: heartbeats every liveEvery until liveUntil (the hub renews it).
	// No Sleep: the last noSleep command's session (faked, nothing held).
	noSleepMu sync.Mutex
	noSleep   protocol.NoSleepStatus
	// autoRestart: start up after a power failure (powerSettings, faked);
	// nil until set, then what the admin chose.
	autoRestart *bool

	liveMu    sync.Mutex
	liveUntil time.Time
	liveEvery time.Duration
	liveKick  chan struct{}
}

// interval: the live interval while live mode lasts, else the configured one.
func (a *agent) interval() (time.Duration, bool) {
	a.liveMu.Lock()
	defer a.liveMu.Unlock()
	if time.Now().Before(a.liveUntil) && a.liveEvery > 0 && a.liveEvery < a.o.heartbeat {
		return a.liveEvery, true
	}
	return a.o.heartbeat, false
}

var osVersions = [][2]string{{"26.1", "25B78"}, {"26.0.1", "25A362"}, {"26.1", "25B78"}, {"15.7.2", "24G325"}}

// PRETTY_NAME and kernel, as a real Linux agent reports them.
var linuxDistros = [][2]string{
	{"Debian GNU/Linux 13 (trixie)", "6.12.115+deb13-arm64"},
	{"Ubuntu 24.04.1 LTS", "6.8.0-50-generic"},
	{"Fedora Linux 45 (Cloud Edition)", "7.2.11-300.fc45.aarch64"},
	{"Raspbian GNU/Linux 12 (bookworm)", "6.6.51+rpt-rpi-v8"},
	{"Rocky Linux 9.5 (Blue Onyx)", "5.14.0-503.el9.x86_64"},
}

var users = []string{"alex", "admin", "ci", "builder"}

func newAgent(i int, o *options, st *state) *agent {
	rng := rand.New(rand.NewPCG(uint64(i), 0xFADE))
	osv := osVersions[rng.IntN(len(osVersions))]
	a := &agent{liveKick: make(chan struct{}, 1),
		o: o, st: st, rng: rng,
		hostname: fmt.Sprintf("%s-%02d", o.prefix, i),
		hw:       fmt.Sprintf("FAKE0000-0000-4000-8000-%012d", i),
		serial:   fmt.Sprintf("FAKE%06d", i),
		osVer:    osv[0], osBuild: osv[1],
		bootTime: time.Now().Add(-time.Duration(rng.IntN(30*24)) * time.Hour).Truncate(time.Second),
	}
	if rng.IntN(4) != 0 { // 3 in 4 have someone logged in
		u := users[rng.IntN(len(users))]
		a.user = &u
		a.idle = int64(rng.IntN(7200))
	}
	if a.os() == protocol.OSLinux {
		d := linuxDistros[rng.IntN(len(linuxDistros))]
		a.osVer, a.osBuild = d[0], d[1]
	}
	a.log = slog.With("host", a.hostname)
	a.epoch = protocol.NewULID(time.Now())
	a.buildInventory()
	return a
}

func (a *agent) buildInventory() {
	r := a.rng
	t, f := true, false
	bp := func(p float64) *bool {
		if r.Float64() < p {
			return &t
		}
		return &f
	}
	mem := []int64{16, 24, 32, 64}[r.IntN(4)] << 30
	inv := protocol.Inventory{
		Hostname: a.hostname, ComputerName: strings.ToUpper(a.hostname[:1]) + a.hostname[1:], LocalHostName: a.hostname,
		Serial: a.serial, HardwareUUID: a.hw,
		ModelIdentifier: []string{"Mac16,10", "Mac16,11", "Mac14,3"}[r.IntN(3)],
		Chip:            []string{"Apple M4", "Apple M4 Pro", "Apple M2"}[r.IntN(3)],
		MemoryBytes:     mem, CPUCores: []int{8, 10, 12, 14}[r.IntN(4)],
		OSVersion: a.osVer, OSBuild: a.osBuild,
		Disks: []protocol.Disk{{Mount: "/", TotalBytes: 494384795648, FreeBytes: int64(r.IntN(400)+20) << 30}},
		Interfaces: []protocol.Interface{
			{Name: "en0", IPv4: []string{fmt.Sprintf("192.0.2.%d", 20+r.IntN(200))}, IPv6: []string{}, MAC: ptr(fmt.Sprintf("a4:fc:14:%02x:%02x:%02x", r.IntN(256), r.IntN(256), r.IntN(256)))},
			{Name: "utun4", IPv4: []string{fmt.Sprintf("100.%d.%d.%d", 64+r.IntN(60), r.IntN(256), r.IntN(256))}, IPv6: []string{}, IsTailscale: true},
		},
		FileVault: bp(0.7), SIP: bp(0.95), ScreenSharingEnabled: bp(0.85), RemoteLoginEnabled: bp(0.9),
		AgentVersion: "0.0.0-fake", Errors: map[string]string{},
	}
	if a.osVer != "26.1" {
		inv.SoftwareUpdates = append(inv.SoftwareUpdates, protocol.SoftwareUpdate{Label: "macOS Tahoe 26.1-25B78", Title: "macOS Tahoe 26.1", Version: ptr("26.1"), RestartRequired: true, Recommended: true})
	}
	if r.IntN(2) == 0 {
		inv.SoftwareUpdates = append(inv.SoftwareUpdates, protocol.SoftwareUpdate{Label: "Safari26.2-26.2", Title: "Safari", Version: ptr("26.2"), Recommended: true})
	}
	if r.IntN(3) != 0 {
		for j := 0; j < 1+r.IntN(3); j++ {
			inv.LimaVMs = append(inv.LimaVMs, protocol.LimaVM{Name: []string{"default", "k3s", "docker", "builder"}[j], Status: []string{"Running", "Stopped"}[r.IntN(2)], CPUs: 4, Memory: 4 << 30, Disk: 100 << 30, Arch: "aarch64"})
		}
	}
	if r.IntN(5) == 0 {
		inv.Errors["softwareUpdates"] = "timeout after 10s"
	}
	a.addFakeNetwork(&inv)
	inv.Homebrew = &protocol.Homebrew{Installed: true, OutdatedCount: r.IntN(15)}
	inv.Arch, inv.Virtualization = a.virt(r)
	a.addFakeEngines(&inv)
	a.inv = inv
}

func ptr[T any](v T) *T { return &v }

// virt picks a plausible architecture and virtualization for the fake machine.
func (a *agent) virt(r *rand.Rand) (string, *protocol.Virtualization) {
	if a.os() == protocol.OSMacOS {
		if r.IntN(5) == 0 {
			return "arm64", &protocol.Virtualization{Type: "vm", Technology: ptr("apple-virtualization")}
		}
		return "arm64", &protocol.Virtualization{Type: "physical"}
	}
	if strings.HasPrefix(a.osVer, "Raspbian") {
		return "arm64", &protocol.Virtualization{Type: "physical"}
	}
	switch r.IntN(4) {
	case 0:
		return []string{"x86_64", "arm64"}[r.IntN(2)], &protocol.Virtualization{Type: "vm", Technology: ptr("kvm"), Cloud: ptr("aws")}
	case 1:
		return "arm64", &protocol.Virtualization{Type: "container", Technology: ptr("docker")}
	case 2:
		return "arm64", &protocol.Virtualization{Type: "vm", Technology: ptr("apple-virtualization")}
	}
	return "x86_64", &protocol.Virtualization{Type: "physical"}
}

func (a *agent) run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		err := a.session(ctx)
		if ctx.Err() != nil {
			return
		}
		var pause pauseErr
		if errors.As(err, &pause) {
			a.log.Info("offline for a while", "why", pause.why, "for", pause.d.Round(time.Second))
			sleepCtx(ctx, pause.d)
			backoff = time.Second
			continue
		}
		a.log.Warn("session ended", "err", err, "retryIn", backoff)
		sleepCtx(ctx, backoff+time.Duration(a.rng.Int64N(int64(backoff/2+1))))
		backoff = min(backoff*2, 60*time.Second)
	}
}

type pauseErr struct {
	why string
	d   time.Duration
}

func (p pauseErr) Error() string { return p.why }

var errUnauthorized = errors.New("unauthorized")

func (a *agent) enroll(ctx context.Context) (creds, error) {
	tok, err := enrollmentToken(ctx, a.o)
	if err != nil {
		return creds{}, err
	}
	var resp protocol.EnrollResponse
	if err := postJSON(ctx, a.o.hub+"/api/v1/enroll", "", protocol.EnrollRequest{EnrollmentToken: tok, HardwareUUID: a.hw, Serial: a.serial, Hostname: a.hostname}, &resp); err != nil {
		return creds{}, err
	}
	c := creds{AgentID: resp.AgentID, AgentToken: resp.AgentToken}
	a.st.put(a.hw, c)
	a.log.Info("enrolled", "agentId", c.AgentID)
	return c, nil
}

func (a *agent) session(ctx context.Context) error {
	c, ok := a.st.get(a.hw)
	if !ok {
		var err error
		if c, err = a.enroll(ctx); err != nil {
			return err
		}
	}
	wsURL := "ws" + strings.TrimPrefix(a.o.hub, "http") + "/agent/v1/connect"
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	conn, resp, err := websocket.Dial(dctx, wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.AgentToken}},
		HTTPClient: tlspin.HTTPClient(a.o.hubFP, 0)})
	cancel()
	if resp != nil && resp.StatusCode == http.StatusUnauthorized {
		a.log.Warn("token rejected; re-enrolling")
		if _, err := a.enroll(ctx); err != nil {
			return err
		}
		return errUnauthorized
	}
	if err != nil {
		return err
	}
	a.conn = conn
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)

	sctx, cancelSession := context.WithCancel(ctx)
	defer cancelSession()
	go a.readLoop(sctx, cancelSession)

	if err := a.send(sctx, protocol.TypeHello, protocol.Hello{AgentVersion: "0.0.0-fake", Hostname: a.hostname, OS: a.os(), OSVersion: a.osVer, OSBuild: a.osBuild, BootTime: a.bootTime, LastSeq: a.seq, Epoch: a.epoch}); err != nil {
		return err
	}
	if err := a.sendHeartbeat(sctx); err != nil {
		return err
	}
	if err := a.sendInventory(sctx); err != nil {
		return err
	}

	last := time.Now()
	for {
		every, live := a.interval()
		t := time.NewTimer(time.Until(last.Add(every)))
		select {
		case <-sctx.Done():
			t.Stop()
			return errors.New("connection closed")
		case <-a.liveKick:
			t.Stop()
			continue
		case <-t.C:
		}
		// Chaos rates are per normal heartbeat: not while live.
		if !live {
			if pause := a.chaos(sctx); pause != nil {
				return *pause
			}
		}
		last = time.Now()
		if err := a.sendHeartbeat(sctx); err != nil {
			return err
		}
	}
}

// chaos occasionally simulates sleep, restart or a silent network drop.
// Rates are per heartbeat; with defaults a machine sleeps about every 50 minutes.
func (a *agent) chaos(ctx context.Context) *pauseErr {
	if a.o.chaos <= 0 {
		return nil
	}
	p := a.rng.Float64() / a.o.chaos
	switch {
	case p < 0.005:
		a.sendPower(ctx, protocol.PowerWillSleep)
		a.conn.Close(websocket.StatusGoingAway, "sleep")
		return &pauseErr{"sleep", time.Duration(30+a.rng.IntN(150)) * time.Second}
	case p < 0.0075:
		a.sendPower(ctx, protocol.PowerWillRestart)
		a.conn.Close(websocket.StatusGoingAway, "restart")
		a.bootTime = time.Now().Add(time.Minute).Truncate(time.Second)
		return &pauseErr{"restart", time.Duration(20+a.rng.IntN(70)) * time.Second}
	case p < 0.01:
		// Silent drop: socket stays open but nothing is sent (-> unresponsive -> offline).
		d := time.Duration(60+a.rng.IntN(120)) * time.Second
		a.log.Info("network drop (silent)", "for", d)
		sleepCtx(ctx, d)
		a.conn.CloseNow()
		return &pauseErr{"network drop", 5 * time.Second}
	}
	return nil
}

func (a *agent) sendHeartbeat(ctx context.Context) error {
	a.seq++
	every, _ := a.interval()
	if a.user != nil {
		if a.rng.IntN(4) == 0 {
			a.idle = int64(a.rng.IntN(30)) // someone touched the mouse
		} else {
			a.idle += int64(every / time.Second)
		}
	} else {
		a.idle += int64(every / time.Second)
	}
	pressure := "normal"
	if p := a.rng.IntN(100); p < 3 {
		pressure = "critical"
	} else if p < 10 {
		pressure = "warn"
	}
	// CPU, memory and disks (SPEC §29), loosely following the memory pressure.
	used := 5 + float64(a.rng.IntN(60))
	sys := used * 0.3
	user, idle := used-sys, 100-used
	cpu := &protocol.CPUUsage{UsedPercent: used, User: &user, System: &sys, Idle: &idle}
	total := uint64(16 << 30)
	frac := 0.3 + float64(a.rng.IntN(30))/100
	switch pressure {
	case "warn":
		frac = 0.8
	case "critical":
		frac = 0.95
	}
	mem := &protocol.MemoryUsage{TotalBytes: total, UsedBytes: uint64(float64(total) * frac)}
	var disks []protocol.DiskUsage
	for _, d := range a.inv.Disks {
		disks = append(disks, protocol.DiskUsage{Mount: d.Mount, TotalBytes: d.TotalBytes, FreeBytes: d.FreeBytes})
	}
	// Load: a random walk smoothed over 1, 5 and 15 minutes.
	target := float64(a.rng.IntN(400)) / 100
	for i, minutes := range []float64{1, 5, 15} {
		k := math.Exp(-every.Seconds() / (minutes * 60))
		if a.load[i] == 0 {
			k = 0
		}
		a.load[i] = math.Round((a.load[i]*k+target*(1-k))*100) / 100
	}
	l5, l15 := a.load[1], a.load[2]
	// Disk I/O: mostly quiet, with bursts.
	rd, wr := float64(a.rng.IntN(2<<20)), float64(a.rng.IntN(4<<20))
	if a.rng.IntN(8) == 0 {
		rd, wr = rd*40, wr*20
	}
	rops, wops := math.Round(rd/65536*10)/10, math.Round(wr/32768*10)/10
	dio := &protocol.DiskIO{ReadBytesPerSec: rd, WriteBytesPerSec: wr, ReadOpsPerSec: &rops, WriteOpsPerSec: &wops}
	return a.send(ctx, protocol.TypeHeartbeat, protocol.Heartbeat{
		Seq: a.seq, SampledAt: time.Now().UTC(), UptimeSec: int64(time.Since(a.bootTime).Seconds()), IdleSeconds: a.idle, ConsoleUser: a.user,
		Load1: a.load[0], Load5: &l5, Load15: &l15, MemoryPressure: pressure, DiskFreeBytes: a.inv.Disks[0].FreeBytes,
		CPU: cpu, Memory: mem, Disks: disks, DiskIO: dio, Thermal: a.fakeThermal(used), NoSleep: a.noSleepStatus(),
	})
}

func (a *agent) sendPower(ctx context.Context, event string) error {
	a.seq++
	return a.send(ctx, protocol.TypePower, protocol.Power{Seq: a.seq, SampledAt: time.Now().UTC(), Event: event})
}

// os: every fifth fake machine is Linux.
func (a *agent) os() string {
	if strings.HasSuffix(a.serial, "5") || strings.HasSuffix(a.serial, "0") {
		return protocol.OSLinux
	}
	return protocol.OSMacOS
}

func (a *agent) sendInventory(ctx context.Context) error {
	a.inv.OS = a.os()
	a.inv.CollectedAt = time.Now().UTC()
	a.inv.UptimeSec = int64(time.Since(a.bootTime).Seconds())
	a.inv.BootTime = &a.bootTime
	return a.send(ctx, protocol.TypeInventory, a.inv)
}

func (a *agent) send(ctx context.Context, typ string, payload any) error {
	env, err := protocol.NewEnvelope(typ, time.Now(), payload)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(env)
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return a.conn.Write(wctx, websocket.MessageText, b)
}

func (a *agent) readLoop(ctx context.Context, done func()) {
	defer done()
	for {
		_, b, err := a.conn.Read(ctx)
		if err != nil {
			return
		}
		var env protocol.Envelope
		if json.Unmarshal(b, &env) != nil {
			continue
		}
		switch env.Type {
		case protocol.TypeRequestInventory:
			a.sendInventory(ctx)
		case protocol.TypeWatch:
			var w protocol.Watch
			if json.Unmarshal(env.Payload, &w) == nil && w.PublicIP != a.publicIP {
				a.publicIP = w.PublicIP
				a.addFakeNetwork(&a.inv)
				a.sendInventory(ctx)
			}
		case protocol.TypeLiveHeartbeat:
			var l protocol.LiveHeartbeat
			if json.Unmarshal(env.Payload, &l) == nil {
				a.liveMu.Lock()
				if l.Seconds <= 0 {
					a.liveUntil = time.Time{}
				} else {
					a.liveUntil = time.Now().Add(time.Duration(min(l.Seconds, 300)) * time.Second)
					a.liveEvery = time.Duration(min(max(l.IntervalSec, 2), 5)) * time.Second
				}
				a.liveMu.Unlock()
				select {
				case a.liveKick <- struct{}{}:
				default:
				}
			}
		case protocol.TypeProcessListRequest:
			var r protocol.ProcessListRequest
			if json.Unmarshal(env.Payload, &r) == nil {
				a.sendProcesses(ctx, r.RequestID)
			}
		case protocol.TypeContainerRequest:
			var r protocol.ContainerRequest
			if json.Unmarshal(env.Payload, &r) == nil {
				go a.sendContainers(ctx, r)
			}
		case protocol.TypeCommand:
			var c protocol.Command
			if json.Unmarshal(env.Payload, &c) == nil {
				go a.echoCommand(ctx, c)
			}
		}
	}
}

// echoCommand fakes command execution: it echoes the command back as output.
// It decodes the signed batch without verifying it (the real agent verifies).
func (a *agent) echoCommand(ctx context.Context, cmd protocol.Command) {
	var c protocol.BatchPayload
	if raw, err := base64.StdEncoding.DecodeString(cmd.Batch.Payload); err != nil || json.Unmarshal(raw, &c) != nil {
		return
	}
	start := time.Now()
	id := cmd.CommandID
	a.send(ctx, protocol.TypeCommandAccepted, protocol.CommandAccepted{CommandID: id, StartedAt: start.UTC()})
	sleepCtx(ctx, time.Duration(200+a.rng.IntN(1500))*time.Millisecond)
	if c.Kind == protocol.KindPowerSettings {
		args, err := protocol.ParsePowerSettingsArgs(c.Args)
		if err == nil {
			err = a.setAutoRestart(args.AutoRestart)
		}
		a.finishFake(ctx, id, start, "Power settings updated (fake: nothing changed)\n", err)
		return
	}
	if c.Kind == protocol.KindNoSleep {
		args, err := protocol.ParseNoSleepArgs(c.Args, time.Now())
		if err == nil {
			a.setNoSleep(args)
		}
		a.finishFake(ctx, id, start, "No Sleep updated (fake: nothing held)\n", err)
		return
	}
	if c.Kind == protocol.KindContainer {
		out, err := a.applyContainer(c.Args)
		a.addFakeEngines(&a.inv)
		a.sendInventory(ctx)
		if err != nil {
			msg := err.Error()
			a.send(ctx, protocol.TypeCommandResult, protocol.CommandResult{CommandID: id, DurationMs: time.Since(start).Milliseconds(), Status: "failed", Error: &msg})
			return
		}
		a.send(ctx, protocol.TypeCommandOutput, protocol.CommandOutput{CommandID: id, Stream: "stdout", Seq: 0, Chunk: out})
		code := int64(0)
		a.send(ctx, protocol.TypeCommandResult, protocol.CommandResult{CommandID: id, ExitCode: &code, DurationMs: time.Since(start).Milliseconds(), Status: "succeeded"})
		return
	}
	a.send(ctx, protocol.TypeCommandOutput, protocol.CommandOutput{CommandID: id, Stream: "stdout", Seq: 0,
		Chunk: fmt.Sprintf("[%s] %s %s as %s\n", a.hostname, c.Kind, string(c.Args), c.RunAs)})
	code := int64(0)
	a.send(ctx, protocol.TypeCommandResult, protocol.CommandResult{CommandID: id, ExitCode: &code, DurationMs: time.Since(start).Milliseconds(), Status: "succeeded"})
	if c.Kind == "refreshInventory" || c.Kind == "checkUpdates" {
		a.sendInventory(ctx)
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// pairFakeAdmin pairs a throwaway software P-256 key as an admin Mac. It shows
// up as pending in the admin app (Settings → Hubs → Admins), where a real Mac
// can approve it with Touch ID and remove it again. The key is not kept: this
// fake Mac can't sign anything; it only exercises approval.
func pairFakeAdmin(hub, code, name string) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		return err
	}
	raw := elliptic.Marshal(elliptic.P256(), k.X, k.Y)
	body, _ := json.Marshal(protocol.PairRequest{Code: code, AdminPublicKey: base64.StdEncoding.EncodeToString(raw), DeviceName: name})
	resp, err := client.Post(hub+"/api/v1/pair", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var pr protocol.PairResponse
	if resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("hub answered %d: %s", resp.StatusCode, msg)
	}
	json.NewDecoder(resp.Body).Decode(&pr)
	fmt.Printf("paired %q as an admin Mac (key %s)\n", name, signing.KeyID(raw))
	if pr.Approved {
		fmt.Println("It was approved automatically (the hub had no admin Mac yet).")
	} else {
		fmt.Println("It's pending: approve or decline it in the admin app (Settings → Hubs → Admins).")
	}
	return nil
}

// sendProcesses answers a process list request (SPEC §29) with a plausible list.
func (a *agent) sendProcesses(ctx context.Context, requestID string) {
	names := []struct{ name, user, cmd string }{
		{"launchd", "root", "/sbin/launchd"}, {"paddock", "root", "/usr/local/bin/paddock agent run"},
		{"WindowServer", "_windowserver", "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer -daemon"},
		{"Xcode", "dev", "/Applications/Xcode.app/Contents/MacOS/Xcode"}, {"Safari", "dev", "/Applications/Safari.app/Contents/MacOS/Safari"},
		{"mds_stores", "root", "/System/Library/Frameworks/CoreServices.framework/Frameworks/Metadata.framework/Support/mds_stores"},
		{"sshd", "root", "/usr/sbin/sshd -i"}, {"zsh", "dev", "-zsh"},
	}
	l := protocol.ProcessList{RequestID: requestID, SampledAt: time.Now().UTC()}
	for i := 0; i < 40; i++ {
		n := names[i%len(names)]
		state, cpu := protocol.ProcSleeping, 0.0
		if a.rng.IntN(8) == 0 {
			state, cpu = protocol.ProcRunning, float64(a.rng.IntN(900))/10
		}
		if i == 39 {
			state, cpu = protocol.ProcZombie, 0
		}
		start := a.bootTime.Add(time.Duration(i) * time.Minute)
		l.Processes = append(l.Processes, protocol.ProcessInfo{PID: 100 + i*37, PPID: 1, Name: n.name, Command: n.cmd, User: n.user,
			State: state, CPUPercent: cpu, MemBytes: uint64(1+a.rng.IntN(800)) << 20, Threads: 1 + a.rng.IntN(30), StartedAt: &start})
	}
	users := map[string]bool{}
	for _, p := range l.Processes {
		users[p.User] = true
		l.Totals.CPUPercent += p.CPUPercent / 8
		switch p.State {
		case protocol.ProcRunning:
			l.Totals.Running++
		case protocol.ProcZombie:
			l.Totals.Zombie++
		default:
			l.Totals.Sleeping++
		}
	}
	l.Totals.Count, l.Totals.Users, l.Totals.Cores = len(l.Processes), len(users), 8
	l.Totals.CPUPercent = min(100, l.Totals.CPUPercent)
	_ = a.send(ctx, protocol.TypeProcessList, l)
}
