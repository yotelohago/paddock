package status

import (
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/clock"
)

func TestCompute(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 22, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { v := t0.Add(d); return &v }
	s := time.Second
	cfg := DefaultConfig()

	tests := []struct {
		name   string
		in     Input
		after  time.Duration // fake clock advance from t0
		want   State
		reason string
	}{
		{"never connected", Input{}, 0, NeverSeen, ReasonNeverConnected},
		{"just connected, no heartbeat yet", Input{Connected: true, ConnectedAt: at(0)}, 1 * s, Online, ReasonConnected},
		{"fresh heartbeat", Input{Connected: true, ConnectedAt: at(0), LastHeartbeatAt: at(15 * s)}, 20 * s, Online, ReasonHeartbeat},
		{"exactly at unresponsive threshold is online", Input{Connected: true, ConnectedAt: at(0), LastHeartbeatAt: at(0)}, 45 * s, Online, ReasonHeartbeat},
		{"heartbeat late -> unresponsive", Input{Connected: true, ConnectedAt: at(0), LastHeartbeatAt: at(0)}, 46 * s, Unresponsive, ReasonHeartbeatLate},
		{"connected, never heartbeat, late", Input{Connected: true, ConnectedAt: at(0)}, 60 * s, Unresponsive, ReasonHeartbeatLate},
		{"half-open socket past offline", Input{Connected: true, ConnectedAt: at(0), LastHeartbeatAt: at(0)}, 121 * s, Offline, ReasonHeartbeatTimeout},
		{"socket closed", Input{Connected: false, ConnectedAt: at(0), LastHeartbeatAt: at(10 * s)}, 11 * s, Offline, ReasonSocketClosed},
		{"socket closed within grace stays online", Input{ConnectedAt: at(0), LastHeartbeatAt: at(10 * s), DisconnectedAt: at(11 * s)}, 12 * s, Online, ReasonHeartbeat},
		{"socket closed after grace -> offline", Input{ConnectedAt: at(0), LastHeartbeatAt: at(10 * s), DisconnectedAt: at(11 * s)}, 14 * s, Offline, ReasonSocketClosed},
		{"grace does not hide a late heartbeat", Input{ConnectedAt: at(0), LastHeartbeatAt: at(0), DisconnectedAt: at(59 * s)}, 60 * s, Unresponsive, ReasonHeartbeatLate},
		{"socket closed long ago", Input{ConnectedAt: at(0), LastHeartbeatAt: at(0)}, 72 * time.Hour, Offline, ReasonSocketClosed},
		{"sleeping, socket still open", Input{Connected: true, ConnectedAt: at(0), LastHeartbeatAt: at(10 * s), LastPowerEvent: "willSleep", LastPowerEventAt: at(12 * s)}, 13 * s, Sleeping, ReasonWillSleep},
		{"sleeping, socket closed, much later", Input{ConnectedAt: at(0), LastHeartbeatAt: at(10 * s), LastPowerEvent: "willSleep", LastPowerEventAt: at(12 * s)}, 8 * time.Hour, Sleeping, ReasonWillSleep},
		{"woke: reconnect after sleep -> online", Input{Connected: true, ConnectedAt: at(5 * time.Minute), LastHeartbeatAt: at(10 * s), LastPowerEvent: "willSleep", LastPowerEventAt: at(12 * s)}, 5*time.Minute + s, Online, ReasonConnected},
		{"woke: heartbeat after sleep -> online", Input{Connected: true, ConnectedAt: at(0), LastHeartbeatAt: at(20 * s), LastPowerEvent: "willSleep", LastPowerEventAt: at(12 * s)}, 21 * s, Online, ReasonHeartbeat},
		{"didWake alone does not change state", Input{Connected: true, ConnectedAt: at(0), LastHeartbeatAt: at(0), LastPowerEvent: "didWake", LastPowerEventAt: at(1 * s)}, 2 * s, Online, ReasonHeartbeat},
		{"restarting", Input{ConnectedAt: at(0), LastHeartbeatAt: at(0), LastPowerEvent: "willRestart", LastPowerEventAt: at(1 * s)}, 2 * time.Minute, ShuttingDown, ReasonWillRestart},
		{"powering off", Input{Connected: true, ConnectedAt: at(0), LastHeartbeatAt: at(0), LastPowerEvent: "willPowerOff", LastPowerEventAt: at(1 * s)}, 2 * s, ShuttingDown, ReasonWillPowerOff},
		{"restart window boundary", Input{ConnectedAt: at(0), LastHeartbeatAt: at(0), LastPowerEvent: "willRestart", LastPowerEventAt: at(0)}, 5 * time.Minute, ShuttingDown, ReasonWillRestart},
		{"restart never came back -> offline", Input{ConnectedAt: at(0), LastHeartbeatAt: at(0), LastPowerEvent: "willRestart", LastPowerEventAt: at(0)}, 5*time.Minute + s, Offline, ReasonShutdownElapsed},
		{"back after restart -> online", Input{Connected: true, ConnectedAt: at(90 * s), LastHeartbeatAt: at(0), LastPowerEvent: "willRestart", LastPowerEventAt: at(1 * s)}, 91 * s, Online, ReasonConnected},
		{"heartbeat with no session record", Input{Connected: false, LastHeartbeatAt: at(0)}, s, Offline, ReasonSocketClosed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := clock.NewFake(t0)
			c.Advance(tt.after)
			got, reason := Compute(tt.in, c.Now(), cfg)
			if got != tt.want || reason != tt.reason {
				t.Fatalf("Compute = (%s, %s), want (%s, %s)", got, reason, tt.want, tt.reason)
			}
		})
	}
}

// TestUnplugTimeline follows acceptance criterion 1: unresponsive within 45s, offline within 120s.
func TestUnplugTimeline(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 22, 0, 0, 0, time.UTC)
	c := clock.NewFake(t0)
	in := Input{Connected: true, ConnectedAt: &t0, LastHeartbeatAt: &t0}
	cfg := DefaultConfig()
	var firstUnresponsive, firstOffline time.Duration
	for d := time.Duration(0); d <= 3*time.Minute; d += time.Second {
		c.Set(t0.Add(d))
		st, _ := Compute(in, c.Now(), cfg)
		if st == Unresponsive && firstUnresponsive == 0 {
			firstUnresponsive = d
		}
		if st == Offline && firstOffline == 0 {
			firstOffline = d
		}
	}
	if firstUnresponsive != 46*time.Second || firstOffline != 121*time.Second {
		t.Fatalf("unresponsive at %v, offline at %v", firstUnresponsive, firstOffline)
	}
}

func TestActivityFor(t *testing.T) {
	u := "alex"
	empty := ""
	tests := []struct {
		hb   bool
		user *string
		idle int64
		want Activity
	}{
		{false, &u, 0, ActivityUnknown},
		{true, nil, 0, NoUser},
		{true, &empty, 0, NoUser},
		{true, &u, 0, Active},
		{true, &u, 299, Active},
		{true, &u, 300, Idle},
		{true, &u, 3600, Idle},
		{true, &u, 3601, Away},
	}
	for _, tt := range tests {
		if got := ActivityFor(tt.hb, tt.user, tt.idle); got != tt.want {
			t.Errorf("ActivityFor(%v, %v, %d) = %s, want %s", tt.hb, tt.user, tt.idle, got, tt.want)
		}
	}
}

func TestReconstruct(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return t0.Add(time.Duration(m) * time.Minute) }
	hb := func(m int) Point { return Point{At: at(m), Event: "heartbeat"} }
	cfg := DefaultConfig()
	start, end := at(0), at(60)

	tests := []struct {
		name   string
		points []Point
		want   []Change
	}{
		{"no samples: stays unknown", nil, nil},
		{"data stops early -> offline after the last sample", []Point{hb(1), hb(2), hb(3)}, []Change{{at(1), Online}, {at(3).Add(cfg.OfflineAfter), Offline}}},
		{"heartbeats then silence -> offline", []Point{hb(1), hb(2)}, []Change{{at(1), Online}, {at(2).Add(cfg.OfflineAfter), Offline}}},
		{"sleep and wake", []Point{hb(1), {at(2), "willSleep"}, {at(30), "didWake"}, hb(30), hb(59)},
			[]Change{{at(1), Online}, {at(2), Sleeping}, {at(30), Online}, {at(30).Add(cfg.OfflineAfter), Offline}, {at(59), Online}}},
		{"gap in heartbeats", []Point{hb(1), hb(10), hb(59)},
			[]Change{{at(1), Online}, {at(1).Add(cfg.OfflineAfter), Offline}, {at(10), Online}, {at(10).Add(cfg.OfflineAfter), Offline}, {at(59), Online}}},
		{"restart that never returns", []Point{hb(1), {at(2), "willRestart"}},
			[]Change{{at(1), Online}, {at(2), ShuttingDown}, {at(2).Add(cfg.ShutdownWindow), Offline}}},
		{"points outside window ignored", []Point{{at(-5), "heartbeat"}, {at(61), "heartbeat"}}, nil},
		{"online until the window ends", []Point{hb(59)}, []Change{{at(59), Online}}},
		{"sleeping until the window ends", []Point{hb(1), {at(2), "willSleep"}}, []Change{{at(1), Online}, {at(2), Sleeping}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Reconstruct(tt.points, start, end, cfg)
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for i := range got {
				if !got[i].At.Equal(tt.want[i].At) || got[i].To != tt.want[i].To {
					t.Fatalf("change %d = %v, want %v", i, got[i], tt.want[i])
				}
			}
		})
	}
}
