package api

import (
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/live"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestLiveWatchEndToEnd(t *testing.T) {
	h := newHarness(t)
	if code := h.do("POST", "/api/v1/live/watch", adminToken, protocol.LiveWatchRequest{MachineIDs: []string{}}, nil); code != 404 {
		t.Fatalf("without the manager: %d", code)
	}
	h.api.Live = &live.Manager{Send: h.api.Agents.Send, Connected: h.api.Agents.Connected, Now: h.clock.Now}

	enr := enrollMachine(t, h, "HW-L1")
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{AgentVersion: "0.4.2", Hostname: "web-01", OS: "linux", BootTime: time.Now()})
	var w protocol.Welcome
	readUntil(t, agent, protocol.TypeWelcome, &w)

	var resp protocol.LiveWatchResponse
	req := protocol.LiveWatchRequest{MachineIDs: []string{enr.AgentID, "aws:i-0123456789abcdef0", "01JNOSUCHMACHINE000000000"}, IntervalSec: 3}
	if code := h.do("POST", "/api/v1/live/watch", adminToken, req, &resp); code != 200 {
		t.Fatalf("watch: %d", code)
	}
	if len(resp.Watching) != 1 || resp.Watching[0] != enr.AgentID || resp.IntervalSec != 3 || resp.Seconds != 30 ||
		resp.Unavailable["aws:i-0123456789abcdef0"] != "no Paddock agent" || resp.Unavailable["01JNOSUCHMACHINE000000000"] != "no such machine" {
		t.Fatalf("response %+v", resp)
	}
	var lh protocol.LiveHeartbeat
	readUntil(t, agent, protocol.TypeLiveHeartbeat, &lh)
	if lh.Seconds != 30 || lh.IntervalSec != 3 {
		t.Fatalf("agent got %+v", lh)
	}
	// Closing the detail stops it.
	h.do("POST", "/api/v1/live/watch", adminToken, protocol.LiveWatchRequest{MachineIDs: []string{}}, nil)
	readUntil(t, agent, protocol.TypeLiveHeartbeat, &lh)
	if lh.Seconds != 0 {
		t.Fatalf("stop: %+v", lh)
	}
	for _, bad := range []int{1, 6} {
		if code := h.do("POST", "/api/v1/live/watch", adminToken, protocol.LiveWatchRequest{MachineIDs: []string{"x"}, IntervalSec: bad}, nil); code != 400 {
			t.Fatalf("interval %d: %d", bad, code)
		}
	}
	if code := h.do("POST", "/api/v1/live/watch", "", protocol.LiveWatchRequest{}, nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
}
