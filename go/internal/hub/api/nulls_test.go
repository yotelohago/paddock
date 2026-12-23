package api

import (
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/metrics"
	"github.com/yotelohago/paddock/go/internal/hub/svcstate"
	"github.com/yotelohago/paddock/go/internal/hub/traffic"
	"github.com/yotelohago/paddock/go/internal/jsontest"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Every client decodes a list or object field without omitempty as
// required and refuses null. The hub's responses, on a hub with as little
// as possible (a machine that sent an empty heartbeat, nothing else), must
// never carry null for one.
func TestAPIResponsesHaveNoNullLists(t *testing.T) {
	h, _, _ := loadTestHarness(t)
	h.api.MetricsHistory = &metrics.Recorder{Store: h.st, Now: h.clock.Now}
	h.api.TrafficHistory = &traffic.Aggregator{Store: h.st, Now: h.clock.Now}
	h.api.Vault = &VaultStore{Dir: t.TempDir()}
	tr := &svcstate.Tracker{}
	h.api.Views.Services, h.api.Agents.Services, h.api.Agents.Views.Services = tr, tr, tr
	owner := newSigner(t)
	pr := h.pair(t, owner, "Alex's Mac")
	enr := enrollMachine(t, h, "HW-NULLS")
	agent := h.dial("/agent/v1/connect", enr.AgentToken)
	defer agent.CloseNow()
	send(t, agent, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	var w protocol.Welcome
	readUntil(t, agent, protocol.TypeWelcome, &w)
	// An empty heartbeat: no interfaces, no services.
	send(t, agent, protocol.TypeHeartbeat, protocol.Heartbeat{Seq: 1, SampledAt: time.Now(), Net: &protocol.NetCounters{}})
	deadline := time.Now().Add(5 * time.Second)
	for tr.Get(enr.AgentID).Net == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if tr.Get(enr.AgentID).Net == nil {
		t.Fatal("the empty heartbeat never reached the hub")
	}
	if c, _, _ := h.vaultReq("PUT", pr.AdminToken, 0, fullVault(owner.keyID, nil)); c != 200 {
		t.Fatal("vault")
	}
	h.vaultReq("PUT", pr.AdminToken, 1, fullVault(owner.keyID, nil))
	id := enr.AgentID
	for path, v := range map[string]any{
		"/api/v1/machines":                           []protocol.Machine{},
		"/api/v1/machines/" + id:                     protocol.MachineDetail{},
		"/api/v1/machines/" + id + "/status-history": []protocol.StatusEvent{},
		"/api/v1/machines/" + id + "/traffic":        protocol.TrafficHistory{},
		"/api/v1/machines/" + id + "/metrics":        protocol.MetricsHistory{},
		"/api/v1/software?name=xx":                   []protocol.SoftwareMatch{},
		"/api/v1/enrollment-tokens":                  []protocol.EnrollmentTokenInfo{},
		"/api/v1/commands":                           []protocol.CommandRecord{},
		"/api/v1/audit":                              []protocol.AuditEntry{},
		"/api/v1/admin-keys":                         []protocol.AdminKey{},
		"/api/v1/admin-devices":                      protocol.AdminDevices{},
		"/api/v1/admin-devices/keysets":              protocol.KeySets{},
		"/api/v1/settings":                           protocol.HubSettings{},
		"/api/v1/tailscale":                          protocol.TailscaleStatus{},
		"/api/v1/alarm-rules":                        []protocol.AlarmRule{},
		"/api/v1/alarms":                             []protocol.Alarm{},
		"/api/v1/alarm-events":                       []protocol.AlarmEvent{},
		"/api/v1/notify-tokens":                      []protocol.MCPToken{},
		"/api/v1/notifications":                      []protocol.Notification{},
		"/api/v1/loadtests":                          protocol.LoadTestList{},
		"/api/v1/mcp-tokens":                         []protocol.MCPToken{},
		"/api/v1/proposals":                          []protocol.Proposal{},
		"/api/v1/wake-relays?machineId=" + id:        protocol.WakeRelays{},
		"/api/v1/secrets":                            []protocol.SecretAssignment{},
		"/api/v1/vault":                              protocol.VaultFile{},
		"/api/v1/vault/history":                      protocol.VaultHistory{},
	} {
		req, _ := http.NewRequest("GET", h.srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer "+pr.AdminToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Errorf("%s: %d %s", path, resp.StatusCode, b)
			continue
		}
		if !json.Valid(b) {
			t.Errorf("%s: not JSON", path)
			continue
		}
		if bad := jsontest.NullLists(v, b); len(bad) > 0 {
			t.Errorf("%s: null for %v in %s", path, bad, b)
		}
	}
}
