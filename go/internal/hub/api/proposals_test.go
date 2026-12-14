package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/mcp"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// mcpCall calls one MCP tool and returns its structured result or error text.
func mcpCall(t *testing.T, url, token, tool string, args any) (map[string]any, string) {
	t.Helper()
	a, _ := json.Marshal(args)
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + string(a) + `}}`
	req, _ := http.NewRequest("POST", url+"/mcp", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var r struct {
		Result struct {
			IsError    bool `json:"isError"`
			Content    []struct{ Text string }
			Structured struct {
				Result map[string]any `json:"result"`
			} `json:"structuredContent"`
		}
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		t.Fatalf("%s: %v (HTTP %d)", tool, err, resp.StatusCode)
	}
	if r.Result.IsError {
		return nil, r.Result.Content[0].Text
	}
	return r.Result.Structured.Result, ""
}

func TestMCPProposals(t *testing.T) {
	h := newHarness(t)
	h.api.MCP = &mcp.Server{Store: h.st, Views: h.api.Views, Settings: h.api.Settings, Clock: h.clock, Bus: h.api.Bus, Version: "test"}
	srv := httptest.NewServer(h.api.Routes())
	defer srv.Close()

	signer := newSigner(t)
	var pr protocol.PairResponse
	if c := h.do("POST", "/api/v1/pair", "", protocol.PairRequest{Code: h.pairingCode(t), AdminPublicKey: signer.pub, DeviceName: "Test Mac"}, &pr); c != 201 {
		t.Fatalf("pair %d", c)
	}
	m1 := enrollMachine(t, h, "HW-1")
	m2 := enrollMachine(t, h, "HW-2")

	token := func(name string, scopes ...string) protocol.MCPTokenCreated {
		var tc protocol.MCPTokenCreated
		if c := h.do("POST", "/api/v1/mcp-tokens", adminToken, protocol.MCPTokenRequest{Name: name, Scopes: scopes, ExpiresInDays: 7}, &tc); c != 201 {
			t.Fatalf("token %d", c)
		}
		return tc
	}
	reader := token("reader", protocol.ScopeMachinesRead)
	proposer := token("proposer", protocol.ScopeMachinesRead, protocol.ScopeCommandsPropose)
	other := token("other", protocol.ScopeCommandsPropose)

	// Without the scope: refused.
	if _, e := mcpCall(t, srv.URL, reader.Token, "propose_command", map[string]any{"machines": []string{"HW-1"}, "kind": "reboot", "reason": "x"}); !strings.Contains(e, "commands:propose") {
		t.Fatalf("reader proposed: %q", e)
	}
	// Kinds that change access or agent config can't be proposed.
	for _, k := range []string{"installSSHKey", "setConfig", "resetConfig", "limaCtl"} {
		if _, e := mcpCall(t, srv.URL, proposer.Token, "propose_command", map[string]any{"machines": []string{"HW-1"}, "kind": k, "reason": "x"}); e == "" {
			t.Fatalf("%s accepted", k)
		}
	}
	if _, e := mcpCall(t, srv.URL, proposer.Token, "propose_command", map[string]any{"machines": []string{"HW-1"}, "kind": "shell", "reason": "x"}); !strings.Contains(e, "script") {
		t.Fatalf("shell without script: %q", e)
	}

	evs := h.dial("/api/v1/events", pr.AdminToken)
	defer evs.CloseNow()
	time.Sleep(50 * time.Millisecond)

	res, e := mcpCall(t, srv.URL, proposer.Token, "propose_command", map[string]any{
		"machines": []string{"HW-1", "HW-2"}, "kind": "shell", "script": "df -h /", "runAs": "alex", "timeoutSec": 120, "reason": "Check disk space."})
	if e != "" {
		t.Fatal(e)
	}
	id, _ := res["proposalId"].(string)
	var ev protocol.Proposal
	nextEvent(t, evs, protocol.TypeProposalChanged, &ev)
	if ev.ID != id || ev.Status != protocol.ProposalPending || ev.TokenName != "proposer" {
		t.Fatalf("event %+v", ev)
	}

	var pending []protocol.Proposal
	h.do("GET", "/api/v1/proposals?status=pending", pr.AdminToken, nil, &pending)
	if len(pending) != 1 || pending[0].ID != id || len(pending[0].MachineIDs) != 2 || pending[0].RunAs != "alex" {
		t.Fatalf("pending %+v", pending)
	}
	p := pending[0]

	// Another token can't see it.
	if _, e := mcpCall(t, srv.URL, other.Token, "get_proposal", map[string]any{"proposalId": id}); e == "" {
		t.Fatal("other token read the proposal")
	}

	now := h.clock.Now()
	batch := func(batchID string, args string, runAs string, machines ...string) protocol.CommandsRequest {
		var targets []protocol.Target
		for i, m := range machines {
			targets = append(targets, protocol.Target{MachineID: m, CommandID: batchID + "-" + string(rune('A'+i))})
		}
		pl := protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: batchID, HubID: testHubID, Targets: targets, Kind: "shell",
			Args: json.RawMessage(args), RunAs: runAs, TimeoutSec: 120, IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute)}
		return protocol.CommandsRequest{Batch: signer.sign(t, pl), ProposalID: id}
	}
	// A batch that differs from the proposal is refused.
	for name, req := range map[string]protocol.CommandsRequest{
		"script":   batch("BX1", `{"script":"rm -rf /"}`, "alex", m1.AgentID, m2.AgentID),
		"runAs":    batch("BX2", string(p.Args), "root", m1.AgentID, m2.AgentID),
		"machines": batch("BX3", string(p.Args), "alex", m1.AgentID),
	} {
		if c := h.do("POST", "/api/v1/commands", pr.AdminToken, req, nil); c != 400 {
			t.Fatalf("%s mismatch: %d", name, c)
		}
	}
	// The matching batch approves it.
	if c := h.do("POST", "/api/v1/commands", pr.AdminToken, batch("B1", string(p.Args), "alex", m2.AgentID, m1.AgentID), nil); c != 201 {
		t.Fatalf("approve %d", c)
	}
	var got protocol.Proposal
	h.do("GET", "/api/v1/proposals/"+id, pr.AdminToken, nil, &got)
	if got.Status != protocol.ProposalApproved || got.BatchID == nil || *got.BatchID != "B1" || got.DecidedBy == nil {
		t.Fatalf("after approve %+v", got)
	}
	// Once only.
	if c := h.do("POST", "/api/v1/commands", pr.AdminToken, batch("B2", string(p.Args), "alex", m1.AgentID, m2.AgentID), nil); c != 409 {
		t.Fatalf("second approval %d", c)
	}
	res, e = mcpCall(t, srv.URL, proposer.Token, "get_proposal", map[string]any{"proposalId": id})
	if e != "" || res["status"] != "approved" || len(res["commands"].([]any)) != 2 {
		t.Fatalf("get_proposal %v %q", res, e)
	}

	// Reject, with a note the client sees.
	res, _ = mcpCall(t, srv.URL, proposer.Token, "propose_command", map[string]any{"machines": []string{m1.AgentID}, "kind": "reboot", "reason": "Kernel update."})
	id2 := res["proposalId"].(string)
	if c := h.do("POST", "/api/v1/proposals/"+id2+"/reject", pr.AdminToken, protocol.ProposalRejection{Note: "Not now."}, nil); c != 200 {
		t.Fatalf("reject %d", c)
	}
	if c := h.do("POST", "/api/v1/proposals/"+id2+"/reject", pr.AdminToken, protocol.ProposalRejection{}, nil); c != 409 {
		t.Fatalf("reject twice %d", c)
	}
	res, _ = mcpCall(t, srv.URL, proposer.Token, "get_proposal", map[string]any{"proposalId": id2})
	if res["status"] != "rejected" || res["note"] != "Not now." {
		t.Fatalf("rejected %v", res)
	}

	// Expiry.
	res, _ = mcpCall(t, srv.URL, proposer.Token, "propose_command", map[string]any{"machines": []string{"HW-1"}, "kind": "checkUpdates", "reason": "Weekly."})
	id3 := res["proposalId"].(string)
	h.clock.Advance(mcp.ProposalTTL + time.Minute)
	h.cmds.Expire(t.Context())
	h.do("GET", "/api/v1/proposals/"+id3, pr.AdminToken, nil, &got)
	if got.Status != protocol.ProposalExpired {
		t.Fatalf("expiry %+v", got)
	}

	// At most MaxPendingPerToken waiting; revoking the token rejects them.
	for i := 0; i < mcp.MaxPendingPerToken; i++ {
		if _, e := mcpCall(t, srv.URL, proposer.Token, "propose_command", map[string]any{"machines": []string{"HW-1"}, "kind": "lockScreen", "reason": "r"}); e != "" {
			t.Fatal(e)
		}
	}
	if _, e := mcpCall(t, srv.URL, proposer.Token, "propose_command", map[string]any{"machines": []string{"HW-1"}, "kind": "lockScreen", "reason": "r"}); !strings.Contains(e, "waiting") {
		t.Fatalf("over the limit: %q", e)
	}
	h.do("DELETE", "/api/v1/mcp-tokens/"+proposer.Info.ID, adminToken, nil, nil)
	h.do("GET", "/api/v1/proposals?status=pending", pr.AdminToken, nil, &pending)
	if len(pending) != 0 {
		t.Fatalf("pending after revoke: %d", len(pending))
	}
}
