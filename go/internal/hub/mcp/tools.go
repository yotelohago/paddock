package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/commands"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

type tool struct {
	name, title, description string
	scope                    string
	// writes: the tool changes hub state (a proposal), not machines.
	writes bool
	schema map[string]any
	// run returns the result and the machine ids it concerns (for the audit).
	run func(ctx context.Context, s *Server, c caller, args json.RawMessage) (any, []string, error)
}

func obj(props map[string]any, required ...string) map[string]any {
	o := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		o["required"] = required
	}
	return o
}

func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func num(desc string, minV, maxV int) map[string]any {
	return map[string]any{"type": "integer", "description": desc, "minimum": minV, "maximum": maxV}
}

func parse[T any](args json.RawMessage) (T, error) {
	var v T
	if err := json.Unmarshal(args, &v); err != nil {
		return v, fmt.Errorf("invalid arguments: %v", err)
	}
	return v, nil
}

var tools = []tool{
	{
		name: "list_machines", title: "List machines", scope: protocol.ScopeMachinesRead,
		description: "Machines on this hub with status, OS, last seen, pending updates and disk free. Filter by text (name, hostname, tag), status or tag.",
		schema: obj(map[string]any{
			"query":  str("matches name, hostname or tag (case-insensitive)"),
			"status": map[string]any{"type": "string", "enum": []string{"online", "unresponsive", "sleeping", "shuttingDown", "offline", "neverSeen"}},
			"tag":    str("only machines with this tag"),
		}),
		run: listMachines,
	},
	{
		name: "get_machine", title: "Machine details", scope: protocol.ScopeMachinesRead,
		description: "One machine's details by id or name; with the inventory:read scope also its inventory (hardware, OS, disks, network, updates, software, services).",
		schema:      obj(map[string]any{"machine": str("machine id or name"), "includeInventory": map[string]any{"type": "boolean", "default": true}}, "machine"),
		run:         getMachine,
	},
	{
		name: "fleet_summary", title: "Fleet summary", scope: protocol.ScopeMachinesRead,
		description: "Counts by status, machines needing updates, low disk (under 10% free), agents not seen for a week, read-only agents, firing alarms.",
		schema:      obj(map[string]any{}),
		run:         fleetSummary,
	},
	{
		name: "hub_settings", title: "Hub settings", scope: protocol.ScopeMachinesRead,
		description: "The hub's thresholds and history retention settings, and its version.",
		schema:      obj(map[string]any{}),
		run: func(_ context.Context, s *Server, _ caller, _ json.RawMessage) (any, []string, error) {
			return map[string]any{"settings": s.Settings.Get(), "version": s.Version}, nil, nil
		},
	},
	{
		name: "status_history", title: "Status history and uptime", scope: protocol.ScopeHistoryRead,
		description: "A machine's status changes (online, offline, sleeping…) over the last hours, with the share of time online.",
		schema:      obj(map[string]any{"machine": str("machine id or name"), "hours": num("window, default 24", 1, 24*30)}, "machine"),
		run:         statusHistory,
	},
	{
		name: "list_commands", title: "Command history", scope: protocol.ScopeCommandsRead,
		description: "Commands run through Paddock (newest first): kind, arguments, who signed them, status and exit code. Optionally for one machine.",
		schema:      obj(map[string]any{"machine": str("machine id or name (optional)"), "limit": num("default 20", 1, 100)}),
		run:         listCommands,
	},
	{
		name: "get_command", title: "Command output", scope: protocol.ScopeCommandsRead,
		description: "One command's record with its standard output and error (up to 64 KB each).",
		schema:      obj(map[string]any{"commandId": str("command id")}, "commandId"),
		run:         getCommand,
	},
	{
		name: "audit_log", title: "Audit log", scope: protocol.ScopeAuditRead,
		description: "The hub's audit log, newest first: pairing, approvals, commands, rule changes, vault and secret events (never values).",
		schema:      obj(map[string]any{"limit": num("default 50", 1, 200)}),
		run:         auditLog,
	},
}

// machine is what list_machines returns per machine (compact).
type machine struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Hostname       string     `json:"hostname"`
	OS             string     `json:"os,omitempty"`
	OSVersion      string     `json:"osVersion,omitempty"`
	Kind           string     `json:"kind"`
	Status         string     `json:"status"`
	LastSeenAt     *time.Time `json:"lastSeenAt,omitempty"`
	Tags           []string   `json:"tags"`
	PendingUpdates int        `json:"pendingUpdates"`
	DiskFreePct    *float64   `json:"diskFreePercent,omitempty"`
	ReadOnly       bool       `json:"readOnlyAgent,omitempty"`
	AgentVersion   string     `json:"agentVersion,omitempty"`
}

func displayName(m protocol.Machine) string {
	if m.DisplayName != "" {
		return m.DisplayName
	}
	return m.Hostname
}

func diskPct(m protocol.Machine) *float64 {
	if m.DiskFreeBytes == nil || m.Summary.DiskTotalBytes == nil || *m.Summary.DiskTotalBytes <= 0 {
		return nil
	}
	p := float64(*m.DiskFreeBytes) * 100 / float64(*m.Summary.DiskTotalBytes)
	p = float64(int(p*10)) / 10
	return &p
}

func compactMachine(m protocol.Machine) machine {
	out := machine{ID: m.ID, Name: displayName(m), Hostname: m.Hostname, Kind: m.Kind, Status: m.Status, LastSeenAt: m.LastSeenAt,
		Tags: m.Tags, PendingUpdates: m.Summary.PendingUpdates, DiskFreePct: diskPct(m), ReadOnly: m.Summary.ReadOnly}
	if out.Tags == nil {
		out.Tags = []string{}
	}
	if m.OS != nil {
		out.OS = *m.OS
	}
	if m.OSVersion != nil {
		out.OSVersion = *m.OSVersion
	}
	if m.AgentVersion != nil {
		out.AgentVersion = *m.AgentVersion
	}
	return out
}

func (s *Server) machines(ctx context.Context) ([]protocol.Machine, error) {
	ms, err := s.Store.ListMachines(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.Machine, 0, len(ms))
	for _, m := range ms {
		v, err := s.Views.Machine(ctx, m)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return displayName(out[i]) < displayName(out[j]) })
	return out, nil
}

// visible: the machines the token sees with permission perm (SPEC §34.4).
func (s *Server) visible(ctx context.Context, c caller, perm string) ([]protocol.Machine, error) {
	ms, err := s.machines(ctx)
	if err != nil {
		return nil, err
	}
	seen := c.sees(perm)
	if seen.All {
		return ms, nil
	}
	out := ms[:0:0]
	for _, m := range ms {
		if seen.Has(m.ID) {
			out = append(out, m)
		}
	}
	return out, nil
}

// find resolves a machine the token sees with perm by id, then by exact
// name or hostname.
func (s *Server) find(ctx context.Context, c caller, perm, ref string) (protocol.Machine, error) {
	if ref == "" {
		return protocol.Machine{}, errors.New("machine is required")
	}
	ms, err := s.visible(ctx, c, perm)
	if err != nil {
		return protocol.Machine{}, err
	}
	var hits []protocol.Machine
	for _, m := range ms {
		if m.ID == ref {
			return m, nil
		}
		if displayName(m) == ref || m.Hostname == ref {
			hits = append(hits, m)
		}
	}
	switch len(hits) {
	case 1:
		return hits[0], nil
	case 0:
		return protocol.Machine{}, fmt.Errorf("no machine %q (use list_machines)", ref)
	}
	return protocol.Machine{}, fmt.Errorf("%d machines are called %q; use the id", len(hits), ref)
}

func listMachines(ctx context.Context, s *Server, c caller, args json.RawMessage) (any, []string, error) {
	a, err := parse[struct{ Query, Status, Tag string }](args)
	if err != nil {
		return nil, nil, err
	}
	ms, err := s.visible(ctx, c, protocol.PermFleetView)
	if err != nil {
		return nil, nil, err
	}
	out := []machine{}
	for _, m := range ms {
		if a.Status != "" && m.Status != a.Status {
			continue
		}
		if a.Tag != "" && !hasTag(m.Tags, a.Tag) {
			continue
		}
		if a.Query != "" && !contains(displayName(m), a.Query) && !contains(m.Hostname, a.Query) && !anyTag(m.Tags, a.Query) {
			continue
		}
		out = append(out, compactMachine(m))
	}
	return map[string]any{"count": len(out), "machines": out}, nil, nil
}

func hasTag(tags []string, t string) bool {
	for _, x := range tags {
		if x == t {
			return true
		}
	}
	return false
}

func anyTag(tags []string, q string) bool {
	for _, x := range tags {
		if contains(x, q) {
			return true
		}
	}
	return false
}

func getMachine(ctx context.Context, s *Server, c caller, args json.RawMessage) (any, []string, error) {
	a, err := parse[struct {
		Machine          string
		IncludeInventory *bool
	}](args)
	if err != nil {
		return nil, nil, err
	}
	m, err := s.find(ctx, c, protocol.PermFleetView, a.Machine)
	if err != nil {
		return nil, nil, err
	}
	out := map[string]any{"machine": m}
	if c.has(protocol.ScopeInventoryRead) && (a.IncludeInventory == nil || *a.IncludeInventory) {
		inv, err := s.Views.Inventory(ctx, m.ID)
		if err != nil {
			return nil, nil, err
		}
		if inv != nil {
			cp := *inv
			// Machine-secret keys and delivery state are not for LLMs.
			cp.SecretKeys, cp.Secrets = nil, nil
			out["inventory"] = cp
		}
	} else if !c.has(protocol.ScopeInventoryRead) {
		out["inventory"] = "not included: the token lacks inventory:read"
	}
	return out, []string{m.ID}, nil
}

func fleetSummary(ctx context.Context, s *Server, c caller, _ json.RawMessage) (any, []string, error) {
	ms, err := s.visible(ctx, c, protocol.PermFleetView)
	if err != nil {
		return nil, nil, err
	}
	now := s.Clock.Now()
	byStatus := map[string]int{}
	var updates, lowDisk, stale, readOnly []machine
	for _, m := range ms {
		byStatus[m.Status]++
		cm := compactMachine(m)
		if m.Summary.PendingUpdates > 0 {
			updates = append(updates, cm)
		}
		if p := diskPct(m); p != nil && *p < 10 {
			lowDisk = append(lowDisk, cm)
		}
		if m.LastSeenAt != nil && now.Sub(*m.LastSeenAt) > 7*24*time.Hour {
			stale = append(stale, cm)
		}
		if m.Summary.ReadOnly {
			readOnly = append(readOnly, cm)
		}
	}
	alarms, err := s.Store.ListAlarms(ctx)
	if err != nil {
		return nil, nil, err
	}
	firing := 0
	seen := c.sees(protocol.PermFleetView)
	for _, a := range alarms {
		if a.State == "firing" && seen.Has(a.MachineID) {
			firing++
		}
	}
	nz := func(l []machine) []machine {
		if l == nil {
			return []machine{}
		}
		return l
	}
	return map[string]any{"machines": len(ms), "byStatus": byStatus, "needUpdates": nz(updates), "lowDisk": nz(lowDisk),
		"notSeenForAWeek": nz(stale), "readOnlyAgents": len(readOnly), "firingAlarms": firing}, nil, nil
}

func statusHistory(ctx context.Context, s *Server, c caller, args json.RawMessage) (any, []string, error) {
	a, err := parse[struct {
		Machine string
		Hours   int
	}](args)
	if err != nil {
		return nil, nil, err
	}
	if a.Hours <= 0 {
		a.Hours = 24
	}
	a.Hours = min(a.Hours, 24*30)
	m, err := s.find(ctx, c, protocol.PermHistoryView, a.Machine)
	if err != nil {
		return nil, nil, err
	}
	now := s.Clock.Now()
	since := now.Add(-time.Duration(a.Hours) * time.Hour)
	evs, err := s.Store.ListStatusEvents(ctx, m.ID, since)
	if err != nil {
		return nil, nil, err
	}
	out := make([]protocol.StatusEvent, 0, len(evs))
	for _, e := range evs {
		out = append(out, protocol.StatusEvent{MachineID: e.MachineID, From: e.From, To: e.To, At: e.At, Reason: e.Reason})
	}
	return map[string]any{"machine": displayName(m), "machineId": m.ID, "since": since, "events": out,
		"onlinePercent": onlinePercent(evs, m.Status, since, now)}, []string{m.ID}, nil
}

// onlinePercent: share of [since, now] spent online, from the transitions
// (the state before the first one is that event's From).
func onlinePercent(evs []store.StatusEvent, current string, since, now time.Time) float64 {
	total := now.Sub(since)
	if total <= 0 {
		return 0
	}
	state, at := current, since
	if len(evs) > 0 {
		state = evs[0].From
	}
	var online time.Duration
	for _, e := range evs {
		if e.At.Before(since) {
			state = e.To
			continue
		}
		if state == "online" {
			online += e.At.Sub(at)
		}
		state, at = e.To, e.At
	}
	if state == "online" {
		online += now.Sub(at)
	}
	return float64(int(float64(online)/float64(total)*1000)) / 10
}

func listCommands(ctx context.Context, s *Server, c caller, args json.RawMessage) (any, []string, error) {
	a, err := parse[struct {
		Machine string
		Limit   int
	}](args)
	if err != nil {
		return nil, nil, err
	}
	if a.Limit <= 0 {
		a.Limit = 20
	}
	f := store.CommandFilter{Limit: min(a.Limit, 100)}
	var targets []string
	if a.Machine != "" {
		m, err := s.find(ctx, c, protocol.PermHistoryView, a.Machine)
		if err != nil {
			return nil, nil, err
		}
		f.MachineID = m.ID
		targets = []string{m.ID}
	}
	cmds, err := s.Store.ListCommands(ctx, f)
	if err != nil {
		return nil, nil, err
	}
	seen := c.sees(protocol.PermHistoryView)
	out := []protocol.CommandRecord{}
	for _, x := range cmds {
		if seen.Has(x.MachineID) {
			out = append(out, commands.Record(x))
		}
	}
	return map[string]any{"count": len(out), "commands": out}, targets, nil
}

const maxOutput = 64 << 10

func getCommand(ctx context.Context, s *Server, cl caller, args json.RawMessage) (any, []string, error) {
	a, err := parse[struct{ CommandID string }](args)
	if err != nil {
		return nil, nil, err
	}
	c, err := s.Store.GetCommand(ctx, a.CommandID)
	if errors.Is(err, store.ErrNotFound) || err == nil && !cl.sees(protocol.PermHistoryView).Has(c.MachineID) {
		return nil, nil, fmt.Errorf("no command %q", a.CommandID)
	} else if err != nil {
		return nil, nil, err
	}
	stdout, stderr, err := s.Store.GetOutput(ctx, c.ID)
	if err != nil {
		return nil, nil, err
	}
	cut := func(s string) (string, bool) {
		if len(s) > maxOutput {
			return s[:maxOutput], true
		}
		return s, false
	}
	so, st := cut(stdout)
	se, et := cut(stderr)
	return map[string]any{"command": commands.Record(c), "stdout": so, "stdoutCut": st, "stderr": se, "stderrCut": et},
		[]string{c.MachineID}, nil
}

func auditLog(ctx context.Context, s *Server, c caller, args json.RawMessage) (any, []string, error) {
	a, err := parse[struct{ Limit int }](args)
	if err != nil {
		return nil, nil, err
	}
	if a.Limit <= 0 {
		a.Limit = 50
	}
	entries, err := s.Store.ListAudit(ctx, min(a.Limit, 200))
	if err != nil {
		return nil, nil, err
	}
	// A token whose creator sees only some machines sees only entries
	// about them (as GET /api/v1/audit, SPEC §34.4).
	seen := c.sees(protocol.PermActivityView)
	isMachine := map[string]bool{}
	if !seen.All {
		ms, err := s.Store.ListMachines(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, m := range ms {
			isMachine[m.ID] = true
		}
	}
	out := []protocol.AuditEntry{}
	for _, e := range entries {
		t := e.Targets
		if t == nil {
			t = []string{}
		}
		if !seen.All && !onlySeen(seen, t, isMachine) {
			continue
		}
		out = append(out, protocol.AuditEntry{ID: e.ID, At: e.At, Actor: e.Actor, Action: e.Action, Targets: t, Kind: e.Kind, Args: e.Args, Summary: e.Summary})
	}
	return map[string]any{"count": len(out), "entries": out}, nil, nil
}

// onlySeen: an entry about at least one machine, each of them seen
// (targets that aren't machines don't count).
func onlySeen(seen protocol.MachineSet, targets []string, isMachine map[string]bool) bool {
	n := 0
	for _, t := range targets {
		if !isMachine[t] {
			continue
		}
		if !seen.Has(t) {
			return false
		}
		n++
	}
	return n > 0
}
