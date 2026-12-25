package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Proposals (SPEC §20): an MCP client can propose a command; it shows up in
// the admin app, where a person reviews it and signs it with Touch ID or
// rejects it. Agents only run batches an admin key signed, so a token can
// never run anything itself.

const (
	// ProposalTTL is how long a proposal waits for a decision.
	ProposalTTL = 24 * time.Hour
	// MaxPendingPerToken bounds what one client can queue up for review.
	MaxPendingPerToken = 10
	maxProposalTargets = 50
	maxScript          = 64 << 10
	maxReason          = 1000
)

var proposalTools = []tool{
	{
		name: "propose_command", title: "Propose a command", scope: protocol.ScopeCommandsPropose, writes: true,
		description: "Proposes a command for a person to review in the Paddock app. Nothing runs unless they approve and sign it; " +
			"they may also reject it. Returns the proposal id: check it later with get_proposal. " +
			"Kinds: shell (needs script), refreshInventory, checkUpdates, installUpdates (labels or all, optional restart), reboot, shutdown, lockScreen. " +
			"Explain in reason why it's needed; the reviewer sees exactly what would run.",
		schema: obj(map[string]any{
			"machines":   map[string]any{"type": "array", "minItems": 1, "maxItems": maxProposalTargets, "items": str("machine id or name"), "description": "target machines (ids or names)"},
			"kind":       map[string]any{"type": "string", "enum": protocol.ProposalKinds},
			"script":     str("shell: the script to run"),
			"shell":      str("shell: interpreter, e.g. /bin/bash (default: the machine's sh, or PowerShell on Windows)"),
			"runAs":      str("shell: root (default), consoleUser or a user name"),
			"labels":     map[string]any{"type": "array", "items": str("update label"), "description": "installUpdates: which updates (from get_machine)"},
			"all":        map[string]any{"type": "boolean", "description": "installUpdates: all pending updates"},
			"restart":    map[string]any{"type": "boolean", "description": "installUpdates: restart afterwards if needed"},
			"timeoutSec": num("default 300", 10, 3600),
			"reason":     str("why this is needed, shown to the reviewer"),
		}, "machines", "kind", "reason"),
		run: proposeCommand,
	},
	{
		name: "get_proposal", title: "Proposal status", scope: protocol.ScopeCommandsPropose,
		description: "A proposal's status (pending, approved, rejected, expired) and, once approved, its commands' status and exit codes.",
		schema:      obj(map[string]any{"proposalId": str("proposal id")}, "proposalId"),
		run:         getProposal,
	},
}

type proposeArgs struct {
	Machines   []string `json:"machines"`
	Kind       string   `json:"kind"`
	Script     string   `json:"script"`
	Shell      string   `json:"shell"`
	RunAs      string   `json:"runAs"`
	Labels     []string `json:"labels"`
	All        bool     `json:"all"`
	Restart    bool     `json:"restart"`
	TimeoutSec int      `json:"timeoutSec"`
	Reason     string   `json:"reason"`
}

// commandArgs builds the batch args for a kind, exactly as the app signs them.
func (a proposeArgs) commandArgs() (json.RawMessage, string, error) {
	runAs := "root"
	var args map[string]any
	switch a.Kind {
	case protocol.KindShell:
		if strings.TrimSpace(a.Script) == "" {
			return nil, "", errors.New("shell needs a script")
		}
		if len(a.Script) > maxScript {
			return nil, "", fmt.Errorf("script: at most %d KB", maxScript>>10)
		}
		args = map[string]any{"script": a.Script}
		if a.Shell != "" {
			args["shell"] = a.Shell
		}
		if a.RunAs != "" {
			runAs = a.RunAs
		}
	case protocol.KindInstallUpdates:
		if !a.All && len(a.Labels) == 0 {
			return nil, "", errors.New("installUpdates needs labels or all")
		}
		args = map[string]any{"restart": a.Restart}
		if a.All {
			args["all"] = true
		} else {
			args["labels"] = a.Labels
		}
	default:
		if !slices.Contains(protocol.ProposalKinds, a.Kind) {
			return nil, "", fmt.Errorf("kind %q can't be proposed (allowed: %s)", a.Kind, strings.Join(protocol.ProposalKinds, ", "))
		}
		if a.Script != "" || a.Shell != "" || len(a.Labels) > 0 || a.All || a.Restart {
			return nil, "", fmt.Errorf("%s takes no script, shell, labels, all or restart", a.Kind)
		}
		args = map[string]any{}
	}
	if a.Kind != protocol.KindShell && a.RunAs != "" && a.RunAs != "root" {
		return nil, "", errors.New("runAs applies only to shell")
	}
	b, err := json.Marshal(args)
	return b, runAs, err
}

func proposeCommand(ctx context.Context, s *Server, c caller, raw json.RawMessage) (any, []string, error) {
	a, err := parse[proposeArgs](raw)
	if err != nil {
		return nil, nil, err
	}
	a.Reason = strings.TrimSpace(a.Reason)
	if a.Reason == "" || len(a.Reason) > maxReason {
		return nil, nil, fmt.Errorf("reason: 1 to %d characters", maxReason)
	}
	if len(a.Machines) == 0 || len(a.Machines) > maxProposalTargets {
		return nil, nil, fmt.Errorf("machines: 1 to %d", maxProposalTargets)
	}
	timeout := a.TimeoutSec
	if timeout == 0 {
		timeout = 300
	}
	if timeout < 10 || timeout > 3600 {
		return nil, nil, errors.New("timeoutSec: 10 to 3600")
	}
	args, runAs, err := a.commandArgs()
	if err != nil {
		return nil, nil, err
	}
	var ids []string
	var names []string
	for _, ref := range a.Machines {
		m, err := s.find(ctx, c, protocol.PermFleetView, ref)
		if err != nil {
			return nil, nil, err
		}
		if compactMachine(m).ReadOnly {
			return nil, nil, fmt.Errorf("%s has a read-only agent: it can't run commands", displayName(m))
		}
		if !slices.Contains(ids, m.ID) {
			ids = append(ids, m.ID)
			names = append(names, displayName(m))
		}
	}
	n, err := s.Store.CountPendingProposals(ctx, c.id)
	if err != nil {
		return nil, nil, err
	}
	if n >= MaxPendingPerToken {
		return nil, ids, fmt.Errorf("this token already has %d proposals waiting for review; wait for a decision", n)
	}
	now := s.Clock.Now()
	p := store.Proposal{ID: protocol.NewULID(now), TokenID: c.id, TokenName: c.name, MachineIDs: ids, Kind: a.Kind, Args: args,
		RunAs: runAs, TimeoutSec: timeout, Reason: a.Reason, Status: protocol.ProposalPending, CreatedAt: now, ExpiresAt: now.Add(ProposalTTL)}
	if err := s.Store.CreateProposal(ctx, p); err != nil {
		return nil, ids, err
	}
	if s.Bus != nil {
		s.Bus.Publish(protocol.TypeProposalChanged, p)
	}
	return map[string]any{
		"proposalId": p.ID, "status": p.Status, "machines": names, "expiresAt": p.ExpiresAt,
		"note": "Waiting for a person to review it in the Paddock app. Nothing has run. Check with get_proposal; don't ask the user to approve it in chat.",
	}, ids, nil
}

func getProposal(ctx context.Context, s *Server, c caller, raw json.RawMessage) (any, []string, error) {
	a, err := parse[struct {
		ProposalID string `json:"proposalId"`
	}](raw)
	if err != nil {
		return nil, nil, err
	}
	p, err := s.Store.GetProposal(ctx, a.ProposalID)
	// Only the token's own proposals: one client can't watch another's.
	if errors.Is(err, store.ErrNotFound) || (err == nil && p.TokenID != c.id) {
		return nil, nil, errors.New("no such proposal")
	} else if err != nil {
		return nil, nil, err
	}
	out := map[string]any{"proposalId": p.ID, "status": p.Status, "kind": p.Kind, "machineIds": p.MachineIDs,
		"createdAt": p.CreatedAt, "expiresAt": p.ExpiresAt}
	if p.DecidedAt != nil {
		out["decidedAt"] = p.DecidedAt
	}
	if p.Note != nil {
		out["note"] = *p.Note
	}
	if p.BatchID != nil {
		cmds, err := s.Store.ListCommands(ctx, store.CommandFilter{BatchID: *p.BatchID, Limit: maxProposalTargets})
		if err != nil {
			return nil, nil, err
		}
		type cmd struct {
			CommandID string  `json:"commandId"`
			MachineID string  `json:"machineId"`
			Status    string  `json:"status"`
			ExitCode  *int64  `json:"exitCode,omitempty"`
			Error     *string `json:"error,omitempty"`
		}
		list := []cmd{}
		for _, x := range cmds {
			list = append(list, cmd{x.ID, x.MachineID, x.Status, x.ExitCode, x.Error})
		}
		out["commands"] = list
		if c.has(protocol.ScopeCommandsRead) {
			out["hint"] = "get_command shows each command's output."
		}
	}
	return out, p.MachineIDs, nil
}
