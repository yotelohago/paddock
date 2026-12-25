// Package commands is the hub side of signed commands (SPEC §4.5, §6, §10): it
// verifies admin-signed batches, stores and delivers them, relays cancels, records
// agent results and output, expires queued commands, and writes the audit log.
// The hub verifies signatures too, but agents never trust it: they verify again.
package commands

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/clock"
	"github.com/yotelohago/paddock/go/internal/hub/events"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

const maxTargets = 500

// Error is a client-facing error with an HTTP status.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

func bad(msg string, a ...any) error { return &Error{400, fmt.Sprintf(msg, a...)} }

type Service struct {
	Store store.Store
	Clock clock.Clock
	Bus   *events.Bus
	HubID string
	// Deliver sends a message to a connected agent; false if not connected.
	Deliver func(machineID, typ string, payload any) bool
}

// Keyring returns the approved, unrevoked admin keys.
func (s *Service) Keyring(ctx context.Context) (signing.Keyring, []store.AdminKey, error) {
	all, err := s.Store.ListAdminKeys(ctx)
	if err != nil {
		return nil, nil, err
	}
	var keys []protocol.AdminKey
	var rows []store.AdminKey
	for _, k := range all {
		if k.Approved && k.RevokedAt == nil {
			keys = append(keys, protocol.AdminKey{KeyID: k.KeyID, PublicKey: k.PublicKey, DeviceName: k.DeviceName})
			rows = append(rows, k)
		}
	}
	kr, err := signing.NewKeyring(keys)
	return kr, rows, err
}

// ApprovedKeys is what agents receive in welcome/enroll.
func (s *Service) ApprovedKeys(ctx context.Context) []protocol.AdminKey {
	_, rows, err := s.Keyring(ctx)
	if err != nil {
		slog.Error("admin keys", "err", err)
		return []protocol.AdminKey{}
	}
	out := []protocol.AdminKey{}
	for _, k := range rows {
		out = append(out, protocol.AdminKey{KeyID: k.KeyID, PublicKey: k.PublicKey, DeviceName: k.DeviceName, Role: roleOf(k)})
	}
	return out
}

// roleOf: a key's role as the hub stores it from the latest signed set; an
// approved key without one (no signed set yet) is owner. This list goes out
// unsigned (welcome, enroll), for display: agents ignore its roles and take
// them only from a signed key set.
func roleOf(k store.AdminKey) string {
	if k.Role == "" || k.Role == protocol.RoleOwner {
		return ""
	}
	return k.Role
}

// SignerRole is the role of an approved key ("", false: not approved).
func SignerRole(keys []store.AdminKey, keyID string) (string, bool) {
	for _, k := range keys {
		if k.KeyID == keyID {
			return protocol.EffectiveRole(k.Role), true
		}
	}
	return "", false
}

// SignerAccess is what an approved key may do: its role and access in the
// latest signed key set, groups resolved (SPEC §34.4; false: not approved).
func SignerAccess(keys []store.AdminKey, keyID string) (protocol.KeyAccess, bool) {
	for _, k := range keys {
		if k.KeyID == keyID {
			return protocol.KeyAccess{Role: protocol.EffectiveRole(k.Role), Access: k.Access}, true
		}
	}
	return protocol.KeyAccess{Role: "-"}, false
}

// CheckTargets: the signer may run kind on every target (SPEC §34.2,
// §34.4). Agents are the gate; the hub refuses early what they would
// reject, so the app gets a clear answer: the role's message for a key
// without access, else the machines no grant covers (the whole batch is
// refused, nothing stored).
func CheckTargets(k protocol.KeyAccess, kind string, args json.RawMessage, machineIDs []string) error {
	if k.Access == nil {
		if ok, _ := k.AllowsCommand(kind, args, ""); !ok {
			class := protocol.CommandClass(kind, args)
			return &Error{403, fmt.Sprintf("role: the signer's role (%s) can't run %s commands (%s)", protocol.EffectiveRole(k.Role), class, kind)}
		}
		return nil
	}
	var denied []string
	for _, id := range machineIDs {
		if ok, _ := k.AllowsCommand(kind, args, id); !ok {
			denied = append(denied, id)
		}
	}
	if len(denied) > 0 {
		return &Error{403, fmt.Sprintf("access: the signer has no grant of %s on %s", protocol.CommandPermission(kind, args), strings.Join(denied, ", "))}
	}
	return nil
}

func actorFor(keys []store.AdminKey, keyID string) string {
	for _, k := range keys {
		if k.KeyID == keyID {
			return fmt.Sprintf("%s (%s)", k.DeviceName, keyID[:8])
		}
	}
	return keyID
}

// Create verifies a signed batch and stores/delivers one command per target.
func (s *Service) Create(ctx context.Context, req protocol.CommandsRequest) (protocol.CommandsResponse, error) {
	kr, keys, err := s.Keyring(ctx)
	if err != nil {
		return protocol.CommandsResponse{}, err
	}
	p, err := kr.VerifyBatch(req.Batch)
	switch {
	case errors.Is(err, signing.ErrUnknownKey):
		return protocol.CommandsResponse{}, &Error{403, "batch is signed by a key that is not an approved admin key"}
	case err != nil:
		return protocol.CommandsResponse{}, &Error{403, "invalid batch signature: " + err.Error()}
	}
	// Roles and access (SPEC §34.2, §34.4), checked on every target.
	signer, _ := SignerAccess(keys, req.Batch.KeyID)
	targets := make([]string, len(p.Targets))
	for i, t := range p.Targets {
		targets[i] = t.MachineID
	}
	if err := CheckTargets(signer, p.Kind, p.Args, targets); err != nil {
		return protocol.CommandsResponse{}, err
	}
	now := s.Clock.Now()
	if p.HubID != s.HubID {
		return protocol.CommandsResponse{}, bad("batch is for a different hub")
	}
	if r := signing.CheckWindow(p.IssuedAt, p.ExpiresAt, now); r != "" {
		return protocol.CommandsResponse{}, bad("batch %s", r)
	}
	if len(p.Targets) > maxTargets {
		return protocol.CommandsResponse{}, bad("at most %d targets per batch", maxTargets)
	}
	args := p.Args
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	// Agents check updateAgent args again; the hub refuses a bad one early.
	var update *protocol.UpdateAgentArgs
	if p.Kind == protocol.KindUpdateAgent {
		u, err := protocol.ParseUpdateAgentArgs(args, protocol.UpdateDownloadPrefix())
		if err != nil {
			return protocol.CommandsResponse{}, bad("updateAgent: %v", err)
		}
		update = &u
	}
	// Agents check container args again; the hub refuses bad ones early.
	var container *protocol.ContainerArgs
	if p.Kind == protocol.KindContainer {
		c, err := protocol.ParseContainerArgs(args)
		if err != nil {
			return protocol.CommandsResponse{}, bad("container: %v", err)
		}
		container = &c
	}
	if req.ProposalID != "" {
		if _, err := s.checkProposal(ctx, req.ProposalID, p); err != nil {
			return protocol.CommandsResponse{}, err
		}
	}
	actor := actorFor(keys, req.Batch.KeyID)
	seenM, seenC := map[string]bool{}, map[string]bool{}
	var cmds []store.Command
	connected := map[string]bool{}
	for _, t := range p.Targets {
		if t.MachineID == "" || t.CommandID == "" || seenM[t.MachineID] || seenC[t.CommandID] {
			return protocol.CommandsResponse{}, bad("targets must have unique machineId and commandId")
		}
		seenM[t.MachineID], seenC[t.CommandID] = true, true
		m, err := s.Store.GetMachine(ctx, t.MachineID)
		if errors.Is(err, store.ErrNotFound) {
			return protocol.CommandsResponse{}, bad("unknown machine %s", t.MachineID)
		} else if err != nil {
			return protocol.CommandsResponse{}, err
		}
		c := store.Command{ID: t.CommandID, BatchID: p.BatchID, MachineID: t.MachineID, Kind: p.Kind, Args: args,
			RunAs: p.RunAs, TimeoutSec: p.TimeoutSec, Status: protocol.CmdQueued, Actor: actor, CreatedAt: now}
		switch {
		case m.Connected():
			connected[t.MachineID] = true
		case req.QueueIfOffline:
			until := p.ExpiresAt
			c.QueuedUntil = &until
		default:
			c.Status = protocol.CmdFailed
			msg := "machineOffline"
			c.Error, c.FinishedAt = &msg, &now
		}
		cmds = append(cmds, c)
	}
	b := store.Batch{BatchID: p.BatchID, Payload: req.Batch.Payload, KeyID: req.Batch.KeyID, Signature: req.Batch.Signature,
		Kind: p.Kind, Actor: actor, QueueIfOffline: req.QueueIfOffline, CreatedAt: now, ExpiresAt: p.ExpiresAt}
	if err := s.Store.CreateBatch(ctx, b, cmds); errors.Is(err, store.ErrDuplicate) {
		return protocol.CommandsResponse{}, &Error{409, "batch or command id already used"}
	} else if err != nil {
		return protocol.CommandsResponse{}, err
	}
	// Deliver to connected machines now; others stay queued or failed.
	queued := 0
	for i, c := range cmds {
		if c.Status == protocol.CmdQueued && connected[c.MachineID] {
			if s.Deliver(c.MachineID, protocol.TypeCommand, protocol.Command{CommandID: c.ID, Batch: req.Batch}) {
				if u, err := s.Store.UpdateCommand(ctx, c.ID, sentIfQueued); err == nil {
					cmds[i] = u
				} else if u, err := s.Store.GetCommand(ctx, c.ID); err == nil {
					cmds[i] = u
				}
				continue
			}
			if !req.QueueIfOffline { // disconnected in between
				cmds[i], _ = s.fail(ctx, c.ID, "machineOffline")
				continue
			}
		}
		if cmds[i].Status == protocol.CmdQueued {
			queued++
		}
	}
	summary := fmt.Sprintf("%d targets, %d queued", len(cmds), queued)
	if update != nil {
		summary = fmt.Sprintf("update agent to %s (%s), %s", update.Version, update.Artifact, summary)
	}
	if container != nil {
		summary = fmt.Sprintf("%s on %s, %s", container.Describe(), container.Engine, summary)
	}
	kind := p.Kind
	if err := s.Store.AddAudit(ctx, store.Audit{At: now, Actor: actor, Action: "commands.create", Targets: keysOf(seenM), Kind: &kind, Args: args, Summary: &summary}); err != nil {
		slog.Error("audit", "err", err)
	}
	if req.ProposalID != "" {
		s.approved(ctx, req.ProposalID, actor, p.BatchID)
	}
	resp := protocol.CommandsResponse{BatchID: p.BatchID, Commands: make([]protocol.CommandRecord, len(cmds))}
	for i, c := range cmds {
		resp.Commands[i] = Record(c)
		s.publish(c)
	}
	slog.Info("command batch", "batch", p.BatchID, "kind", p.Kind, "actor", actor, "summary", summary)
	return resp, nil
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func (s *Service) fail(ctx context.Context, id, msg string) (store.Command, error) {
	now := s.Clock.Now()
	return s.Store.UpdateCommand(ctx, id, func(c *store.Command) error {
		c.Status, c.Error, c.FinishedAt = protocol.CmdFailed, &msg, &now
		return nil
	})
}

// Cancel verifies a signed cancel and relays it (or cancels a queued command locally).
func (s *Service) Cancel(ctx context.Context, id string, signed protocol.Signed) (protocol.CommandRecord, error) {
	kr, keys, err := s.Keyring(ctx)
	if err != nil {
		return protocol.CommandRecord{}, err
	}
	p, err := kr.VerifyCancel(signed)
	if err != nil {
		return protocol.CommandRecord{}, &Error{403, "invalid cancel signature: " + err.Error()}
	}
	now := s.Clock.Now()
	if p.CommandID != id || p.HubID != s.HubID {
		return protocol.CommandRecord{}, bad("cancel does not match this command or hub")
	}
	if r := signing.CheckWindow(p.IssuedAt, p.ExpiresAt, now); r != "" {
		return protocol.CommandRecord{}, bad("cancel %s", r)
	}
	c, err := s.Store.GetCommand(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return protocol.CommandRecord{}, &Error{404, "command not found"}
	} else if err != nil {
		return protocol.CommandRecord{}, err
	}
	// A cancel needs the right to run the command there (agents check it too).
	if k, _ := SignerAccess(keys, signed.KeyID); CheckTargets(k, c.Kind, c.Args, []string{c.MachineID}) != nil {
		return protocol.CommandRecord{}, &Error{403, fmt.Sprintf("role: the signer's role (%s) or access can't cancel %s commands on this machine", protocol.EffectiveRole(k.Role), c.Kind)}
	}
	actor := actorFor(keys, signed.KeyID)
	s.Store.AddAudit(ctx, store.Audit{At: now, Actor: actor, Action: "commands.cancel", Targets: []string{c.MachineID}, Kind: &c.Kind})
	switch c.Status {
	case protocol.CmdQueued:
		msg := "cancelled before delivery"
		c, err = s.Store.UpdateCommand(ctx, id, func(x *store.Command) error {
			x.Status, x.Error, x.FinishedAt = protocol.CmdCancelled, &msg, &now
			return nil
		})
		if err == nil {
			s.publish(c)
		}
	case protocol.CmdSent, protocol.CmdRunning:
		if !s.Deliver(c.MachineID, protocol.TypeCancel, protocol.Cancel{CommandID: id, Cancel: signed}) {
			return Record(c), &Error{409, "machine is not connected"}
		}
	default:
		return Record(c), &Error{409, "command already finished"}
	}
	return Record(c), err
}

// DeliverQueued sends queued, unexpired commands to a machine that just connected.
func (s *Service) DeliverQueued(ctx context.Context, machineID string) {
	cmds, err := s.Store.ListCommands(ctx, store.CommandFilter{MachineID: machineID, Status: protocol.CmdQueued, Limit: 1000})
	if err != nil {
		slog.Error("queued commands", "err", err)
		return
	}
	now := s.Clock.Now()
	for i := len(cmds) - 1; i >= 0; i-- { // oldest first
		c := cmds[i]
		b, err := s.Store.GetBatch(ctx, c.BatchID)
		if err != nil || now.After(b.ExpiresAt) {
			continue // the expiry sweep will mark it
		}
		signed := protocol.Signed{Payload: b.Payload, KeyID: b.KeyID, Signature: b.Signature}
		if s.Deliver(machineID, protocol.TypeCommand, protocol.Command{CommandID: c.ID, Batch: signed}) {
			if c, err = s.Store.UpdateCommand(ctx, c.ID, sentIfQueued); err == nil {
				s.publish(c)
			}
		}
	}
}

// Expire marks queued commands past their batch expiry.
func (s *Service) Expire(ctx context.Context) {
	s.expireProposals(ctx)
	ids, err := s.Store.ExpireQueued(ctx, s.Clock.Now())
	if err != nil {
		slog.Error("expire commands", "err", err)
		return
	}
	for _, id := range ids {
		if c, err := s.Store.GetCommand(ctx, id); err == nil {
			s.publish(c)
		}
	}
}

// Run expires queued commands periodically.
func (s *Service) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Expire(ctx)
		}
	}
}

// ---- agent -> hub ----

// owned loads a command and checks it belongs to the reporting machine.
func (s *Service) owned(ctx context.Context, machineID, id string) (store.Command, bool) {
	c, err := s.Store.GetCommand(ctx, id)
	if err != nil || c.MachineID != machineID {
		slog.Warn("agent reported an unknown or foreign command", "machine", machineID, "command", id)
		return c, false
	}
	return c, true
}

func terminal(status string) bool {
	switch status {
	case protocol.CmdSucceeded, protocol.CmdFailed, protocol.CmdTimedOut, protocol.CmdCancelled, protocol.CmdRejected, protocol.CmdExpired:
		return true
	}
	return false
}

// agentFinal: the final statuses an agent may report in a result. Rejected
// has its own message; queued, sent, running and expired are the hub's.
func agentFinal(status string) bool {
	switch status {
	case protocol.CmdSucceeded, protocol.CmdFailed, protocol.CmdTimedOut, protocol.CmdCancelled:
		return true
	}
	return false
}

// errUnchanged: an agent report that doesn't apply (the command finished
// already, or it went back a step); nothing is written or published.
var errUnchanged = errors.New("unchanged")

// sentIfQueued marks a delivered command sent, unless the agent already
// accepted or finished it in between.
func sentIfQueued(x *store.Command) error {
	if x.Status != protocol.CmdQueued {
		return errUnchanged
	}
	x.Status = protocol.CmdSent
	return nil
}

func (s *Service) Accepted(ctx context.Context, machineID string, p protocol.CommandAccepted) {
	if _, ok := s.owned(ctx, machineID, p.CommandID); !ok {
		return
	}
	c, err := s.Store.UpdateCommand(ctx, p.CommandID, func(c *store.Command) error {
		if c.Status != protocol.CmdQueued && c.Status != protocol.CmdSent {
			return errUnchanged // running already, or finished
		}
		started := p.StartedAt.UTC()
		c.Status, c.AcceptedAt = protocol.CmdRunning, &started
		return nil
	})
	if err == nil {
		s.publish(c)
	}
}

func (s *Service) Rejected(ctx context.Context, machineID string, p protocol.CommandRejected) {
	if _, ok := s.owned(ctx, machineID, p.CommandID); !ok {
		return
	}
	now := s.Clock.Now()
	msg := p.Reason
	if p.Detail != nil && *p.Detail != "" {
		msg += ": " + *p.Detail
	}
	slog.Warn("agent rejected command", "machine", machineID, "command", p.CommandID, "reason", msg)
	c, err := s.Store.UpdateCommand(ctx, p.CommandID, func(c *store.Command) error {
		if terminal(c.Status) {
			return errUnchanged
		}
		c.Status, c.Error, c.FinishedAt = protocol.CmdRejected, &msg, &now
		return nil
	})
	if err == nil {
		s.publish(c)
	}
}

func (s *Service) Output(ctx context.Context, machineID string, p protocol.CommandOutput) {
	if _, ok := s.owned(ctx, machineID, p.CommandID); !ok {
		return
	}
	stored, err := s.Store.AppendOutput(ctx, p.CommandID, p.Stream, p.Seq, p.Chunk, s.Clock.Now())
	if err != nil {
		slog.Error("command output", "err", err)
		return
	}
	if stored {
		s.Bus.Publish(protocol.TypeCommandOutputEv, protocol.CommandOutputEvent{CommandID: p.CommandID, MachineID: machineID, Stream: p.Stream, Seq: p.Seq, Chunk: p.Chunk})
	}
}

func (s *Service) Result(ctx context.Context, machineID string, p protocol.CommandResult) {
	if _, ok := s.owned(ctx, machineID, p.CommandID); !ok {
		return
	}
	if !agentFinal(p.Status) {
		slog.Warn("agent reported an unknown command status", "machine", machineID, "command", p.CommandID)
		return
	}
	now := s.Clock.Now()
	c, err := s.Store.UpdateCommand(ctx, p.CommandID, func(c *store.Command) error {
		if terminal(c.Status) {
			return errUnchanged // a result is final: the first one stands
		}
		c.Status, c.ExitCode, c.Error, c.FinishedAt = p.Status, p.ExitCode, p.Error, &now
		d := p.DurationMs
		c.DurationMs, c.StdoutTruncated, c.StderrTruncated = &d, p.StdoutTruncated, p.StderrTruncated
		return nil
	})
	if errors.Is(err, errUnchanged) {
		return
	}
	if err != nil {
		slog.Error("command result", "err", err)
		return
	}
	s.publish(c)
}

func (s *Service) publish(c store.Command) {
	s.Bus.Publish(protocol.TypeCommandResultEv, protocol.CommandResultEvent{Command: Record(c)})
}

// Record converts a stored command to its API shape.
func Record(c store.Command) protocol.CommandRecord {
	args := c.Args
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	return protocol.CommandRecord{ID: c.ID, BatchID: c.BatchID, MachineID: c.MachineID, Kind: c.Kind, Args: args, RunAs: c.RunAs,
		TimeoutSec: c.TimeoutSec, Status: c.Status, ExitCode: c.ExitCode, Error: c.Error, Actor: c.Actor, CreatedAt: c.CreatedAt,
		AcceptedAt: c.AcceptedAt, FinishedAt: c.FinishedAt, DurationMs: c.DurationMs, StdoutTruncated: c.StdoutTruncated, StderrTruncated: c.StderrTruncated}
}

// DecodePayload is a helper for tests and tools.
func DecodePayload(s protocol.Signed) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s.Payload)
}
