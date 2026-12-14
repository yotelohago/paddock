package commands

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// MCP proposals (SPEC §20): an MCP client proposes, an admin signs. The hub
// only accepts a batch for a proposal when it is exactly what was proposed,
// so the record says truthfully what was approved.

// checkProposal returns the pending proposal a batch carries out.
func (s *Service) checkProposal(ctx context.Context, id string, p protocol.BatchPayload) (store.Proposal, error) {
	prop, err := s.Store.GetProposal(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return prop, bad("unknown proposal %s", id)
	} else if err != nil {
		return prop, err
	}
	if prop.Status != protocol.ProposalPending || !s.Clock.Now().Before(prop.ExpiresAt) {
		return prop, &Error{409, "the proposal is " + statusWord(prop)}
	}
	if err := MatchProposal(prop, p); err != nil {
		return prop, bad("the batch doesn't match the proposal: %v", err)
	}
	return prop, nil
}

func statusWord(p store.Proposal) string {
	if p.Status == protocol.ProposalPending {
		return protocol.ProposalExpired
	}
	return p.Status
}

// MatchProposal checks a batch has the proposal's kind, arguments, user,
// timeout and machines.
func MatchProposal(prop store.Proposal, p protocol.BatchPayload) error {
	if p.Kind != prop.Kind {
		return fmt.Errorf("kind %s, proposed %s", p.Kind, prop.Kind)
	}
	if p.RunAs != prop.RunAs {
		return fmt.Errorf("runAs %s, proposed %s", p.RunAs, prop.RunAs)
	}
	if p.TimeoutSec != prop.TimeoutSec {
		return fmt.Errorf("timeout %d, proposed %d", p.TimeoutSec, prop.TimeoutSec)
	}
	if !jsonEqual(p.Args, prop.Args) {
		return fmt.Errorf("different arguments")
	}
	var got []string
	for _, t := range p.Targets {
		got = append(got, t.MachineID)
	}
	want := slices.Clone(prop.MachineIDs)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return fmt.Errorf("different machines")
	}
	return nil
}

func jsonEqual(a, b json.RawMessage) bool {
	var x, y any
	if len(a) == 0 {
		a = json.RawMessage(`{}`)
	}
	if len(b) == 0 {
		b = json.RawMessage(`{}`)
	}
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// approved records the decision once the batch is stored.
func (s *Service) approved(ctx context.Context, id, actor, batchID string) {
	now := s.Clock.Now()
	prop, err := s.Store.DecideProposal(ctx, id, store.ProposalDecision{Status: protocol.ProposalApproved, At: now, By: actor, BatchID: batchID})
	if err != nil { // another admin decided in between; the batch stands
		slog.Warn("approve proposal", "proposal", id, "err", err)
		return
	}
	summary := fmt.Sprintf("proposed by MCP token %q, batch %s", prop.TokenName, batchID)
	kind := prop.Kind
	if err := s.Store.AddAudit(ctx, store.Audit{At: now, Actor: actor, Action: "proposal.approve", Targets: prop.MachineIDs, Kind: &kind, Summary: &summary}); err != nil {
		slog.Error("audit", "err", err)
	}
	s.Bus.Publish(protocol.TypeProposalChanged, prop)
}

// Reject declines a pending proposal.
func (s *Service) Reject(ctx context.Context, id, actor, note string) (store.Proposal, error) {
	if len(note) > 500 {
		return store.Proposal{}, bad("note: at most 500 characters")
	}
	now := s.Clock.Now()
	prop, err := s.Store.DecideProposal(ctx, id, store.ProposalDecision{Status: protocol.ProposalRejected, At: now, By: actor, Note: note})
	switch {
	case errors.Is(err, store.ErrNotFound):
		return prop, &Error{404, "no such proposal"}
	case errors.Is(err, store.ErrNotPending):
		return prop, &Error{409, "the proposal was already decided or expired"}
	case err != nil:
		return prop, err
	}
	summary := fmt.Sprintf("proposed by MCP token %q", prop.TokenName)
	kind := prop.Kind
	if err := s.Store.AddAudit(ctx, store.Audit{At: now, Actor: actor, Action: "proposal.reject", Targets: prop.MachineIDs, Kind: &kind, Summary: &summary}); err != nil {
		slog.Error("audit", "err", err)
	}
	s.Bus.Publish(protocol.TypeProposalChanged, prop)
	return prop, nil
}

func (s *Service) expireProposals(ctx context.Context) {
	props, err := s.Store.ExpireProposals(ctx, s.Clock.Now())
	if err != nil {
		slog.Error("expire proposals", "err", err)
		return
	}
	for _, p := range props {
		s.Bus.Publish(protocol.TypeProposalChanged, p)
	}
}
