package api

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/mcp"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// MCP tokens (SPEC §20): created and revoked by admins; the token is shown
// once, only its salted hash is stored.

func (s *Server) mcpRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/mcp-tokens", s.perm(protocol.PermTokensMCP, s.listMCPTokens))
	mux.Handle("POST /api/v1/mcp-tokens", s.perm(protocol.PermTokensMCP, s.createMCPToken))
	mux.Handle("DELETE /api/v1/mcp-tokens/{id}", s.perm(protocol.PermTokensMCP, s.revokeMCPToken))
	mux.Handle("GET /api/v1/proposals", s.admin(protocol.ScopeActivity, s.listProposals))
	mux.Handle("GET /api/v1/proposals/{id}", s.admin(protocol.ScopeActivity, s.getProposal))
	mux.Handle("POST /api/v1/proposals/{id}/reject", s.admin(protocol.ScopeOperate, s.rejectProposal))
	if s.MCP != nil {
		mux.Handle("POST /mcp", s.MCP)
		mux.Handle("GET /mcp", s.MCP) // answers 405: no server-sent events
	}
}

func mcpTokenView(t store.MCPToken) protocol.MCPToken {
	scopes := t.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	return protocol.MCPToken{ID: t.ID, Name: t.Name, Scopes: scopes, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt,
		LastUsedAt: t.LastUsedAt, RevokedAt: t.RevokedAt, Redact: t.Redact}
}

func (s *Server) listMCPTokens(w http.ResponseWriter, r *http.Request) {
	ts, err := s.Store.ListMCPTokens(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	out := make([]protocol.MCPToken, 0, len(ts))
	for _, t := range ts {
		if isNotifyToken(t) {
			continue // Settings → Notifications lists those
		}
		out = append(out, mcpTokenView(t))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) createMCPToken(w http.ResponseWriter, r *http.Request) {
	var req protocol.MCPTokenRequest
	if !decode(w, r, &req) {
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// A device gives a token only what it sees itself (SPEC §34.4): each
	// scope needs its permission on some machine, and the token keeps
	// seeing only the machines its creator sees (mcp.ScopePermission).
	p := principal(r)
	creator, _ := p.Device()
	for _, sc := range req.Scopes {
		if perm := mcp.ScopePermission[sc]; perm != "" && p.Rights().Machines(perm).Empty() {
			writeError(w, http.StatusForbidden, "access: this device can't give a token "+sc+" (it has no "+perm+")")
			return
		}
	}
	plain, rec := auth.NewToken(auth.PrefixMCP)
	now := s.Clock.Now()
	rec.CreatedAt = now
	t := store.MCPToken{TokenRecord: rec, Name: strings.TrimSpace(req.Name), Scopes: req.Scopes, Redact: req.Redact,
		ExpiresAt: now.Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour), Creator: creator}
	if err := s.Store.CreateMCPToken(r.Context(), t); err != nil {
		internalError(w, err)
		return
	}
	actor := principal(r).Actor
	summary := "MCP token “" + t.Name + "” (" + t.ID + "): " + strings.Join(t.Scopes, ", ")
	if len(t.Redact) > 0 {
		summary += "; hides " + strings.Join(t.Redact, ", ")
	}
	s.Store.AddAudit(r.Context(), store.Audit{At: now, Actor: actor, Action: "mcp.token.create", Targets: []string{}, Summary: &summary})
	writeJSON(w, http.StatusCreated, protocol.MCPTokenCreated{Token: plain, Info: mcpTokenView(t)})
}

func (s *Server) revokeMCPToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, err := s.Store.GetMCPToken(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "token not found")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	now := s.Clock.Now()
	if err := s.Store.RevokeMCPToken(r.Context(), id, now); err != nil && !errors.Is(err, store.ErrNotFound) {
		internalError(w, err)
		return
	}
	actor := principal(r).Actor
	summary := "MCP token “" + t.Name + "” (" + t.ID + ")"
	s.Store.AddAudit(r.Context(), store.Audit{At: now, Actor: actor, Action: "mcp.token.revoke", Targets: []string{}, Summary: &summary})
	// Its pending proposals go with it: a revoked token may be a leaked one.
	if pending, err := s.Store.ListProposals(r.Context(), protocol.ProposalPending, 500); err == nil {
		for _, p := range pending {
			if p.TokenID == t.ID {
				s.Commands.Reject(r.Context(), p.ID, actor, "Token revoked.")
			}
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- proposals (SPEC §20) ----
// Approving is signing: POST /api/v1/commands with proposalId.

func (s *Server) listProposals(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := q.Get("status")
	if status != "" && !slices.Contains([]string{protocol.ProposalPending, protocol.ProposalApproved, protocol.ProposalRejected, protocol.ProposalExpired}, status) {
		writeError(w, http.StatusBadRequest, "unknown status")
		return
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	ps, err := s.Store.ListProposals(r.Context(), status, limit)
	if err != nil {
		internalError(w, err)
		return
	}
	seen := principal(r).Machines(protocol.ScopeActivity)
	out := ps[:0:0]
	for _, p := range ps {
		if seesAll(seen, p.MachineIDs) {
			out = append(out, p)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getProposal(w http.ResponseWriter, r *http.Request) {
	p, err := s.Store.GetProposal(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) || err == nil && !seesAll(principal(r).Machines(protocol.ScopeActivity), p.MachineIDs) {
		writeError(w, http.StatusNotFound, "no such proposal")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) rejectProposal(w http.ResponseWriter, r *http.Request) {
	var req protocol.ProposalRejection
	if !decode(w, r, &req) {
		return
	}
	// Rejecting needs to see the proposal and to operate its machines (SPEC §34.4).
	if p, err := s.Store.GetProposal(r.Context(), r.PathValue("id")); err == nil {
		if !seesAll(principal(r).Machines(protocol.ScopeActivity), p.MachineIDs) {
			writeError(w, http.StatusNotFound, "no such proposal")
			return
		}
		for _, id := range p.MachineIDs {
			if !principal(r).Allows(protocol.PermFleetOperate, id) {
				writeError(w, http.StatusForbidden, "access: no grant of "+protocol.PermFleetOperate+" on "+id)
				return
			}
		}
	}
	actor := principal(r).Actor
	p, err := s.Commands.Reject(r.Context(), r.PathValue("id"), actor, strings.TrimSpace(req.Note))
	if err != nil {
		cmdError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}
