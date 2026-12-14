package api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// MCP tokens (SPEC §20): created and revoked by admins; the token is shown
// once, only its salted hash is stored.

func (s *Server) mcpRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/mcp-tokens", s.admin(s.listMCPTokens))
	mux.Handle("POST /api/v1/mcp-tokens", s.admin(s.createMCPToken))
	mux.Handle("DELETE /api/v1/mcp-tokens/{id}", s.admin(s.revokeMCPToken))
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
		LastUsedAt: t.LastUsedAt, RevokedAt: t.RevokedAt}
}

func (s *Server) listMCPTokens(w http.ResponseWriter, r *http.Request) {
	ts, err := s.Store.ListMCPTokens(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	out := make([]protocol.MCPToken, 0, len(ts))
	for _, t := range ts {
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
	plain, rec := auth.NewToken(auth.PrefixMCP)
	now := s.Clock.Now()
	rec.CreatedAt = now
	t := store.MCPToken{TokenRecord: rec, Name: strings.TrimSpace(req.Name), Scopes: req.Scopes,
		ExpiresAt: now.Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)}
	if err := s.Store.CreateMCPToken(r.Context(), t); err != nil {
		internalError(w, err)
		return
	}
	actor, _ := s.Admin.Authenticate(r)
	summary := "MCP token “" + t.Name + "” (" + t.ID + "): " + strings.Join(t.Scopes, ", ")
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
	actor, _ := s.Admin.Authenticate(r)
	summary := "MCP token “" + t.Name + "” (" + t.ID + ")"
	s.Store.AddAudit(r.Context(), store.Audit{At: now, Actor: actor, Action: "mcp.token.revoke", Targets: []string{}, Summary: &summary})
	w.WriteHeader(http.StatusNoContent)
}
