package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/agentws"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Process list (SPEC §29 step 2): asked of the agent live; not stored.
func (s *Server) processRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/machines/{id}/processes", s.machine(protocol.ScopeFleet, s.processList))
}

// processWait bounds how long the hub waits for the agent (it may take two
// readings half a second apart).
var processWait = 6 * time.Second

func (s *Server) processList(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if strings.HasPrefix(id, "aws:") {
		writeError(w, http.StatusConflict, "no Paddock agent on this instance")
		return
	}
	if _, err := s.Store.GetMachine(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "machine not found")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	if s.Agents == nil {
		writeError(w, http.StatusNotFound, "process lists aren't available on this hub")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), processWait)
	defer cancel()
	list, err := s.Agents.RequestProcesses(ctx, id)
	switch {
	case errors.Is(err, agentws.ErrNotConnected):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, agentws.ErrNoAnswer):
		writeError(w, http.StatusGatewayTimeout, err.Error())
	case err != nil:
		internalError(w, err)
	default:
		writeJSON(w, http.StatusOK, list)
	}
}
