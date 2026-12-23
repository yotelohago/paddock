package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/agentws"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Containers (docs/containers.md): asked of the agent live; not stored.
// Changes are signed `container` commands (POST /api/v1/commands).
func (s *Server) containerRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/machines/{id}/containers", s.admin(protocol.ScopeFleet, s.containerOverview))
	mux.Handle("GET /api/v1/machines/{id}/containers/{container}/logs", s.admin(protocol.ScopeFleet, s.containerLogs))
}

// containerWait bounds how long the hub waits (stats take a second or two).
var containerWait = 12 * time.Second

func (s *Server) containerOverview(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	req := protocol.ContainerRequest{Op: protocol.ContainerOpOverview, Engine: q.Get("engine"), Stats: q.Get("stats") == "1" || q.Get("stats") == "true"}
	if req.Engine != "" && !protocol.ValidEngineID(req.Engine) {
		writeError(w, http.StatusBadRequest, "engine: docker, podman or <engine>@<user>")
		return
	}
	s.askContainers(w, r, req)
}

func (s *Server) containerLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	req := protocol.ContainerRequest{Op: protocol.ContainerOpLogs, Engine: q.Get("engine"), Container: r.PathValue("container")}
	if !protocol.ValidEngineID(req.Engine) {
		writeError(w, http.StatusBadRequest, "engine: docker, podman or <engine>@<user>")
		return
	}
	if !protocol.ValidContainerRef(req.Container) {
		writeError(w, http.StatusBadRequest, "container: an id or name")
		return
	}
	if t := q.Get("tail"); t != "" {
		n, err := strconv.Atoi(t)
		if err != nil || n < 1 || n > protocol.MaxLogTail {
			writeError(w, http.StatusBadRequest, "tail: 1 to 5000")
			return
		}
		req.Tail = n
	}
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "since: an RFC 3339 time")
			return
		}
		req.Since = &t
	} else {
		// Opening a container's logs is audited (follow-up reads with since aren't).
		actor, _ := s.Admin.Authenticate(r)
		b, _ := json.Marshal(map[string]string{"engine": req.Engine, "container": req.Container})
		if err := s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "container.logs",
			Targets: []string{r.PathValue("id")}, Args: b}); err != nil {
			slog.Error("audit", "action", "container.logs", "err", err)
		}
	}
	s.askContainers(w, r, req)
}

func (s *Server) askContainers(w http.ResponseWriter, r *http.Request, req protocol.ContainerRequest) {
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
		writeError(w, http.StatusNotFound, "containers aren't available on this hub")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), containerWait)
	defer cancel()
	resp, err := s.Agents.RequestContainers(ctx, id, req)
	switch {
	case errors.Is(err, agentws.ErrNotConnected):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, agentws.ErrNoAnswer):
		writeError(w, http.StatusGatewayTimeout, err.Error())
	case err != nil:
		internalError(w, err)
	default:
		writeJSON(w, http.StatusOK, resp)
	}
}
