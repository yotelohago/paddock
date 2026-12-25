package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/metrics"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Live traffic and traffic history (SPEC §22).
func (s *Server) trafficRoutes(mux *http.ServeMux) {
	mux.Handle("POST /api/v1/traffic/watch", s.admin(protocol.ScopeFleet, s.watchTraffic))
	mux.Handle("POST /api/v1/live/watch", s.admin(protocol.ScopeFleet, s.watchLive))
	mux.Handle("GET /api/v1/machines/{id}/traffic", s.machine(protocol.ScopeHistory, s.trafficHistory))
	mux.Handle("GET /api/v1/machines/{id}/metrics", s.machine(protocol.ScopeHistory, s.metricsHistory))
}

// metricsHistory: CPU, memory and system-disk usage over time (SPEC §29).
func (s *Server) metricsHistory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.Store.GetMachine(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "machine not found")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	hours := 6
	if h := r.URL.Query().Get("hours"); h != "" {
		n, err := strconv.Atoi(h)
		if err != nil || n < 1 || n > metrics.MaxHistoryHour {
			writeError(w, http.StatusBadRequest, "hours: 1 to 8760")
			return
		}
		hours = n
	}
	if s.MetricsHistory == nil {
		writeError(w, http.StatusNotFound, "metrics history isn't available on this hub")
		return
	}
	now := s.Clock.Now()
	since := now.Add(-time.Duration(hours) * time.Hour)
	step := metrics.Step(hours)
	points, err := s.MetricsHistory.History(r.Context(), id, since, now, step)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.MetricsHistory{MachineID: id, Since: since, StepSec: int(step / time.Second), Points: points})
}

func (s *Server) watchTraffic(w http.ResponseWriter, r *http.Request) {
	if s.Traffic == nil {
		writeError(w, http.StatusNotFound, "live traffic isn't available on this hub")
		return
	}
	var req protocol.TrafficWatchRequest
	if !decode(w, r, &req) {
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	admin := principal(r).Actor
	writeJSON(w, http.StatusOK, s.Traffic.Watch(admin, req, s.agentlessReason(r)))
}

// watchLive: fast heartbeats for the machines whose detail an app shows.
func (s *Server) watchLive(w http.ResponseWriter, r *http.Request) {
	if s.Live == nil {
		writeError(w, http.StatusNotFound, "live mode isn't available on this hub")
		return
	}
	var req protocol.LiveWatchRequest
	if !decode(w, r, &req) {
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	admin := principal(r).Actor
	writeJSON(w, http.StatusOK, s.Live.Watch(admin, req, s.agentlessReason(r)))
}

// agentlessReason says why a machine can't be asked anything live ("" when it can).
// One the caller doesn't see (SPEC §34.4) is no such machine.
func (s *Server) agentlessReason(r *http.Request) func(id string) string {
	seen := principal(r).Machines(protocol.ScopeFleet)
	return func(id string) string {
		if !seen.Has(id) {
			return "no such machine"
		}
		if strings.HasPrefix(id, "aws:") {
			return "no Paddock agent"
		}
		if _, err := s.Store.GetMachine(r.Context(), id); err != nil {
			return "no such machine"
		}
		return ""
	}
}

func (s *Server) trafficHistory(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.Store.GetMachine(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "machine not found")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	hours := 24
	if h := r.URL.Query().Get("hours"); h != "" {
		n, err := strconv.Atoi(h)
		if err != nil || n < 1 || n > metrics.MaxHistoryHour {
			writeError(w, http.StatusBadRequest, "hours: 1 to 8760")
			return
		}
		hours = n
	}
	now := s.Clock.Now()
	since := now.Add(-time.Duration(hours) * time.Hour)
	if s.TrafficHistory == nil {
		writeError(w, http.StatusNotFound, "traffic history isn't available on this hub")
		return
	}
	history := s.TrafficHistory.History
	if hours > 24*7 {
		history = s.TrafficHistory.LongHistory
	}
	points, err := history(r.Context(), id, since, now)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.TrafficHistory{MachineID: id, Since: since, Points: points})
}
