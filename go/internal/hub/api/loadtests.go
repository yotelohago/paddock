package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/yotelohago/paddock/go/internal/hub/loadtest"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Load-test recordings (SPEC §23). Recording is observation only (it sends
// no command to any machine), so it needs the admin token but no signature.
func (s *Server) loadTestRoutes(mux *http.ServeMux) {
	mux.Handle("POST /api/v1/loadtests", s.admin(protocol.ScopeOperate, s.startLoadTest))
	mux.Handle("GET /api/v1/loadtests", s.admin(protocol.ScopeHistory, s.listLoadTests))
	mux.Handle("GET /api/v1/loadtests/{id}", s.admin(protocol.ScopeHistory, s.loadTestReport))
	mux.Handle("GET /api/v1/loadtests/{id}/samples", s.admin(protocol.ScopeHistory, s.loadTestSamples))
	mux.Handle("POST /api/v1/loadtests/{id}/stop", s.admin(protocol.ScopeOperate, s.stopLoadTest))
	mux.Handle("DELETE /api/v1/loadtests/{id}", s.admin(protocol.ScopeManageHub, s.deleteLoadTest))
}

func (s *Server) loadTestsAvailable(w http.ResponseWriter) bool {
	if s.LoadTests == nil {
		writeError(w, http.StatusNotFound, "load tests aren't available on this hub")
		return false
	}
	return true
}

func (s *Server) startLoadTest(w http.ResponseWriter, r *http.Request) {
	if !s.loadTestsAvailable(w) {
		return
	}
	var req protocol.LoadTestStartRequest
	if !decode(w, r, &req) {
		return
	}
	req.Name, req.Note = strings.TrimSpace(req.Name), strings.TrimSpace(req.Note)
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	machines := make([]protocol.LoadTestMachine, 0, len(req.MachineIDs))
	for _, id := range req.MachineIDs {
		if !principal(r).Allows(protocol.PermFleetOperate, id) { // SPEC §34.4
			writeError(w, http.StatusForbidden, fmt.Sprintf("access: no grant of %s on %s", protocol.PermFleetOperate, id))
			return
		}
		if strings.HasPrefix(id, "aws:") {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("%s has no Paddock agent", id))
			return
		}
		m, err := s.Store.GetMachine(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("no such machine: %s", id))
			return
		} else if err != nil {
			internalError(w, err)
			return
		}
		name := m.DisplayName
		if name == "" {
			name = m.Hostname
		}
		machines = append(machines, protocol.LoadTestMachine{ID: id, Name: name})
	}
	actor := principal(r).Actor
	t, err := s.LoadTests.Start(r.Context(), actor, req, machines)
	if errors.Is(err, loadtest.ErrTooMany) {
		writeError(w, http.StatusConflict, fmt.Sprintf("%d recordings are already running; stop one first", protocol.MaxRunningLoadTests))
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	summary := fmt.Sprintf("load test %q on port %d, %d machine(s)", t.Name, t.Port, len(machines))
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "loadtest.start", Targets: req.MachineIDs, Summary: &summary})
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) listLoadTests(w http.ResponseWriter, r *http.Request) {
	if !s.loadTestsAvailable(w) {
		return
	}
	list, err := s.LoadTests.List(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	seen := principal(r).Machines(protocol.ScopeHistory)
	out := make([]protocol.LoadTest, 0, len(list))
	for _, t := range list {
		if seesAll(seen, loadTestMachines(t)) {
			out = append(out, t)
		}
	}
	writeJSON(w, http.StatusOK, protocol.LoadTestList{Tests: out})
}

func (s *Server) loadTestReport(w http.ResponseWriter, r *http.Request) {
	if !s.loadTestsAvailable(w) {
		return
	}
	rep, err := s.LoadTests.Report(r.Context(), r.PathValue("id"))
	if err == nil && !seesAll(principal(r).Machines(protocol.ScopeHistory), loadTestMachines(rep.Test)) {
		err = store.ErrNotFound
	}
	if !loadTestErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) loadTestSamples(w http.ResponseWriter, r *http.Request) {
	if !s.loadTestsAvailable(w) {
		return
	}
	t, samples, err := s.LoadTests.Samples(r.Context(), r.PathValue("id"))
	if err == nil && !seesAll(principal(r).Machines(protocol.ScopeHistory), loadTestMachines(t)) {
		err = store.ErrNotFound
	}
	if !loadTestErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, samples)
}

func (s *Server) stopLoadTest(w http.ResponseWriter, r *http.Request) {
	if !s.loadTestsAvailable(w) {
		return
	}
	id := r.PathValue("id")
	// Stopping needs fleet.operate on each of its machines (SPEC §34.4).
	if cur, err := s.LoadTests.Get(r.Context(), id); err == nil {
		for _, m := range cur.Machines {
			if !principal(r).Allows(protocol.PermFleetOperate, m.ID) {
				writeError(w, http.StatusNotFound, "load test not found")
				return
			}
		}
	}
	t, err := s.LoadTests.Stop(r.Context(), id, protocol.LoadTestStopped)
	if errors.Is(err, store.ErrNotFound) {
		// Already ended (or never existed): answer with its current state.
		if t, err = s.LoadTests.Get(r.Context(), id); !loadTestErr(w, err) {
			return
		}
		writeJSON(w, http.StatusOK, t)
		return
	} else if !loadTestErr(w, err) {
		return
	}
	actor := principal(r).Actor
	summary := fmt.Sprintf("stopped load test %q", t.Name)
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "loadtest.stop", Targets: []string{}, Summary: &summary})
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) deleteLoadTest(w http.ResponseWriter, r *http.Request) {
	if !s.loadTestsAvailable(w) {
		return
	}
	id := r.PathValue("id")
	t, err := s.LoadTests.Get(r.Context(), id)
	if !loadTestErr(w, err) {
		return
	}
	if err := s.LoadTests.Delete(r.Context(), id); !loadTestErr(w, err) {
		return
	}
	actor := principal(r).Actor
	summary := fmt.Sprintf("deleted load test %q", t.Name)
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "loadtest.delete", Targets: []string{}, Summary: &summary})
	w.WriteHeader(http.StatusNoContent)
}

func loadTestErr(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "load test not found")
	default:
		internalError(w, err)
	}
	return false
}

func loadTestMachines(t protocol.LoadTest) []string {
	ids := make([]string, len(t.Machines))
	for i, m := range t.Machines {
		ids[i] = m.ID
	}
	return ids
}
