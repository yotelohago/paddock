package api

import (
	"net/http"
	"strings"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Alarm notification channels (SPEC §21). Secrets go in, never out.
func (s *Server) notifyRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/notify", s.admin(protocol.ScopeManageHub, s.getNotify))
	mux.Handle("PUT /api/v1/notify", s.admin(protocol.ScopeManageHub, s.putNotify))
	mux.Handle("POST /api/v1/notify/test", s.admin(protocol.ScopeManageHub, s.testNotify))
}

func (s *Server) getNotify(w http.ResponseWriter, r *http.Request) {
	if s.Notify == nil {
		writeError(w, http.StatusNotFound, "notifications aren't available on this hub")
		return
	}
	writeJSON(w, http.StatusOK, s.Notify.Settings())
}

func (s *Server) putNotify(w http.ResponseWriter, r *http.Request) {
	if s.Notify == nil {
		writeError(w, http.StatusNotFound, "notifications aren't available on this hub")
		return
	}
	var v protocol.NotifySettings
	if !decode(w, r, &v) {
		return
	}
	out, err := s.Notify.Put(v.Channels)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	actor, _ := s.Admin.Authenticate(r)
	parts := []string{}
	for _, c := range out.Channels {
		state := "on"
		if !c.Enabled {
			state = "off"
		}
		parts = append(parts, c.Name+" ("+c.Type+", "+state+")")
	}
	summary := "notification channels: " + strings.Join(parts, ", ")
	if len(parts) == 0 {
		summary = "notification channels: none"
	}
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "notify.settings", Targets: []string{}, Summary: &summary})
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) testNotify(w http.ResponseWriter, r *http.Request) {
	if s.Notify == nil {
		writeError(w, http.StatusNotFound, "notifications aren't available on this hub")
		return
	}
	var v protocol.NotifyTestRequest
	if !decode(w, r, &v) {
		return
	}
	if err := s.Notify.Test(r.Context(), v.ID); err != nil {
		m := err.Error()
		writeJSON(w, http.StatusOK, protocol.NotifyTestResult{OK: false, Error: &m})
		return
	}
	writeJSON(w, http.StatusOK, protocol.NotifyTestResult{OK: true})
}
