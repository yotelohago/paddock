package api

import (
	"net/http"
	"strings"

	"github.com/yotelohago/paddock/go/internal/hub/aws"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// AWS read-only discovery (SPEC §18).
func (s *Server) awsRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/aws", s.admin(s.getAWS))
	mux.Handle("PUT /api/v1/aws/settings", s.admin(s.putAWSSettings))
	mux.Handle("POST /api/v1/aws/refresh", s.admin(s.refreshAWS))
	mux.Handle("GET /api/v1/aws/policy", s.admin(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(aws.Policy))
	}))
}

func (s *Server) getAWS(w http.ResponseWriter, r *http.Request) {
	if s.AWS == nil {
		writeError(w, http.StatusNotFound, "AWS isn't available on this hub")
		return
	}
	writeJSON(w, http.StatusOK, s.AWS.Status())
}

func (s *Server) putAWSSettings(w http.ResponseWriter, r *http.Request) {
	if s.AWS == nil {
		writeError(w, http.StatusNotFound, "AWS isn't available on this hub")
		return
	}
	var v protocol.AWSSettings
	if !decode(w, r, &v) {
		return
	}
	if v.Enabled && s.Offline {
		writeError(w, http.StatusForbidden, "this hub runs in offline mode (PADDOCK_OFFLINE): it doesn't reach AWS")
		return
	}
	if err := s.AWS.PutSettings(v); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	actor := "admin"
	if id, ok := s.Admin.Authenticate(r); ok {
		actor = id
	}
	summary := "off"
	if v.Enabled {
		summary = "regions " + strings.Join(v.Regions, ", ")
		if v.RoleARN != "" {
			summary += ", role " + v.RoleARN
		}
	}
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "aws.settings", Summary: &summary})
	writeJSON(w, http.StatusOK, s.AWS.Status())
}

func (s *Server) refreshAWS(w http.ResponseWriter, r *http.Request) {
	if s.AWS == nil {
		writeError(w, http.StatusNotFound, "AWS isn't available on this hub")
		return
	}
	s.AWS.Refresh(r.Context())
	writeJSON(w, http.StatusOK, s.AWS.Status())
}
