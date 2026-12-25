package api

import (
	"net/http"
	"strings"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/aws"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// AWS read-only discovery (SPEC §18).
func (s *Server) awsRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/aws", s.admin(protocol.ScopeFleet, s.getAWS))
	mux.Handle("PUT /api/v1/aws/settings", s.perm(protocol.PermHubSettings, s.putAWSSettings))
	mux.Handle("POST /api/v1/aws/refresh", s.perm(protocol.PermFleetOperate, s.refreshAWS))
	mux.Handle("PUT /api/v1/aws/credentials", s.perm(protocol.PermHubSettings, s.putAWSCredentials))
	mux.Handle("DELETE /api/v1/aws/credentials", s.perm(protocol.PermHubSettings, s.deleteAWSCredentials))
	mux.Handle("GET /api/v1/aws/policy", s.admin(protocol.ScopeFleet, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(aws.Policy))
	}))
}

func (s *Server) getAWS(w http.ResponseWriter, r *http.Request) {
	if s.AWS == nil {
		writeError(w, http.StatusNotFound, "AWS isn't available on this hub")
		return
	}
	writeJSON(w, http.StatusOK, awsStatusFor(principal(r), s.AWS.Status()))
}

// awsStatusFor: AWS instances aren't machines with agent ids that a grant
// can name, so only a device that sees every machine sees them (SPEC §34.4).
func awsStatusFor(p auth.Principal, st protocol.AWSStatus) protocol.AWSStatus {
	if !p.Machines(protocol.ScopeFleet).All {
		st.Instances = []protocol.AWSInstance{}
	}
	return st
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
	actor := principal(r).Actor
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
	writeJSON(w, http.StatusOK, awsStatusFor(principal(r), s.AWS.Status()))
}

// putAWSCredentials: an access key (stored on the hub) or a signed-in
// session (memory only) that an admin Mac gives the hub. Never logged.
func (s *Server) putAWSCredentials(w http.ResponseWriter, r *http.Request) {
	if s.AWS == nil {
		writeError(w, http.StatusNotFound, "AWS isn't available on this hub")
		return
	}
	var v protocol.AWSCredentialsRequest
	if !decode(w, r, &v) {
		return
	}
	actor := principal(r).Actor
	prev := s.AWS.Status().HubCredentials
	if err := s.AWS.SetCredentials(v, actor); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// A session is renewed every hour or so: audit only when it changes hands.
	if v.Kind != protocol.AWSCredSession || prev == nil || prev.Kind != v.Kind || prev.Label != v.Label || prev.SetBy != actor {
		summary := v.Kind + " “" + v.Label + "” (…" + v.AccessKeyID[len(v.AccessKeyID)-4:] + ")"
		s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "aws.credentials", Summary: &summary})
	}
	writeJSON(w, http.StatusOK, s.AWS.Status())
}

func (s *Server) deleteAWSCredentials(w http.ResponseWriter, r *http.Request) {
	if s.AWS == nil {
		writeError(w, http.StatusNotFound, "AWS isn't available on this hub")
		return
	}
	if err := s.AWS.ClearCredentials(); err != nil {
		internalError(w, err)
		return
	}
	actor := principal(r).Actor
	summary := "removed; back to the hub's environment or instance role"
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "aws.credentials", Summary: &summary})
	writeJSON(w, http.StatusOK, s.AWS.Status())
}
