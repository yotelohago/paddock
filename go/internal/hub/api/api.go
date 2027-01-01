// Package api wires the hub's HTTP routes: enrollment, admin REST, admin events WS, probes.
package api

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/yotelohago/paddock/go/internal/hub/alarms"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/coder/websocket"

	"github.com/yotelohago/paddock/go/internal/clock"
	"github.com/yotelohago/paddock/go/internal/hub/agentws"
	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/aws"
	"github.com/yotelohago/paddock/go/internal/hub/backup"
	"github.com/yotelohago/paddock/go/internal/hub/commands"
	"github.com/yotelohago/paddock/go/internal/hub/events"
	"github.com/yotelohago/paddock/go/internal/hub/live"
	"github.com/yotelohago/paddock/go/internal/hub/loadtest"
	"github.com/yotelohago/paddock/go/internal/hub/metrics"
	"github.com/yotelohago/paddock/go/internal/hub/notify"
	"github.com/yotelohago/paddock/go/internal/hub/settings"
	"github.com/yotelohago/paddock/go/internal/hub/status"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/hub/traffic"
	"github.com/yotelohago/paddock/go/internal/hub/views"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

type Server struct {
	Store    store.Store
	Clock    clock.Clock
	Admin    auth.Admin
	Bus      *events.Bus
	Engine   *status.Engine
	Agents   *agentws.Handler
	Views    views.Loader
	Commands *commands.Service
	Settings *settings.Store
	// Fingerprint of the hub's TLS key ("" without TLS); shown in Add Machine.
	Fingerprint string
	// PublicURL is the hub's internet address in public mode ("" otherwise).
	PublicURL string
	// Addresses: every address on which the hub presents its own key, as
	// agents get them (SPEC §4.3; nil: not reported).
	Addresses func() []protocol.HubAddress
	// Alarms evaluates alarm rules (nil: alarms unavailable).
	Alarms *alarms.Service
	// Tailnet controls the hub's Tailscale node (nil: not available).
	Tailnet Tailnet
	// Offline: PADDOCK_OFFLINE is on (no Tailscale, no public mode).
	Offline bool
	// Version of this hub (the paddock binary).
	Version string
	// AWS is the read-only AWS discovery (nil: not available).
	AWS *aws.Service
	// Notify: alarm notification channels (nil in some tests).
	Notify *notify.Service
	// Traffic: live traffic watches (nil in some tests).
	Traffic *traffic.Manager
	// Live: fast heartbeats while an app shows a machine (nil in some tests).
	Live *live.Manager
	// TrafficHistory: per-minute traffic from heartbeat counters (nil in some tests).
	TrafficHistory *traffic.Aggregator
	// MetricsHistory: per-minute CPU/memory/disk from heartbeats (SPEC §29; nil in some tests).
	MetricsHistory *metrics.Recorder
	// LoadTests: load-test recordings (nil in some tests).
	LoadTests *loadtest.Recorder
	// Vault stores the encrypted vault document (nil: not available).
	Vault *VaultStore
	// Backup streams an encrypted hub backup (nil: not available).
	Backup func(ctx context.Context, w io.Writer, h backup.Header, passphrase string) error
	// MCP serves LLM access at /mcp (nil: PADDOCK_MCP is off).
	MCP http.Handler
	// BodyReadTimeout: how long a request body may take (0: a minute).
	BodyReadTimeout time.Duration

	// Failed POST /pair attempts: per source (an IPv4 address, an IPv6 /64)
	// and per live pairing code (pairCodeFails: wrong guesses while it was
	// live). PairCodeMaxGuesses: 0 is pairCodeMaxGuesses.
	pairMu             sync.Mutex
	pairFailures       map[string][]time.Time
	pairCodeFails      map[string]int
	PairCodeMaxGuesses int

	// Open admin event sockets, so a change to admin devices (a key set,
	// a decline, a device pairing again) checks every one of them again at
	// once. EventsRecheck is how often each checks itself anyway, for
	// changes made outside this process (`paddock hub admins reset`);
	// 0 = 30 s.
	socketsMu     sync.Mutex
	sockets       map[chan struct{}]struct{}
	EventsRecheck time.Duration

	notifyLimit notifyLimiter // POST /api/v1/notify, per token

	backupRequests usedBackupRequests // signed backup request ids, single use
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /readyz", s.readyz)

	mux.HandleFunc("POST /api/v1/enroll", s.enroll)
	mux.HandleFunc("POST /api/v1/pair", s.pair)
	mux.Handle("GET /agent/v1/connect", s.Agents)
	mux.HandleFunc("GET /agent/v1/admin-keys", s.agentAdminKeys)

	mux.Handle("GET /api/v1/machines", s.admin(protocol.ScopeFleet, s.listMachines))
	mux.Handle("GET /api/v1/software", s.admin(protocol.ScopeFleet, s.searchSoftware))
	mux.Handle("GET /api/v1/machines/{id}", s.machine(protocol.ScopeFleet, s.getMachine))
	mux.Handle("PATCH /api/v1/machines/{id}", s.perm(protocol.PermHubMachines, s.patchMachine))
	mux.Handle("DELETE /api/v1/machines/{id}", s.perm(protocol.PermHubMachines, s.deleteMachine))
	mux.Handle("GET /api/v1/machines/{id}/status-history", s.machine(protocol.ScopeHistory, s.statusHistory))
	mux.Handle("POST /api/v1/machines/{id}/merge", s.perm(protocol.PermHubMachines, s.mergeMachine))
	mux.Handle("POST /api/v1/enrollment-tokens", s.perm(protocol.PermHubMachines, s.createEnrollmentToken))
	mux.Handle("GET /api/v1/enrollment-tokens", s.perm(protocol.PermHubMachines, s.listEnrollmentTokens))
	mux.Handle("DELETE /api/v1/enrollment-tokens/{id}", s.perm(protocol.PermHubMachines, s.revokeEnrollmentToken))
	mux.Handle("GET /api/v1/events", s.waiting(s.events))
	mux.Handle("POST /api/v1/commands", s.admin("", s.createCommands))
	mux.Handle("GET /api/v1/commands", s.admin(protocol.ScopeHistory, s.listCommands))
	mux.Handle("GET /api/v1/commands/{id}", s.admin(protocol.ScopeHistory, s.getCommand))
	mux.Handle("POST /api/v1/commands/{id}/cancel", s.admin("", s.cancelCommand))
	mux.Handle("GET /api/v1/audit", s.admin(protocol.ScopeActivity, s.audit))
	mux.Handle("GET /api/v1/admin-keys", s.admin("", s.adminKeys))
	mux.Handle("GET /api/v1/settings", s.admin(protocol.ScopeFleet, s.getSettings))
	mux.Handle("GET /api/v1/hub", s.waiting(s.hubInfo))
	mux.Handle("PUT /api/v1/settings", s.perm(protocol.PermHubSettings, s.putSettings))
	mux.Handle("GET /api/v1/tailscale", s.admin(protocol.ScopeFleet, s.tailscaleStatus))
	mux.Handle("POST /api/v1/tailscale/enable", s.perm(protocol.PermHubSettings, s.tailscaleEnable))
	mux.Handle("POST /api/v1/tailscale/disable", s.perm(protocol.PermHubSettings, s.tailscaleDisable))
	s.alarmRoutes(mux)
	s.vaultRoutes(mux)
	s.secretRoutes(mux)
	s.awsRoutes(mux)
	s.notifyRoutes(mux)
	s.notifyAPIRoutes(mux)
	s.trafficRoutes(mux)
	s.processRoutes(mux)
	s.containerRoutes(mux)
	s.wakeRoutes(mux)
	s.loadTestRoutes(mux)
	s.mcpRoutes(mux)
	s.adminDeviceRoutes(mux)
	// Owners only, and signed by the owner's own key (see backup.go).
	mux.Handle("POST /api/v1/hub/backup", s.admin(protocol.ScopeManageAccess, s.postBackup))
	return logRequests(s.bodyDeadline(mux))
}

// defaultBodyReadTimeout bounds how long a request body may take to arrive
// (the largest, a vault save, is 8 MB). Headers have ReadHeaderTimeout.
const defaultBodyReadTimeout = time.Minute

// bodyDeadline gives a request with a body BodyReadTimeout to send all of
// it, so a client trickling a body can't hold a connection (and a handler)
// forever. Requests without a body, WebSocket upgrades among them, are left
// alone: the deadline would outlive the request on a hijacked socket. Once
// the body has been read to its end, net/http clears the deadline itself
// (its check for the client going away), so a long response isn't cut off;
// what a handler leaves unread is discarded within the deadline.
func (s *Server) bodyDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 0 && r.Body != nil && r.Body != http.NoBody {
			d := s.BodyReadTimeout
			if d <= 0 {
				d = defaultBodyReadTimeout
			}
			http.NewResponseController(w).SetReadDeadline(time.Now().Add(d))
		}
		next.ServeHTTP(w, r)
	})
}

// admin requires an admin token with scope (SPEC §34.2; "" = any admin
// token: endpoints every device needs, such as its own role, or whose
// requests are signed and checked against the signer's role).
// A device waiting for approval is refused everywhere except the routes
// registered with waiting.
func (s *Server) admin(scope string, h http.HandlerFunc) http.Handler {
	return s.adminAuth(scope, false, h)
}

// waiting: an endpoint a device waiting for approval may use too (its own
// status in GET /api/v1/hub, declining itself, the events stream that tells
// it it was approved). Nothing else (SPEC §34.2).
func (s *Server) waiting(h http.HandlerFunc) http.Handler { return s.adminAuth("", true, h) }

func (s *Server) adminAuth(scope string, pendingOK bool, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Resolved once, here: handlers read principal(r) and never look the
		// caller up again. A lookup that fails is never the static token.
		p, err := s.Admin.Resolve(r)
		switch {
		case errors.Is(err, auth.ErrUnauthorized):
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		case err != nil:
			internalError(w, err)
			return
		case p.Kind == auth.KindNone, p.Kind == auth.KindDevice && p.KeyID == "":
			internalError(w, errors.New("admin auth returned no identity"))
			return
		}
		if p.Pending && !pendingOK {
			writeError(w, http.StatusForbidden, "this device is waiting for approval")
			return
		}
		if scope != "" && !p.Has(scope) {
			writeError(w, http.StatusForbidden, "this device's role on the hub doesn't allow this ("+scope+")")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

type principalKey struct{}

// principal is the caller s.admin authenticated (zero outside it).
func principal(r *http.Request) auth.Principal {
	p, _ := r.Context().Value(principalKey{}).(auth.Principal)
	return p
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.Ping(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "db unavailable")
		return
	}
	w.Write([]byte("ok"))
}

// ---- enrollment ----

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	var req protocol.EnrollRequest
	// Agent-facing: ignore unknown fields so newer agents still enroll with an older hub.
	if !decodeLenient(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.HardwareUUID) == "" {
		writeError(w, http.StatusBadRequest, "hardwareUUID required")
		return
	}
	id, secret, ok := auth.ParseToken(auth.PrefixEnrollment, req.EnrollmentToken)
	if !ok {
		writeError(w, http.StatusUnauthorized, "invalid enrollment token")
		return
	}
	// The latest signed key set goes with the (unsigned) keys: the agent
	// takes roles only from it (SPEC §34.2). Read before enrolling, so a
	// failure here leaves nothing half done.
	_, keySet, err := s.Store.CurrentKeySet(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	now := s.Clock.Now()
	tok, err := s.Store.ConsumeEnrollmentToken(r.Context(), id, now, func(rec store.TokenRecord) bool { return auth.Verify(rec, secret) })
	if errors.Is(err, store.ErrTokenInvalid) {
		writeError(w, http.StatusUnauthorized, "invalid enrollment token")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	agentToken, rec := auth.NewToken(auth.PrefixAgent)
	rec.CreatedAt = now
	params := store.EnrollParams{
		NewMachineID: protocol.NewULID(now), HardwareUUID: req.HardwareUUID, Serial: req.Serial,
		Hostname: req.Hostname, AgentToken: rec, Now: now,
	}
	if req.FirmwareUUID != nil {
		params.FirmwareUUID = *req.FirmwareUUID
	}
	if req.MachineID != nil {
		params.MachineID = *req.MachineID
	}
	if tok.ReplaceMachineID != nil {
		params.ReplaceMachineID = *tok.ReplaceMachineID
	}
	// The same installation enrolling again proves it with its current
	// agent token, and keeps its record. Anything else claiming an enrolled
	// machine's identifiers needs a token bound to that record.
	if m, ok := s.Agents.Authenticate(r); ok {
		params.ProvenMachineID = m
	}
	machineID, err := s.Store.EnrollMachine(r.Context(), params)
	switch {
	case errors.Is(err, store.ErrAlreadyEnrolled):
		writeError(w, http.StatusConflict, "this machine is already enrolled with this hub: enroll it again with a replacement token from its page in the admin app, or remove it there first")
		return
	case errors.Is(err, store.ErrIdentityInUse):
		writeError(w, http.StatusConflict, "this machine is already enrolled as another record; merge them in the admin app instead")
		return
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusConflict, "the machine this token was meant to replace no longer exists")
		return
	case err != nil:
		internalError(w, err)
		return
	}
	if params.ReplaceMachineID != "" {
		summary := "replaced by a new installation"
		s.Store.AddAudit(r.Context(), store.Audit{At: now, Actor: "enrollment", Action: "machines.replace", Targets: []string{machineID}, Summary: &summary})
	}
	// A re-enrolled machine may still hold a socket authenticated with the old token.
	s.Agents.Disconnect(machineID)
	slog.Info("machine enrolled", "machine", machineID, "hostname", req.Hostname)
	if m, err := s.Store.GetMachine(r.Context(), machineID); err == nil {
		s.publishMachine(r.Context(), m)
	}
	writeJSON(w, http.StatusCreated, protocol.EnrollResponse{AgentID: machineID, AgentToken: agentToken,
		HubID: s.Commands.HubID, AdminKeys: s.Commands.ApprovedKeys(r.Context()), KeySet: keySet})
}

func (s *Server) createEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	var req protocol.EnrollmentTokenRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Uses < 1 || req.ExpiresInHours < 1 {
		writeError(w, http.StatusBadRequest, "uses and expiresInHours must be >= 1")
		return
	}
	if req.Uses > protocol.MaxEnrollmentTokenUses || req.ExpiresInHours > protocol.MaxEnrollmentTokenHours {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("at most %d uses and %d hours", protocol.MaxEnrollmentTokenUses, protocol.MaxEnrollmentTokenHours))
		return
	}
	if req.Label != nil {
		l := strings.TrimSpace(*req.Label)
		if l == "" || len(l) > protocol.MaxEnrollmentLabelLen || strings.ContainsFunc(l, unicode.IsControl) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("label: 1-%d characters, no control characters", protocol.MaxEnrollmentLabelLen))
			return
		}
		req.Label = &l
	}
	if req.ReplaceMachineID != nil {
		if _, err := s.Store.GetMachine(r.Context(), *req.ReplaceMachineID); err != nil {
			writeError(w, http.StatusBadRequest, "replaceMachineId: machine not found")
			return
		}
		req.Uses = 1 // a replacement token enrolls exactly one machine
	}
	now := s.Clock.Now()
	tok, rec := auth.NewToken(auth.PrefixEnrollment)
	rec.CreatedAt = now
	exp := now.Add(time.Duration(req.ExpiresInHours) * time.Hour)
	actor := principal(r).Actor
	var by *string
	if actor != "" {
		by = &actor
	}
	if err := s.Store.CreateEnrollmentToken(r.Context(), store.EnrollmentToken{TokenRecord: rec, UsesRemaining: req.Uses, ExpiresAt: exp,
		ReplaceMachineID: req.ReplaceMachineID, Label: req.Label, CreatedBy: by}); err != nil {
		internalError(w, err)
		return
	}
	// Named tokens are the long-lived ones: their creation is worth an audit line.
	if req.Label != nil {
		summary := fmt.Sprintf("enrollment token “%s” (%s): %d uses until %s", *req.Label, rec.ID, req.Uses, exp.Format(time.RFC3339))
		s.Store.AddAudit(r.Context(), store.Audit{At: now, Actor: actor, Action: "enrollment.token.create", Targets: []string{}, Summary: &summary})
	}
	writeJSON(w, http.StatusCreated, protocol.EnrollmentTokenResponse{ID: rec.ID, Token: tok, Uses: req.Uses, ExpiresAt: exp,
		ReplaceMachineID: req.ReplaceMachineID, Label: req.Label})
}

func (s *Server) listEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	ts, err := s.Store.ListEnrollmentTokens(r.Context(), s.Clock.Now())
	if err != nil {
		internalError(w, err)
		return
	}
	out := make([]protocol.EnrollmentTokenInfo, 0, len(ts))
	for _, t := range ts {
		out = append(out, protocol.EnrollmentTokenInfo{ID: t.ID, Label: t.Label, UsesRemaining: t.UsesRemaining, Used: t.Used,
			ExpiresAt: t.ExpiresAt, CreatedAt: t.CreatedAt, CreatedBy: t.CreatedBy, LastUsedAt: t.LastUsedAt, ReplaceMachineID: t.ReplaceMachineID})
	}
	writeJSON(w, http.StatusOK, out)
}

// revokeEnrollmentToken deletes a token: machines it already enrolled keep
// their own agent tokens; nothing new can enroll with it.
func (s *Server) revokeEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	t, err := s.Store.DeleteEnrollmentToken(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "token not found")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	actor := principal(r).Actor
	name := t.ID
	if t.Label != nil {
		name = "“" + *t.Label + "” (" + t.ID + ")"
	}
	summary := fmt.Sprintf("enrollment token %s, used %d times", name, t.Used)
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "enrollment.token.revoke", Targets: []string{}, Summary: &summary})
	w.WriteHeader(http.StatusNoContent)
}

// ---- machines ----

func (s *Server) listMachines(w http.ResponseWriter, r *http.Request) {
	ms, err := s.Store.ListMachines(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	out := make([]protocol.Machine, 0, len(ms))
	for _, m := range filter(principal(r), protocol.ScopeFleet, ms, func(m store.Machine) string { return m.ID }) {
		v, err := s.Views.Machine(r.Context(), m)
		if err != nil {
			internalError(w, err)
			return
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getMachine(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadMachine(w, r)
	if !ok {
		return
	}
	inv, err := s.Views.Inventory(r.Context(), m.ID)
	if err != nil {
		internalError(w, err)
		return
	}
	v := views.Machine(m, inv)
	s.Views.Decorate(&v)
	writeJSON(w, http.StatusOK, protocol.MachineDetail{Machine: v, Inventory: inv})
}

func (s *Server) patchMachine(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DisplayName       *string   `json:"displayName"`
		Tags              *[]string `json:"tags"`
		Notes             *string   `json:"notes"`
		ScreenSharingHost *string   `json:"screenSharingHost"` // "" clears
	}
	if !decode(w, r, &req) {
		return
	}
	m, err := s.Store.UpdateMachine(r.Context(), r.PathValue("id"), func(m *store.Machine) error {
		if req.DisplayName != nil {
			m.DisplayName = strings.TrimSpace(*req.DisplayName)
		}
		if req.Tags != nil {
			m.Tags = normalizeTags(*req.Tags)
		}
		if req.Notes != nil {
			m.Notes = *req.Notes
		}
		if req.ScreenSharingHost != nil {
			if h := strings.TrimSpace(*req.ScreenSharingHost); h == "" {
				m.ScreenSharingHost = nil
			} else {
				m.ScreenSharingHost = &h
			}
		}
		return nil
	})
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "machine not found")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	v := s.publishMachine(r.Context(), m)
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) deleteMachine(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Store.DeleteMachine(r.Context(), id); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "machine not found")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	s.Agents.Disconnect(id) // tokens are gone (cascade); drop any open socket
	if s.TrafficHistory != nil {
		s.TrafficHistory.Forget(id)
	}
	s.Bus.Publish(protocol.TypeMachineRemoved, protocol.MachineRemovedEvent{MachineID: id})
	w.WriteHeader(http.StatusNoContent)
}

// mergeMachine folds another machine (typically an offline predecessor) into {id}.
func (s *Server) mergeMachine(w http.ResponseWriter, r *http.Request) {
	var req protocol.MergeRequest
	if !decode(w, r, &req) {
		return
	}
	keep := r.PathValue("id")
	if err := s.Store.MergeMachines(r.Context(), keep, req.From); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "machine not found")
		return
	} else if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Agents.Disconnect(req.From)
	actor := principal(r).Actor
	summary := "merged " + req.From + " into " + keep
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "machines.merge", Targets: []string{keep, req.From}, Summary: &summary})
	s.Bus.Publish(protocol.TypeMachineRemoved, protocol.MachineRemovedEvent{MachineID: req.From})
	m, err := s.Store.GetMachine(r.Context(), keep)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.publishMachine(r.Context(), m))
}

func (s *Server) statusHistory(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadMachine(w, r)
	if !ok {
		return
	}
	since := s.Clock.Now().Add(-24 * time.Hour)
	if v := r.URL.Query().Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "since must be RFC 3339")
			return
		}
		since = t
	}
	evs, err := s.Store.ListStatusEvents(r.Context(), m.ID, since)
	if err != nil {
		internalError(w, err)
		return
	}
	out := make([]protocol.StatusEvent, 0, len(evs))
	for _, e := range evs {
		out = append(out, protocol.StatusEvent{MachineID: e.MachineID, From: e.From, To: e.To, At: e.At, Reason: e.Reason})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) loadMachine(w http.ResponseWriter, r *http.Request) (store.Machine, bool) {
	m, err := s.Store.GetMachine(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "machine not found")
		return m, false
	} else if err != nil {
		internalError(w, err)
		return m, false
	}
	return m, true
}

// ---- events ----

// OnTransition is wired to status.Engine.OnTransition.
func (s *Server) OnTransition(tr status.Transition) {
	v, err := s.Views.Machine(context.Background(), tr.Machine)
	if err != nil {
		slog.Error("machine view", "err", err)
		return
	}
	s.Bus.Publish(protocol.TypeMachineStatus, protocol.MachineStatusEvent{From: string(tr.From), To: string(tr.To), Reason: tr.Reason, Machine: v})
}

func (s *Server) publishMachine(ctx context.Context, m store.Machine) protocol.Machine {
	v, err := s.Views.Machine(ctx, m)
	if err != nil {
		slog.Error("machine view", "err", err)
		v = views.Machine(m, nil)
		s.Views.Decorate(&v)
		return v
	}
	s.Bus.Publish(protocol.TypeMachineHeartbeat, protocol.MachineHeartbeatEvent{Machine: v})
	return v
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	// Subscribe before the handshake completes: a client that acts as soon as
	// it is connected must still get the events its action causes.
	ch, cancel := s.Bus.Subscribe(1024)
	defer cancel()
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	ctx := conn.CloseRead(r.Context()) // we never read; this handles pings/close
	// Roles (SPEC §34.2): each event goes only to callers with its scope.
	// The caller's scopes are read again whenever the admin devices change
	// (a new role, or this device removed: then the stream ends).
	// They are also read again when the hub changes admin devices, and
	// every EventsRecheck: a token that no longer resolves (revoked,
	// declined, removed) closes the stream.
	p := principal(r)
	recheck := s.addSocket()
	defer s.removeSocket(recheck)
	ping := time.NewTicker(30 * time.Second)
	defer ping.Stop()
	every := s.EventsRecheck
	if every <= 0 {
		every = 30 * time.Second
	}
	again := time.NewTicker(every)
	defer again.Stop()
	refresh := func() bool {
		np, err := s.Admin.Resolve(r.WithContext(ctx))
		if err != nil {
			conn.Close(websocket.StatusPolicyViolation, "this device is no longer an admin device of this hub")
			return false
		}
		p = np
		return true
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-recheck:
			if !refresh() {
				return
			}
		case <-again.C:
			if !refresh() {
				return
			}
		case env, ok := <-ch:
			if !ok {
				conn.Close(websocket.StatusTryAgainLater, "too slow")
				return
			}
			if env.Type == protocol.TypeAdminDevicesChanged && !refresh() {
				return
			}
			if sc := EventScope(env.Type); (sc != "" && !p.Has(sc)) || p.Pending {
				continue // a waiting device gets the first adminDevices.changed after its approval
			} else if !eventVisible(p, sc, env) {
				continue // about a machine this device doesn't see (SPEC §34.4)
			}
			b, _ := json.Marshal(env)
			wctx, c := context.WithTimeout(ctx, 10*time.Second)
			err := conn.Write(wctx, websocket.MessageText, b)
			c()
			if err != nil {
				return
			}
		case <-ping.C:
			pctx, c := context.WithTimeout(ctx, 10*time.Second)
			err := conn.Ping(pctx)
			c()
			if err != nil {
				return
			}
		}
	}
}

func (s *Server) addSocket() chan struct{} {
	c := make(chan struct{}, 1)
	s.socketsMu.Lock()
	defer s.socketsMu.Unlock()
	if s.sockets == nil {
		s.sockets = map[chan struct{}]struct{}{}
	}
	s.sockets[c] = struct{}{}
	return c
}

func (s *Server) removeSocket(c chan struct{}) {
	s.socketsMu.Lock()
	delete(s.sockets, c)
	s.socketsMu.Unlock()
}

// recheckSockets makes every open admin event socket resolve its token
// again now (after admin devices changed), without blocking.
func (s *Server) recheckSockets() {
	s.socketsMu.Lock()
	defer s.socketsMu.Unlock()
	for c := range s.sockets {
		select {
		case c <- struct{}{}:
		default: // one is already pending
		}
	}
}

// EventScope is the scope an admin needs to receive an event ("" = every
// admin device). An event type this table doesn't know needs manageHub.
func EventScope(typ string) string {
	switch typ {
	case protocol.TypeAdminDevicesChanged, protocol.TypeHubChanged:
		return ""
	case protocol.TypeMachineStatus, protocol.TypeMachineHeartbeat, protocol.TypeMachineInventory, protocol.TypeMachineRemoved,
		protocol.TypeMachineTraffic:
		return protocol.ScopeFleet
	case protocol.TypeCommandOutputEv, protocol.TypeCommandResultEv, protocol.TypeLoadTestChanged:
		return protocol.ScopeHistory
	case protocol.TypeAlarmChanged, protocol.TypeNotificationPosted:
		return protocol.ScopeAlarms
	case protocol.TypeProposalChanged:
		return protocol.ScopeActivity
	case protocol.TypeVaultChanged:
		return protocol.ScopeVaultBlob
	}
	return protocol.ScopeManageHub
}

// ---- helpers ----

func normalizeTags(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, t := range in {
		t = strings.TrimSpace(t)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

// decodeLenient is for endpoints agents call: forward compatible with newer agents.
func decodeLenient(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func internalError(w http.ResponseWriter, err error) {
	internalErrorLog(err)
	writeError(w, http.StatusInternalServerError, "internal error")
}

func internalErrorLog(err error) { slog.Error("internal error", "err", err) }

type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (r *statusRecorder) WriteHeader(code int) { r.code = code; r.ResponseWriter.WriteHeader(code) }

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Hijack is required by websocket.Accept, which type-asserts http.Hijacker.
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijack not supported")
	}
	r.code = http.StatusSwitchingProtocols
	return hj.Hijack()
}

func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			h.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, code: 200}
		h.ServeHTTP(rec, r)
		// Never log headers: they carry tokens.
		slog.Debug("http", "method", r.Method, "path", r.URL.Path, "code", rec.code, "dur", time.Since(start))
	})
}

// ---- pairing (SPEC §4.1) ----

const (
	// pairMaxFailures wrong codes a minute from one source, then 429 for it
	// alone: one client can't block pairing for everyone else.
	pairMaxFailures = 10
	pairWindow      = time.Minute
	// pairMaxSources bounds the per-source table.
	pairMaxSources = 10000
	// pairCodeMaxGuesses wrong guesses (from every source together) a live
	// pairing code absorbs before the hub withdraws it: a guess can't be
	// told apart by code, so each counts against every live one. With a
	// 40-bit secret that bounds any number of sources to a negligible
	// chance per code; the owner makes a new one.
	pairCodeMaxGuesses = 1000
)

// pairSource is who a pairing attempt counts against: the connection's
// address (X-Forwarded-For isn't trusted), an IPv6 address by its /64.
func pairSource(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func (s *Server) pairRateLimited(src string) bool {
	s.pairMu.Lock()
	defer s.pairMu.Unlock()
	cutoff := time.Now().Add(-pairWindow)
	recent := func(l []time.Time) []time.Time {
		kept := l[:0]
		for _, t := range l {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		return kept
	}
	if len(s.pairFailures) > pairMaxSources {
		for k, l := range s.pairFailures {
			if l = recent(l); len(l) == 0 {
				delete(s.pairFailures, k)
			} else {
				s.pairFailures[k] = l
			}
		}
	}
	l := recent(s.pairFailures[src])
	if len(l) == 0 {
		delete(s.pairFailures, src)
	} else {
		s.pairFailures[src] = l
	}
	return len(l) >= pairMaxFailures
}

// pairFailed records a wrong code from src, and a guess against every live
// code; a code that has absorbed too many is withdrawn.
func (s *Server) pairFailed(ctx context.Context, src string) {
	live, err := s.Store.LivePairingCodes(ctx, s.Clock.Now())
	if err != nil {
		slog.Error("pairing codes", "err", err)
	}
	max := s.PairCodeMaxGuesses
	if max <= 0 {
		max = pairCodeMaxGuesses
	}
	var withdraw []string
	s.pairMu.Lock()
	if s.pairFailures == nil {
		s.pairFailures = map[string][]time.Time{}
	}
	if len(s.pairFailures) <= pairMaxSources || s.pairFailures[src] != nil {
		s.pairFailures[src] = append(s.pairFailures[src], time.Now())
	}
	fails := make(map[string]int, len(live))
	for _, id := range live { // codes no longer live drop out
		if fails[id] = s.pairCodeFails[id] + 1; fails[id] >= max {
			withdraw = append(withdraw, id)
		}
	}
	s.pairCodeFails = fails
	s.pairMu.Unlock()
	for _, id := range withdraw {
		if err := s.Store.ExpirePairingCode(ctx, id, s.Clock.Now()); err != nil {
			slog.Error("withdraw pairing code", "err", err)
			continue
		}
		slog.Warn("pairing code withdrawn after too many wrong guesses: make a new one", "guesses", max)
		summary := fmt.Sprintf("pairing code withdrawn after %d wrong guesses", max)
		s.Store.AddAudit(ctx, store.Audit{At: s.Clock.Now(), Actor: "hub", Action: "admin.pairingCodeWithdrawn", Targets: []string{}, Summary: &summary})
	}
}

func (s *Server) pair(w http.ResponseWriter, r *http.Request) {
	src := pairSource(r)
	if s.pairRateLimited(src) {
		writeError(w, http.StatusTooManyRequests, "too many failed pairing attempts from this address; wait a minute")
		return
	}
	var req protocol.PairRequest
	if !decode(w, r, &req) {
		return
	}
	pub, raw, err := signing.ParsePublicKey(req.AdminPublicKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "adminPublicKey must be a base64 X9.63 P-256 public key")
		return
	}
	// Proof of holding the key (needed to pair an already paired key again).
	proven := false
	if req.Proof != "" {
		sig, err := base64.StdEncoding.DecodeString(req.Proof)
		sum := sha256.Sum256(protocol.PairProofMessage(req.Code))
		if err != nil || !ecdsa.VerifyASN1(pub, sum[:], sig) {
			writeError(w, http.StatusBadRequest, "proof doesn't verify: it must be this key's signature over the pairing code")
			return
		}
		proven = true
	}
	name := strings.TrimSpace(req.DeviceName)
	if name == "" || len(name) > 100 {
		writeError(w, http.StatusBadRequest, "deviceName is required (max 100 characters)")
		return
	}
	keyID := signing.KeyID(raw)
	if protocol.PublishedTestKeyIDs[keyID] {
		writeError(w, http.StatusBadRequest, "this is a published test key (its private key is public): it can't be an admin key")
		return
	}
	token, rec := auth.NewToken(auth.PrefixAdmin)
	now := s.Clock.Now()
	approved, roleHint, err := s.Store.Pair(r.Context(), store.PairParams{
		Proven: proven, Now: now, VerifyCode: func(c store.TokenRecord) bool { return auth.VerifyCode(c, req.Code) },
		Key: store.AdminKey{KeyID: keyID, PublicKey: req.AdminPublicKey, DeviceName: name}, Token: rec,
	})
	if errors.Is(err, store.ErrTokenInvalid) {
		s.pairFailed(r.Context(), src)
		writeError(w, http.StatusUnauthorized, "invalid or expired pairing code")
		return
	} else if errors.Is(err, store.ErrKeyPaired) {
		writeError(w, http.StatusConflict, "this key is already paired with this hub: pairing it again needs proof that this device holds it (update the app)")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	summary := "approved"
	if !approved {
		summary = "pending approval"
	}
	s.Store.AddAudit(r.Context(), store.Audit{At: now, Actor: fmt.Sprintf("%s (%s)", name, keyID[:8]), Action: "admin.pair", Targets: []string{}, Summary: &summary})
	slog.Info("admin device paired", "device", name, "keyId", keyID, "approved", approved)
	s.publishAdminDevices(r.Context())
	writeJSON(w, http.StatusCreated, protocol.PairResponse{AdminToken: token, AdminKeyID: keyID, HubID: s.Commands.HubID, Approved: approved, RoleHint: roleHint})
}

func (s *Server) adminKeys(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Commands.ApprovedKeys(r.Context()))
}

// ---- commands ----

func cmdError(w http.ResponseWriter, err error) {
	var ce *commands.Error
	if errors.As(err, &ce) {
		writeError(w, ce.Status, ce.Msg)
		return
	}
	internalError(w, err)
}

func (s *Server) createCommands(w http.ResponseWriter, r *http.Request) {
	var req protocol.CommandsRequest
	if !decode(w, r, &req) {
		return
	}
	resp, err := s.Commands.Create(r.Context(), req)
	if err != nil {
		cmdError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) listCommands(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	cmds, err := s.Store.ListCommands(r.Context(), store.CommandFilter{MachineID: q.Get("machineId"), BatchID: q.Get("batchId"), Limit: limit})
	if err != nil {
		internalError(w, err)
		return
	}
	cmds = filter(principal(r), protocol.ScopeHistory, cmds, func(c store.Command) string { return c.MachineID })
	out := make([]protocol.CommandRecord, len(cmds))
	for i, c := range cmds {
		out[i] = commands.Record(c)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getCommand(w http.ResponseWriter, r *http.Request) {
	c, err := s.Store.GetCommand(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) || err == nil && !principal(r).Sees(protocol.ScopeHistory, c.MachineID) {
		writeError(w, http.StatusNotFound, "command not found")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	stdout, stderr, err := s.Store.GetOutput(r.Context(), c.ID)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.CommandDetail{Command: commands.Record(c), Stdout: stdout, Stderr: stderr})
}

func (s *Server) cancelCommand(w http.ResponseWriter, r *http.Request) {
	var signed protocol.Signed
	if !decode(w, r, &signed) {
		return
	}
	rec, err := s.Commands.Cancel(r.Context(), r.PathValue("id"), signed)
	if err != nil {
		cmdError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	entries, err := s.Store.ListAudit(r.Context(), limit)
	if err != nil {
		internalError(w, err)
		return
	}
	isMachine, err := s.machineIDs(r)
	if err != nil {
		internalError(w, err)
		return
	}
	seen := principal(r).Machines(protocol.ScopeActivity)
	out := make([]protocol.AuditEntry, 0, len(entries))
	for _, a := range entries {
		targets := a.Targets
		if targets == nil {
			targets = []string{}
		}
		if !auditVisible(seen, targets, isMachine) {
			continue
		}
		out = append(out, protocol.AuditEntry{ID: a.ID, At: a.At, Actor: a.Actor, Action: a.Action, Targets: targets, Kind: a.Kind, Args: a.Args, Summary: a.Summary})
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- settings ----

// withName: the settings as GET and PUT answer them, the name always
// present ("" without one), so apps can tell this hub keeps one.
func withName(h protocol.HubSettings) protocol.HubSettings {
	name := h.HubName()
	h.Name = &name
	return h
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, withName(s.Settings.Get()))
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var h protocol.HubSettings
	if !decode(w, r, &h) {
		return
	}
	before := s.Settings.Get()
	if before.NotifyLocalNetwork != h.NotifyLocalNetwork && !principal(r).Has(protocol.ScopeManageAccess) {
		writeError(w, http.StatusForbidden, "only an owner can change whether notifications may reach the local network")
		return
	}
	// The hub's name (SPEC §9): absent keeps it (apps that predate it send
	// none), "" clears it; kept cleaned, and not at all when empty.
	if h.Name == nil {
		h.Name = before.Name
	} else if n := protocol.CleanHubName(*h.Name); n == "" {
		h.Name = nil
	} else {
		h.Name = &n
	}
	if err := s.Settings.Put(h); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if before.PublicIPLookup != h.PublicIPLookup {
		go s.Agents.ResendWatches(context.Background()) // agents start or stop the lookup now
	}
	actor := principal(r).Actor
	b, _ := json.Marshal(h)
	audit := store.Audit{At: s.Clock.Now(), Actor: actor, Action: "settings.update", Targets: []string{}, Args: b}
	if old, now := before.HubName(), h.HubName(); old != now {
		summary := hubNameSummary(old, now)
		audit.Summary = &summary
	}
	s.Store.AddAudit(r.Context(), audit)
	if before.HubName() != h.HubName() {
		s.Bus.Publish(protocol.TypeHubChanged, protocol.HubChanged{Name: h.HubName()})
	}
	writeJSON(w, http.StatusOK, withName(h))
}

// hubNameSummary: the audit log's line for a name change.
func hubNameSummary(old, now string) string {
	switch {
	case old == "":
		return fmt.Sprintf("named the hub “%s”", now)
	case now == "":
		return fmt.Sprintf("removed the hub's name “%s”", old)
	}
	return fmt.Sprintf("renamed the hub “%s” to “%s”", old, now)
}

// hubInfo describes the hub for the Add Machine flow.
// Tailnet is the hub's Tailscale node (internal/hub/tailnet).
type Tailnet interface {
	Status() protocol.TailscaleStatus
	Enable(ctx context.Context) error
	Disable(ctx context.Context, signOut bool) error
}

const offlineTailscale = "This hub runs in offline mode (PADDOCK_OFFLINE): Tailscale is turned off by its administrator."

func (s *Server) tailscaleStatus(w http.ResponseWriter, r *http.Request) {
	if s.Offline {
		writeJSON(w, http.StatusOK, protocol.TailscaleStatus{State: "off", Error: offlineTailscale})
		return
	}
	if s.Tailnet == nil {
		writeJSON(w, http.StatusOK, protocol.TailscaleStatus{State: "off"})
		return
	}
	st := s.Tailnet.Status()
	// Whoever opens the login URL first adds the hub to their tailnet:
	// only for devices that manage the hub.
	if !principal(r).Has(protocol.ScopeManageHub) {
		st.LoginURL = ""
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) tailscaleEnable(w http.ResponseWriter, r *http.Request) {
	if s.Offline {
		writeError(w, http.StatusForbidden, offlineTailscale)
		return
	}
	if s.Tailnet == nil {
		writeError(w, http.StatusNotImplemented, "Tailscale is not available in this hub")
		return
	}
	// The node outlives the request: start it on the hub's context, not r's.
	if err := s.Tailnet.Enable(context.WithoutCancel(r.Context())); err != nil {
		writeError(w, http.StatusInternalServerError, "start Tailscale: "+err.Error())
		return
	}
	actor := principal(r).Actor
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: "tailscale.enable", Targets: []string{}})
	writeJSON(w, http.StatusOK, s.Tailnet.Status())
}

func (s *Server) tailscaleDisable(w http.ResponseWriter, r *http.Request) {
	if s.Tailnet == nil {
		writeJSON(w, http.StatusOK, protocol.TailscaleStatus{State: "off"})
		return
	}
	var req protocol.TailscaleDisableRequest
	if !decode(w, r, &req) {
		return
	}
	if err := s.Tailnet.Disable(r.Context(), req.SignOut); err != nil {
		writeError(w, http.StatusInternalServerError, "stop Tailscale: "+err.Error())
		return
	}
	actor := principal(r).Actor
	action := "tailscale.disable"
	if req.SignOut {
		action = "tailscale.signOut"
	}
	s.Store.AddAudit(r.Context(), store.Audit{At: s.Clock.Now(), Actor: actor, Action: action, Targets: []string{}})
	writeJSON(w, http.StatusOK, s.Tailnet.Status())
}

// agentAdminKeys lets an enrolled agent fetch the approved admin public keys
// (for `paddock agent trust reset`). Public keys only; the agent still decides
// locally which ones to trust.
func (s *Server) agentAdminKeys(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.Agents.Authenticate(r); !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	_, keySet, err := s.Store.CurrentKeySet(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.AgentAdminKeys{HubID: s.Commands.HubID, AdminKeys: s.Commands.ApprovedKeys(r.Context()), KeySet: keySet})
}

func (s *Server) hubInfo(w http.ResponseWriter, r *http.Request) {
	// A device waiting for approval sees only what its waiting screen needs:
	// the hub's id (with its own public key, the verification code's
	// inputs) and its own status (SPEC §34.2).
	if p := principal(r); p.Pending {
		info := map[string]any{"hubId": s.Commands.HubID, "fingerprint": s.Fingerprint, "adminKeys": []protocol.AdminKey{},
			"adminKeyId": p.KeyID, "scopes": []string{}, "status": protocol.DevicePending}
		if keys, err := s.Store.ListAdminKeys(r.Context()); err == nil {
			for _, k := range keys {
				if k.KeyID == p.KeyID && k.RoleHint != "" {
					info["roleHint"] = k.RoleHint
				}
			}
		}
		writeJSON(w, http.StatusOK, info)
		return
	}
	info := map[string]any{"hubId": s.Commands.HubID, "fingerprint": s.Fingerprint, "publicURL": s.PublicURL, "adminKeys": s.Commands.ApprovedKeys(r.Context()),
		"version": s.Version, "schemaVersion": store.SchemaVersion(), "mcpEnabled": s.MCP != nil}
	// The caller's own access (SPEC §34.2): its role in the latest signed
	// key set (absent while pending) and the scopes the hub serves it.
	p := principal(r)
	info["scopes"] = p.Scopes
	if keyID, ok := p.Device(); ok {
		info["adminKeyId"] = keyID
		if keys, err := s.Store.ListAdminKeys(r.Context()); err == nil {
			for _, k := range keys {
				if k.KeyID == keyID && k.Approved && k.RevokedAt == nil {
					info["role"] = protocol.EffectiveRole(k.Role)
					info["status"] = protocol.DeviceApproved
				}
			}
		}
	} else if p.Static() {
		info["role"] = protocol.RoleOwner // the static token is the hub owner's
	}
	if s.Addresses != nil {
		info["addresses"] = s.Addresses()
	}
	if s.Settings != nil { // the hub's own name, "" without one (SPEC §9)
		info["name"] = s.Settings.Get().HubName()
	}
	if s.Vault != nil { // the data directory
		if copies, _ := filepath.Glob(filepath.Join(s.Vault.Dir, "*.before-schema-*")); len(copies) > 0 {
			sort.Strings(copies)
			if fi, err := os.Stat(copies[len(copies)-1]); err == nil {
				info["lastUpgradeCopyAt"] = fi.ModTime().UTC()
			}
		}
	}
	writeJSON(w, http.StatusOK, info)
}
