package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/notify"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Notification API: POST /api/v1/notify with a notify-only token (nt_…)
// sends a script's message through the hub's notification channels and
// shows it in the apps' Activity. The tokens are rows of mcp_tokens with the
// single scope "notify" (salted SHA-256 like every token; no schema change).
// The MCP endpoint refuses them, and they can't reach the admin API.

const (
	// notifyRate: messages per minute per token; notifyBurst at once.
	notifyRate  = 20
	notifyBurst = 10
	// auditNotifyAction is how sent messages are kept: the audit log is the
	// record of each token use, and the apps' list reads it back.
	auditNotifyAction = "notify.message"
)

type notifyLimiter struct {
	mu      sync.Mutex
	buckets map[string]*notifyBucket
}

type notifyBucket struct {
	tokens      float64
	at          time.Time
	auditedDeny time.Time // the last rate-limit refusal written to the audit
}

// allow takes one message from the token's bucket. When it refuses, audit
// says whether this refusal should be audited (at most once a minute).
func (l *notifyLimiter) allow(id string, now time.Time) (ok bool, retryAfter time.Duration, audit bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[string]*notifyBucket{}
	}
	b := l.buckets[id]
	if b == nil {
		b = &notifyBucket{tokens: notifyBurst, at: now}
		l.buckets[id] = b
	}
	b.tokens = min(notifyBurst, b.tokens+now.Sub(b.at).Minutes()*notifyRate)
	b.at = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0, false
	}
	wait := time.Duration((1 - b.tokens) / notifyRate * float64(time.Minute))
	if now.Sub(b.auditedDeny) >= time.Minute {
		b.auditedDeny = now
		audit = true
	}
	return false, wait, audit
}

func (s *Server) notifyAPIRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/notify", s.postNotify)
	mux.Handle("GET /api/v1/notify-tokens", s.perm(protocol.PermTokensNotify, s.listNotifyTokens))
	mux.Handle("POST /api/v1/notify-tokens", s.perm(protocol.PermTokensNotify, s.createNotifyToken))
	mux.Handle("DELETE /api/v1/notify-tokens/{id}", s.perm(protocol.PermTokensNotify, s.revokeNotifyToken))
	mux.Handle("GET /api/v1/notifications", s.admin(protocol.ScopeAlarms, s.listNotifications))
	mux.Handle("POST /api/v1/notifications/test", s.perm(protocol.PermHubSettings, s.testNotification))
}

func isNotifyToken(t store.MCPToken) bool { return slices.Contains(t.Scopes, protocol.ScopeNotify) }

func tokenActor(t store.MCPToken) string { return "notify token “" + t.Name + "” (" + t.ID + ")" }

// authenticateNotify accepts only a valid, current notify token.
func (s *Server) authenticateNotify(r *http.Request) (store.MCPToken, int, string) {
	id, secret, ok := auth.ParseToken(auth.PrefixNotify, auth.BearerToken(r))
	if !ok {
		return store.MCPToken{}, http.StatusUnauthorized, "a notification token (nt_…) is required: create one in Paddock, Settings → Notifications"
	}
	t, err := s.Store.GetMCPToken(r.Context(), id)
	if err != nil || !auth.Verify(t.TokenRecord, secret) || !isNotifyToken(t) {
		return store.MCPToken{}, http.StatusUnauthorized, "invalid token"
	}
	if t.RevokedAt != nil {
		return store.MCPToken{}, http.StatusUnauthorized, "token revoked"
	}
	if !s.Clock.Now().Before(t.ExpiresAt) {
		return store.MCPToken{}, http.StatusUnauthorized, "token expired"
	}
	return t, 0, ""
}

func (s *Server) postNotify(w http.ResponseWriter, r *http.Request) {
	t, code, msg := s.authenticateNotify(r)
	if code != 0 {
		writeError(w, code, msg)
		return
	}
	now := s.Clock.Now()
	if ok, wait, audit := s.notifyLimit.allow(t.ID, now); !ok {
		if audit {
			summary := "rate limit reached (" + strconv.Itoa(notifyRate) + " messages a minute); messages refused"
			s.Store.AddAudit(r.Context(), store.Audit{At: now, Actor: tokenActor(t), Action: "notify.rate-limited", Targets: []string{}, Summary: &summary})
		}
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(wait.Seconds()+0.999))))
		writeError(w, http.StatusTooManyRequests, "rate limit: at most "+strconv.Itoa(notifyRate)+" messages a minute per token")
		return
	}
	var req protocol.NotifyRequest
	if !decode(w, r, &req) {
		return
	}
	req = req.Normalized()
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.Store.TouchMCPToken(r.Context(), t.ID, now)
	res, status, errMsg := s.sendNotification(r, req, t.ID, t.Name, tokenActor(t))
	if status != 0 {
		writeError(w, status, errMsg)
		return
	}
	writeJSON(w, http.StatusAccepted, res)
}

// sendNotification records, announces and queues one message.
func (s *Server) sendNotification(r *http.Request, req protocol.NotifyRequest, tokenID, tokenName, actor string) (protocol.NotifyResponse, int, string) {
	ctx := r.Context()
	now := s.Clock.Now()
	n := protocol.Notification{ID: newNotificationID(), At: now, Title: req.Title, Message: req.Message, Priority: req.Priority,
		MachineID: req.MachineID, Group: req.Group, TokenID: tokenID, TokenName: tokenName}
	targets := []string{}
	if n.MachineID != "" {
		m, err := s.Store.GetMachine(ctx, n.MachineID)
		if errors.Is(err, store.ErrNotFound) {
			return protocol.NotifyResponse{}, http.StatusBadRequest, "machineId: no such machine on this hub"
		} else if err != nil {
			internalErrorLog(err)
			return protocol.NotifyResponse{}, http.StatusInternalServerError, "internal error"
		}
		n.MachineName = m.DisplayName
		if n.MachineName == "" {
			n.MachineName = m.Hostname
		}
		targets = []string{n.MachineID}
	}
	args, _ := json.Marshal(n)
	kind := "notification"
	summary := n.Priority + ": " + n.Title
	if err := s.Store.AddAudit(ctx, store.Audit{At: now, Actor: actor, Action: auditNotifyAction, Targets: targets, Kind: &kind,
		Args: args, Summary: &summary}); err != nil {
		internalErrorLog(err)
		return protocol.NotifyResponse{}, http.StatusInternalServerError, "internal error"
	}
	if s.Bus != nil {
		s.Bus.Publish(protocol.TypeNotificationPosted, n)
	}
	channels := 0
	if s.Notify != nil {
		e := notify.Event{Kind: notify.KindMessage, MachineID: n.MachineID, At: now, Message: &n}
		channels = s.Notify.Recipients(e)
		s.Notify.Enqueue(e)
	}
	return protocol.NotifyResponse{ID: n.ID, Channels: channels, At: now}, 0, ""
}

func newNotificationID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return "nf_" + hex.EncodeToString(b)
}

func (s *Server) listNotifyTokens(w http.ResponseWriter, r *http.Request) {
	ts, err := s.Store.ListMCPTokens(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	out := []protocol.MCPToken{}
	for _, t := range ts {
		if isNotifyToken(t) {
			out = append(out, mcpTokenView(t))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) createNotifyToken(w http.ResponseWriter, r *http.Request) {
	var req protocol.NotifyTokenRequest
	if !decode(w, r, &req) {
		return
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	plain, rec := auth.NewToken(auth.PrefixNotify)
	now := s.Clock.Now()
	rec.CreatedAt = now
	t := store.MCPToken{TokenRecord: rec, Name: strings.TrimSpace(req.Name), Scopes: []string{protocol.ScopeNotify},
		ExpiresAt: now.Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)}
	if err := s.Store.CreateMCPToken(r.Context(), t); err != nil {
		internalError(w, err)
		return
	}
	actor := principal(r).Actor
	summary := "notification token “" + t.Name + "” (" + t.ID + ")"
	s.Store.AddAudit(r.Context(), store.Audit{At: now, Actor: actor, Action: "notify.token.create", Targets: []string{}, Summary: &summary})
	writeJSON(w, http.StatusCreated, protocol.MCPTokenCreated{Token: plain, Info: mcpTokenView(t)})
}

func (s *Server) revokeNotifyToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, err := s.Store.GetMCPToken(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !isNotifyToken(t)) {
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
	summary := "notification token “" + t.Name + "” (" + t.ID + ")"
	s.Store.AddAudit(r.Context(), store.Audit{At: now, Actor: actor, Action: "notify.token.revoke", Targets: []string{}, Summary: &summary})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listNotifications(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.Store.ListAuditByAction(r.Context(), auditNotifyAction, limit)
	if err != nil {
		internalError(w, err)
		return
	}
	out := []protocol.Notification{}
	seen := principal(r).Machines(protocol.ScopeAlarms)
	for _, a := range rows {
		var n protocol.Notification
		// A device limited to some machines sees only theirs (SPEC §34.4).
		if json.Unmarshal(a.Args, &n) == nil && n.ID != "" && (seen.All || n.MachineID != "" && seen.Has(n.MachineID)) {
			out = append(out, n)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// testNotification: "Send test" in the apps. An admin sends a sample message
// through exactly the path scripts use (channels, Activity, audit).
func (s *Server) testNotification(w http.ResponseWriter, r *http.Request) {
	var req protocol.NotifyRequest
	if r.ContentLength != 0 {
		if !decode(w, r, &req) {
			return
		}
	}
	req = req.Normalized()
	if req.Title == "" {
		req.Title = "Test from Paddock"
	}
	if req.Message == "" {
		req.Message = "Messages your scripts send with `POST /api/v1/notify` arrive like this."
	}
	if err := req.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	actor := principal(r).Actor
	res, status, msg := s.sendNotification(r, req, "", "Test ("+actor+")", actor)
	if status != 0 {
		writeError(w, status, msg)
		return
	}
	writeJSON(w, http.StatusAccepted, res)
}
