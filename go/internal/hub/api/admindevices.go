package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

// Admin devices (SPEC §4.1, §10). Approving or removing an admin Mac is a new
// admin key set signed (Touch ID) by an already approved Mac. The hub checks
// it too, but agents are the real gate: they verify it against the keys they
// already trust, so the hub can't add a key.

func (s *Server) adminDeviceRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/admin-devices", s.admin(s.listAdminDevices))
	mux.Handle("POST /api/v1/admin-devices/keyset", s.admin(s.postKeySet))
	mux.Handle("POST /api/v1/admin-devices/{keyId}/decline", s.admin(s.declineAdminDevice))
}

func (s *Server) adminDevices(ctx context.Context) (protocol.AdminDevices, error) {
	out := protocol.AdminDevices{Devices: []protocol.AdminDevice{}}
	v, _, err := s.Store.CurrentKeySet(ctx)
	if err != nil {
		return out, err
	}
	out.KeySetVersion = v
	keys, err := s.Store.ListAdminKeys(ctx)
	if err != nil {
		return out, err
	}
	for _, k := range keys {
		st := protocol.DevicePending
		switch {
		case k.RevokedAt != nil:
			st = protocol.DeviceRevoked
		case k.Approved:
			st = protocol.DeviceApproved
		}
		out.Devices = append(out.Devices, protocol.AdminDevice{KeyID: k.KeyID, PublicKey: k.PublicKey, DeviceName: k.DeviceName,
			Status: st, CreatedAt: k.CreatedAt, RevokedAt: k.RevokedAt})
	}
	return out, nil
}

func (s *Server) listAdminDevices(w http.ResponseWriter, r *http.Request) {
	d, err := s.adminDevices(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// publishAdminDevices tells admin apps the list changed (a Mac paired, was approved or removed).
func (s *Server) publishAdminDevices(ctx context.Context) {
	if d, err := s.adminDevices(ctx); err == nil {
		s.Bus.Publish(protocol.TypeAdminDevicesChanged, d)
	}
}

const keySetMaxAge = 10 * time.Minute

func (s *Server) postKeySet(w http.ResponseWriter, r *http.Request) {
	var signed protocol.Signed
	if !decode(w, r, &signed) {
		return
	}
	ctx := r.Context()
	kr, _, err := s.Commands.Keyring(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	p, err := kr.VerifyKeySet(signed)
	switch {
	case errors.Is(err, signing.ErrUnknownKey), errors.Is(err, signing.ErrBadSignature):
		writeError(w, http.StatusForbidden, "the key set must be signed by an approved admin Mac")
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, "invalid key set: "+err.Error())
		return
	}
	now := s.Clock.Now()
	cur, _, err := s.Store.CurrentKeySet(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	switch {
	case p.HubID != s.Commands.HubID:
		writeError(w, http.StatusBadRequest, "key set is for another hub")
		return
	case p.Version != cur+1:
		writeError(w, http.StatusConflict, fmt.Sprintf("key set version %d, expected %d: reload and try again", p.Version, cur+1))
		return
	case p.IssuedAt.Before(now.Add(-keySetMaxAge)) || p.IssuedAt.After(now.Add(keySetMaxAge)):
		writeError(w, http.StatusBadRequest, "key set is too old or from the future (check this Mac's clock)")
		return
	}
	// Every key must be an admin Mac paired with this hub (with that exact public key).
	paired, err := s.Store.ListAdminKeys(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	byID := map[string]store.AdminKey{}
	for _, k := range paired {
		byID[k.KeyID] = k
	}
	keep := make([]string, 0, len(p.Keys))
	var names []string
	for _, k := range p.Keys {
		row, ok := byID[k.KeyID]
		if !ok || row.PublicKey != k.PublicKey {
			writeError(w, http.StatusBadRequest, "key "+k.KeyID[:8]+" is not an admin Mac paired with this hub")
			return
		}
		if row.RevokedAt != nil {
			writeError(w, http.StatusBadRequest, "key "+k.KeyID[:8]+" was removed; that Mac must pair again first")
			return
		}
		keep = append(keep, k.KeyID)
		names = append(names, row.DeviceName)
	}
	before := map[string]bool{}
	for _, k := range paired {
		if k.Approved && k.RevokedAt == nil {
			before[k.KeyID] = true
		}
	}
	if err := s.Store.ApplyKeySet(ctx, p.Version, signed, keep, now); errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "the admin devices changed meanwhile: reload and try again")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}

	var added, removed []string
	for _, id := range keep {
		if !before[id] {
			added = append(added, byID[id].DeviceName)
		}
		delete(before, id)
	}
	for id := range before {
		removed = append(removed, byID[id].DeviceName)
	}
	delivered := s.Agents.Broadcast(protocol.TypeAdminKeys, protocol.AdminKeysUpdate{KeySet: signed})
	signer := byID[signed.KeyID].DeviceName
	summary := fmt.Sprintf("admin key set v%d: %s", p.Version, strings.Join(names, ", "))
	if len(added) > 0 {
		summary += "; approved " + strings.Join(added, ", ")
	}
	if len(removed) > 0 {
		summary += "; removed " + strings.Join(removed, ", ")
	}
	s.Store.AddAudit(ctx, store.Audit{At: now, Actor: fmt.Sprintf("%s (%s)", signer, signed.KeyID[:8]), Action: "admin.keyset",
		Targets: keep, Summary: &summary})
	slog.Info("admin key set updated", "version", p.Version, "approved", added, "removed", removed, "sentToAgents", delivered)
	s.publishAdminDevices(ctx)
	d, err := s.adminDevices(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// declineAdminDevice turns down a Mac that paired but was never approved. No
// signature is needed: a pending key can't run anything anyway.
func (s *Server) declineAdminDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("keyId")
	ctx := r.Context()
	if err := s.Store.DeclineAdminKey(ctx, id, s.Clock.Now()); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no pending admin Mac with that key")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	actor, _ := s.Admin.Authenticate(r)
	summary := "declined admin Mac " + id[:min(8, len(id))]
	s.Store.AddAudit(ctx, store.Audit{At: s.Clock.Now(), Actor: actor, Action: "admin.decline", Targets: []string{id}, Summary: &summary})
	s.publishAdminDevices(ctx)
	d, err := s.adminDevices(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}
