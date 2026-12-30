package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

// Admin devices (SPEC §4.1, §10). Approving or removing an admin Mac is a new
// admin key set signed (Touch ID) by an already approved Mac. The hub checks
// it too, but agents are the real gate: they verify it against the keys they
// already trust, so the hub can't add a key.

func (s *Server) adminDeviceRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/admin-devices", s.admin("", s.listAdminDevices))
	mux.Handle("POST /api/v1/admin-devices/keyset", s.admin("", s.postKeySet))
	mux.Handle("POST /api/v1/admin-devices/{keyId}/decline", s.waiting(s.declineAdminDevice)) // a waiting device may decline itself
	mux.Handle("GET /api/v1/admin-devices/keysets", s.admin("", s.listKeySets))
	// Only a device that manages access (an owner) may let another one pair
	// (SPEC §34.2); `paddock hub pairing-code` on the hub's machine still can.
	mux.Handle("POST /api/v1/admin-devices/pairing-code", s.admin(protocol.ScopeManageAccess, s.createPairingCode))
}

// PairingCodeTTL is how long a pairing code is valid (SPEC §4.1).
const PairingCodeTTL = 15 * time.Minute

// createPairingCode makes a one-time pairing code, optionally with a role
// hint that the paired device shows while it waits and that the approver's
// role picker starts from. The hint grants nothing: the role is whatever the
// approver signs into the key set.
func (s *Server) createPairingCode(w http.ResponseWriter, r *http.Request) {
	var req protocol.PairingCodeRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Role != "" && !protocol.KnownRole(req.Role) {
		writeError(w, http.StatusBadRequest, "unknown role "+strconv.Quote(req.Role))
		return
	}
	code, rec := auth.NewPairingCode(s.Fingerprint)
	now := s.Clock.Now()
	rec.CreatedAt = now
	expires := now.Add(PairingCodeTTL)
	if err := s.Store.CreatePairingCode(r.Context(), rec, expires, req.Role); err != nil {
		internalError(w, err)
		return
	}
	actor := principal(r).Actor
	summary := "pairing code"
	if req.Role != "" {
		summary += " (role hint " + req.Role + ")"
	}
	s.Store.AddAudit(r.Context(), store.Audit{At: now, Actor: actor, Action: "admin.pairingCode", Targets: []string{}, Summary: &summary})
	writeJSON(w, http.StatusCreated, protocol.PairingCode{Code: code, ExpiresAt: expires, Role: req.Role})
}

func (s *Server) adminDevices(ctx context.Context) (protocol.AdminDevices, error) {
	out := protocol.AdminDevices{Devices: []protocol.AdminDevice{}}
	v, signed, err := s.Store.CurrentKeySet(ctx)
	if err != nil {
		return out, err
	}
	out.KeySetVersion, out.KeySet = v, signed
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
		d := protocol.AdminDevice{KeyID: k.KeyID, PublicKey: k.PublicKey, DeviceName: k.DeviceName,
			Status: st, CreatedAt: k.CreatedAt, RevokedAt: k.RevokedAt}
		switch st {
		case protocol.DeviceApproved:
			d.Role = protocol.EffectiveRole(k.Role)
		case protocol.DevicePending:
			d.VerificationCode = signing.VerificationCode(s.Commands.HubID, k.PublicKey)
			d.RoleHint = k.RoleHint
		}
		out.Devices = append(out.Devices, d)
	}
	return out, nil
}

// listKeySets: the signed key sets after ?after=N (default 0), so an app can
// verify the chain of roles from the last set it trusted (SPEC §34.2).
func (s *Server) listKeySets(w http.ResponseWriter, r *http.Request) {
	after := 0
	if v := r.URL.Query().Get("after"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "after must be a key set version")
			return
		}
		after = n
	}
	sets, err := s.Store.ListKeySets(r.Context(), after)
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.KeySets{KeySets: sets})
}

// currentKeys is the key set trusted now: the latest signed set's keys, or
// (before any) the approved keys, which are owners. After `paddock hub
// admins reset` (approved keys marked reset_at, until the next signed set)
// it is the approved keys with their roles (the reset ones are owners): the
// last signed set may not contain any kept key, and the hub's owner chose
// them. Nothing else makes the hub check against anything but signed sets.
//
// With the keys come the groups of that signed set (SPEC §34.4; none in the
// other cases, whose keys have no access).
func (s *Server) currentKeys(ctx context.Context) (protocol.KeySetPayload, error) {
	_, signed, err := s.Store.CurrentKeySet(ctx)
	if err != nil {
		return protocol.KeySetPayload{}, err
	}
	rows, err := s.Store.ListAdminKeys(ctx)
	if err != nil {
		return protocol.KeySetPayload{}, err
	}
	for _, k := range rows {
		if k.Approved && k.RevokedAt == nil && k.ResetAt != nil {
			return protocol.KeySetPayload{Keys: s.Commands.ApprovedKeys(ctx)}, nil
		}
	}
	if signed != nil {
		if p, err := keySetPayload(*signed); err == nil {
			return protocol.KeySetPayload{Keys: p.Keys, Groups: p.Groups}, nil
		}
	}
	return protocol.KeySetPayload{Keys: s.Commands.ApprovedKeys(ctx)}, nil
}

// rightsOf is what the hub stores for a key of a set: its role, and its
// access with the set's groups resolved to agent ids (SPEC §34.4).
func rightsOf(k protocol.AdminKey, groups []protocol.AccessGroup) store.KeyRights {
	return store.KeyRights{Role: protocol.EffectiveRole(k.Role), Access: protocol.KeyAccess{Role: k.Role, Access: k.Access, Groups: groups}.Resolved()}
}

// keySetPayload decodes a stored (already verified) key set.
func keySetPayload(sg protocol.Signed) (protocol.KeySetPayload, error) {
	var p protocol.KeySetPayload
	raw, err := base64.StdEncoding.DecodeString(sg.Payload)
	if err != nil {
		return p, err
	}
	return p, json.Unmarshal(raw, &p)
}

// SyncRoles derives every approved key's role and access and its tokens'
// scopes from the latest signed key set (every approved key is owner
// without one). Run at start, so stored scopes always follow the signed set
// and this version's role and permission tables.
func (s *Server) SyncRoles(ctx context.Context) error {
	set, err := s.currentKeys(ctx)
	if err != nil {
		return err
	}
	inSet := map[string]store.KeyRights{}
	for _, k := range set.Keys {
		inSet[k.KeyID] = rightsOf(k, set.Groups)
	}
	rows, err := s.Store.ListAdminKeys(ctx)
	if err != nil {
		return err
	}
	roles := map[string]store.KeyRights{}
	for _, k := range rows {
		if !k.Approved || k.RevokedAt != nil {
			continue
		}
		// An approved key missing from the signed set was approved by
		// `paddock hub admins reset` on the hub's own machine: an owner of
		// the hub's data (agents still trust only what they verified).
		r, ok := inSet[k.KeyID]
		if !ok {
			r = store.KeyRights{Role: protocol.RoleOwner}
		}
		roles[k.KeyID] = r
	}
	return s.Store.SyncRoles(ctx, roles)
}

func (s *Server) listAdminDevices(w http.ResponseWriter, r *http.Request) {
	d, err := s.adminDevices(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// publishAdminDevices tells admin apps the list changed (a Mac paired, was
// approved or removed), and makes every open event socket check its token
// again, even if the event can't be built: a removed device's stream ends.
func (s *Server) publishAdminDevices(ctx context.Context) {
	s.recheckSockets()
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
	// Roles and access (SPEC §34.2, §34.4): the same rules agents apply, so
	// a set they would refuse is never stored or relayed.
	currentSet, err := s.currentKeys(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	current := currentSet.Keys
	// An app too old for access re-signs the set without the fields it
	// doesn't know: it would drop another device's access, or the groups,
	// without meaning to. Refused first (whoever signed it), so the device
	// is told to update Paddock; an app that knows access writes a reset
	// key's preset as its access.
	if what, keyID := protocol.DroppedAccess(currentSet, p, signed.KeyID); what != "" {
		msg := "this key set drops the machine groups: update Paddock on this device, then try again"
		if what == "access" {
			msg = "this key set drops the custom access of " + keyID[:min(8, len(keyID))] + ": update Paddock on this device, then try again"
		}
		writeError(w, http.StatusConflict, msg)
		return
	}
	if err := protocol.CheckKeySet(currentSet, p, signed.KeyID); err != nil {
		var re *protocol.KeySetRuleError
		errors.As(err, &re)
		switch {
		case re != nil && (re.Code == protocol.KeySetNotAllowed || re.Code == protocol.KeySetSignerUnknown):
			writeError(w, http.StatusForbidden, "this device's role can't change admin devices or access: only an owner can (a device may only remove itself)")
		case re != nil && re.Code == protocol.KeySetNoOwner:
			writeError(w, http.StatusBadRequest, "at least one owner must remain")
		case re != nil && re.Code == protocol.KeySetImplicitOwner:
			writeError(w, http.StatusBadRequest, "the key set drops a device's role (which would make it an owner): update the app that signed it, or say \"owner\"")
		case re != nil && re.Code == protocol.KeySetRoleExceedsAccess:
			writeError(w, http.StatusBadRequest, "a device's role gives more than its access: sign it with a role its access contains ("+re.Detail+")")
		default:
			writeError(w, http.StatusBadRequest, "invalid key set: "+err.Error())
		}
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
	roles := map[string]store.KeyRights{}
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
		roles[k.KeyID] = rightsOf(k, p.Groups)
		names = append(names, row.DeviceName)
	}
	// The role none (SPEC §34.4): agents too old to know it refuse the
	// whole set, and every later one built on it, so a removal would never
	// reach them. A set that gives a key none is refused while any enrolled
	// machine's agent doesn't enforce access (whoever signed it).
	if len(protocol.GivesNone(current, p.Keys)) > 0 {
		old, err := s.agentsWithoutAccess(ctx)
		if err != nil {
			internalError(w, err)
			return
		}
		if len(old) > 0 {
			writeError(w, http.StatusConflict, NoneNeedsAgentsMessage(old))
			return
		}
	}
	before := map[string]bool{}
	for _, k := range paired {
		if k.Approved && k.RevokedAt == nil {
			before[k.KeyID] = true
		}
	}
	if err := s.Store.ApplyKeySet(ctx, p.Version, signed, roles, now); errors.Is(err, store.ErrConflict) {
		writeError(w, http.StatusConflict, "the admin devices changed meanwhile: reload and try again")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}

	var added, removed, changed, access []string
	for _, id := range keep {
		if old, ok := protocol.KeyRole(current, id); ok && old != roles[id].Role {
			changed = append(changed, fmt.Sprintf("%s %s → %s", byID[id].DeviceName, old, roles[id].Role))
		}
		if old, ok := protocol.AccessOf(current, currentSet.Groups, id); ok && !sameRights(old.Resolved(), roles[id].Access) {
			access = append(access, byID[id].DeviceName)
		}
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
	if len(changed) > 0 {
		summary += "; roles " + strings.Join(changed, ", ")
	}
	if len(access) > 0 {
		summary += "; access of " + strings.Join(access, ", ")
	}
	if !sameGroups(currentSet.Groups, p.Groups) {
		summary += "; machine groups"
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

// NoneNeedsAgentsPrefix starts the 409 for a key set that gives a key the
// role none while some agent is too old to know it; the machines' names
// follow, comma-separated (apps read them after the prefix).
const NoneNeedsAgentsPrefix = "agents too old for the role none: update the agent on: "

// NoneNeedsAgentsMessage is that 409's message.
func NoneNeedsAgentsMessage(machines []string) string {
	return NoneNeedsAgentsPrefix + strings.Join(machines, ", ")
}

// agentsWithoutAccess: the names of the enrolled machines whose agent
// doesn't report the capability access (protocol.EnforcesAccess), sorted.
// A machine never seen with its capabilities (no inventory yet, or an
// agent from before agentInstall) counts as too old: the check fails
// closed, since that agent will receive the set when it connects.
func (s *Server) agentsWithoutAccess(ctx context.Context) ([]string, error) {
	ms, err := s.Store.ListMachines(ctx)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, m := range ms {
		inv, err := s.Views.Inventory(ctx, m.ID)
		if err != nil {
			return nil, err
		}
		if inv != nil && inv.AgentInstall != nil && protocol.EnforcesAccess(inv.AgentInstall.Capabilities) {
			continue
		}
		name := m.DisplayName
		if name == "" {
			name = m.Hostname
		}
		if name == "" {
			name = m.ID
		}
		out = append(out, name)
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return out, nil
}

// declineAdminDevice turns down a Mac that paired but was never approved. No
// signature is needed: a pending key can't run anything anyway.
func (s *Server) declineAdminDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("keyId")
	ctx := r.Context()
	// Declining someone else needs manage access; a pending device may
	// always decline itself (leaving a hub before it was approved).
	if self, _ := principal(r).Device(); self != id && !principal(r).Has(protocol.ScopeManageAccess) {
		writeError(w, http.StatusForbidden, "only an owner can decline another device")
		return
	}
	if err := s.Store.DeclineAdminKey(ctx, id, s.Clock.Now()); errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no pending admin Mac with that key")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	actor := principal(r).Actor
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

func sameRights(a, b []protocol.AccessGrant) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return (a == nil) == (b == nil) && string(x) == string(y)
}

func sameGroups(a, b []protocol.AccessGroup) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return len(a) == 0 && len(b) == 0 || string(x) == string(y)
}
