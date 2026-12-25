package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/yotelohago/paddock/go/internal/hub/commands"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

// Machine secrets (SPEC §26): the hub checks the admin signature and that
// each ciphertext is the one signed, stores the bundle per machine and
// relays it. It never sees a value.

// maxSecretsRequest: a bundle for MaxSecretTargets machines at the largest
// value size.
const maxSecretsRequest = protocol.MaxSecretTargets*(protocol.MaxSecretCiphertext+256) + 1<<20

func (s *Server) secretRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/secrets", s.admin(protocol.ScopeFleet, s.listSecrets))
	mux.Handle("POST /api/v1/secrets", s.admin("", s.postSecrets))
}

func (s *Server) postSecrets(w http.ResponseWriter, r *http.Request) {
	var req protocol.SecretsRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSecretsRequest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	ctx := r.Context()
	kr, keys, err := s.Commands.Keyring(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	p, err := kr.VerifySecret(req.Bundle)
	switch {
	case errors.Is(err, signing.ErrUnknownKey):
		writeError(w, http.StatusForbidden, "the signing key is not an approved admin key")
		return
	case errors.Is(err, signing.ErrBadSignature):
		writeError(w, http.StatusForbidden, "bad signature")
		return
	case err != nil:
		if verr := p.Validate(); verr != nil {
			err = verr
		}
		writeError(w, http.StatusBadRequest, "invalid bundle: "+err.Error())
		return
	}
	// Roles and access (SPEC §34.2, §34.4): cmd.secrets on every target,
	// and vault.read (agents check it too).
	signer, _ := commands.SignerAccess(keys, req.Bundle.KeyID)
	if ok, _ := signer.AllowsSecretDelivery(""); signer.Access == nil && !ok {
		writeError(w, http.StatusForbidden, "role: the signer's role ("+protocol.EffectiveRole(signer.Role)+") can't place machine secrets")
		return
	}
	var denied []string
	for _, t := range p.Targets {
		if ok, _ := signer.AllowsSecretDelivery(t.MachineID); !ok {
			denied = append(denied, t.MachineID)
		}
	}
	if len(denied) > 0 {
		writeError(w, http.StatusForbidden, "access: the signer can't place machine secrets on "+strings.Join(denied, ", "))
		return
	}
	if p.HubID != s.Commands.HubID {
		writeError(w, http.StatusBadRequest, "the bundle is for another hub")
		return
	}
	for _, t := range p.Targets {
		if _, err := s.Store.GetMachine(ctx, t.MachineID); err != nil {
			writeError(w, http.StatusBadRequest, "unknown machine "+t.MachineID)
			return
		}
		if !p.Remove {
			if _, err := protocol.CheckCiphertext(t, req.Ciphertexts[t.MachineID]); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
	}
	actor := req.Bundle.KeyID
	for _, k := range keys {
		if k.KeyID == req.Bundle.KeyID {
			actor = fmt.Sprintf("%s (%s)", k.DeviceName, k.KeyID[:8])
		}
	}
	now := s.Clock.Now()
	var stored, stale []string
	for _, t := range p.Targets {
		ok, err := s.Store.PutMachineSecret(ctx, store.MachineSecret{MachineID: t.MachineID, Name: p.Name, Version: p.Version,
			Removed: p.Remove, Bundle: req.Bundle, Ciphertext: req.Ciphertexts[t.MachineID], Format: p.Format, EnvName: p.EnvName,
			Owner: p.Owner, Restart: p.Restart, Actor: actor, UpdatedAt: now})
		if err != nil {
			internalError(w, err)
			return
		}
		if ok {
			stored = append(stored, t.MachineID)
		} else {
			stale = append(stale, t.MachineID)
		}
	}
	if len(stored) > 0 {
		action, summary := "secret.assign", fmt.Sprintf("%s version %d", p.Name, p.Version)
		if p.Remove {
			action, summary = "secret.remove", p.Name
		}
		s.Store.AddAudit(ctx, store.Audit{At: now, Actor: actor, Action: action, Targets: stored, Summary: &summary})
		for _, id := range stored {
			go s.Agents.SendSecrets(context.Background(), id)
		}
	}
	if len(stored) == 0 {
		writeError(w, http.StatusConflict, "every machine already has this or a newer version")
		return
	}
	out, err := s.assignments(r, "")
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"assignments": out, "stale": nonNil(stale)})
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Server) listSecrets(w http.ResponseWriter, r *http.Request) {
	out, err := s.assignments(r, r.URL.Query().Get("machineId"))
	if err != nil {
		internalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// assignments: the stored rows with what each machine last reported.
func (s *Server) assignments(r *http.Request, machineID string) ([]protocol.SecretAssignment, error) {
	rows, err := s.Store.ListMachineSecrets(r.Context(), machineID)
	if err != nil {
		return nil, err
	}
	rows = filter(principal(r), protocol.ScopeFleet, rows, func(m store.MachineSecret) string { return m.MachineID })
	reported := map[string]map[string]protocol.SecretStatus{}
	out := make([]protocol.SecretAssignment, 0, len(rows))
	for _, m := range rows {
		st, seen := reported[m.MachineID]
		if !seen {
			st = map[string]protocol.SecretStatus{}
			if raw, err := s.Store.GetInventory(r.Context(), m.MachineID); err == nil && raw != nil {
				var inv struct {
					Secrets []protocol.SecretStatus `json:"secrets"`
				}
				if json.Unmarshal(raw, &inv) == nil {
					for _, x := range inv.Secrets {
						st[x.Name] = x
					}
				}
			}
			reported[m.MachineID] = st
		}
		a := protocol.SecretAssignment{MachineID: m.MachineID, Name: m.Name, Version: m.Version, Removed: m.Removed,
			Format: m.Format, EnvName: m.EnvName, Owner: m.Owner, Restart: m.Restart, Actor: m.Actor, UpdatedAt: m.UpdatedAt}
		if x, ok := st[m.Name]; ok {
			a.Status = &x
		}
		out = append(out, a)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].MachineID < out[j].MachineID
	})
	return out, nil
}
