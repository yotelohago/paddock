package api

import (
	"encoding/json"
	"net/http"

	"github.com/yotelohago/paddock/go/internal/hub/auth"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Per-feature access on the hub (SPEC §34.4). A device's token has the hub
// scopes its key's permissions give (hubScopeOf); each scope reaches only
// the machines of those permissions' grants (auth.Principal.Machines). The
// hub serves a machine's data only to callers that see it, answers 404
// for one they don't (as for a machine that doesn't exist), and drops it
// from lists and from the events stream. Keys without access see every
// machine, as before.

// machine: an endpoint about machine {id}, under scope.
func (s *Server) machine(scope string, h http.HandlerFunc) http.Handler {
	return s.admin(scope, func(w http.ResponseWriter, r *http.Request) {
		if !principal(r).Sees(scope, r.PathValue("id")) {
			writeError(w, http.StatusNotFound, "machine not found")
			return
		}
		h(w, r)
	})
}

// perm: an endpoint that needs permission perm (SPEC §34.4): the hub scope
// it gives, and the permission itself, since a scope can come from
// several (manageHub from hub.settings, hub.machines, tokens.mcp and
// tokens.notify). A machine-scoped one is needed on every machine.
func (s *Server) perm(perm string, h http.HandlerFunc) http.Handler {
	return s.admin(protocol.HubScopeOf(perm), func(w http.ResponseWriter, r *http.Request) {
		if !principal(r).Allows(perm, "") {
			writeError(w, http.StatusForbidden, "this device's access on the hub doesn't allow this ("+perm+")")
			return
		}
		h(w, r)
	})
}

// seesAll: the caller sees every machine of an item about several
// (a load test, a proposal) under scope.
func seesAll(m protocol.MachineSet, ids []string) bool {
	if m.All {
		return true
	}
	for _, id := range ids {
		if !m.IDs[id] {
			return false
		}
	}
	return true
}

// filter keeps the items whose machine the caller sees under scope.
func filter[T any](p auth.Principal, scope string, items []T, machineID func(T) string) []T {
	m := p.Machines(scope)
	if m.All {
		return items
	}
	out := make([]T, 0, len(items))
	for _, it := range items {
		if m.Has(machineID(it)) {
			out = append(out, it)
		}
	}
	return out
}

// auditVisible: an audit entry the caller sees under scope activity. A
// caller that sees every machine sees every entry; one limited to some
// sees an entry only if it is about at least one machine and it sees each
// of them (targets that aren't machines, such as key ids, don't count).
func auditVisible(m protocol.MachineSet, targets []string, isMachine func(string) bool) bool {
	if m.All {
		return true
	}
	n := 0
	for _, t := range targets {
		if !isMachine(t) {
			continue
		}
		if !m.IDs[t] {
			return false
		}
		n++
	}
	return n > 0
}

// eventMachines is the machines an event is about (SPEC §34.4), for the
// events stream: ok false for an event about no machine (a limited caller
// gets it only if its scope isn't about machines), or one this table
// doesn't know (then only callers that see every machine get it).
func eventMachines(env protocol.Envelope) (ids []string, known bool) {
	var v struct {
		MachineID  string   `json:"machineId"`
		MachineIDs []string `json:"machineIds"`
		Machine    *struct {
			ID string `json:"id"`
		} `json:"machine"`
		Command *struct {
			MachineID string `json:"machineId"`
		} `json:"command"`
		Test *struct {
			Machines []struct {
				ID string `json:"id"`
			} `json:"machines"`
		} `json:"test"`
	}
	switch env.Type {
	case protocol.TypeMachineStatus, protocol.TypeMachineHeartbeat, protocol.TypeMachineInventory, protocol.TypeMachineRemoved,
		protocol.TypeMachineTraffic, protocol.TypeCommandOutputEv, protocol.TypeCommandResultEv, protocol.TypeLoadTestChanged,
		protocol.TypeAlarmChanged, protocol.TypeNotificationPosted, protocol.TypeProposalChanged:
	default:
		return nil, false
	}
	if json.Unmarshal(env.Payload, &v) != nil {
		return nil, false
	}
	switch {
	case v.Machine != nil:
		return []string{v.Machine.ID}, true
	case v.Command != nil:
		return []string{v.Command.MachineID}, true
	case v.Test != nil:
		for _, m := range v.Test.Machines {
			ids = append(ids, m.ID)
		}
		return ids, true
	case v.MachineIDs != nil:
		return v.MachineIDs, true
	case v.MachineID != "":
		return []string{v.MachineID}, true
	}
	return nil, true // a notification about no machine
}

// eventVisible: the caller gets this event (it has the event's scope).
func eventVisible(p auth.Principal, scope string, env protocol.Envelope) bool {
	if scope == "" {
		return true
	}
	m := p.Machines(scope)
	if m.All {
		return true
	}
	ids, known := eventMachines(env)
	if !known {
		return false
	}
	return len(ids) > 0 && seesAll(m, ids)
}

// machineIDs: is an id one of the hub's machines (for audit targets)?
func (s *Server) machineIDs(r *http.Request) (func(string) bool, error) {
	if principal(r).Machines(protocol.ScopeActivity).All {
		return func(string) bool { return false }, nil // not needed
	}
	ms, err := s.Store.ListMachines(r.Context())
	if err != nil {
		return nil, err
	}
	ids := make(map[string]bool, len(ms))
	for _, m := range ms {
		ids[m.ID] = true
	}
	return func(id string) bool { return ids[id] }, nil
}
