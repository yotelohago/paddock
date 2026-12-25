package api

import (
	"net/http"
	"net/netip"
	"sort"
	"strings"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func (s *Server) wakeRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/wake-relays", s.admin(protocol.ScopeFleet, s.wakeRelays))
}

// maxWakeRelays caps the list (the closest come first).
const maxWakeRelays = 100

// wakeRelays answers which agents can wake a machine (Wake-on-LAN): its MACs
// (machineId) and the online agents that send the magic packet — those with
// an address in the target's subnet first. With ip= (a system without an
// agent, its MAC typed in the app) only the relays are listed. The app signs
// the wakeOnLan command for the relay it picks; the hub signs nothing.
func (s *Server) wakeRelays(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	out := protocol.WakeRelays{Targets: []protocol.WakeTarget{}, Relays: []protocol.WakeRelay{}}
	var targetIPs []netip.Addr
	targetID := q.Get("machineId")
	switch {
	case targetID != "":
		if _, err := s.Store.GetMachine(ctx, targetID); err != nil || !principal(r).Sees(protocol.ScopeFleet, targetID) {
			writeError(w, http.StatusNotFound, "no such machine")
			return
		}
		inv, err := s.Views.Inventory(ctx, targetID)
		if err != nil {
			internalError(w, err)
			return
		}
		if inv != nil {
			out.Targets, targetIPs = WakeTargets(inv.Interfaces)
		}
	case q.Get("ip") != "":
		a, err := netip.ParseAddr(q.Get("ip"))
		if err != nil || !a.Is4() {
			writeError(w, http.StatusBadRequest, "ip must be an IPv4 address")
			return
		}
		targetIPs = []netip.Addr{a}
	default:
		writeError(w, http.StatusBadRequest, "machineId or ip is required")
		return
	}
	ms, err := s.Store.ListMachines(ctx)
	if err != nil {
		internalError(w, err)
		return
	}
	// Relays only among the machines this device sees (SPEC §34.4).
	for _, m := range filter(principal(r), protocol.ScopeFleet, ms, func(m store.Machine) string { return m.ID }) {
		if m.ID == targetID || m.Status != "online" || !s.Agents.Connected(m.ID) {
			continue
		}
		inv, err := s.Views.Inventory(ctx, m.ID)
		if err != nil || inv == nil || inv.ReadOnly || inv.AgentInstall == nil || !hasCapability(inv.AgentInstall.Capabilities, protocol.KindWakeOnLan) {
			continue
		}
		name := m.DisplayName
		if name == "" {
			name = m.Hostname
		}
		if rl, ok := RelayFor(m.ID, name, inv.Interfaces, targetIPs); ok {
			out.Relays = append(out.Relays, rl)
		}
	}
	sort.SliceStable(out.Relays, func(i, j int) bool {
		a, b := out.Relays[i], out.Relays[j]
		if a.SameSubnet != b.SameSubnet {
			return a.SameSubnet
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
	if len(out.Relays) > maxWakeRelays {
		out.Relays = out.Relays[:maxWakeRelays]
	}
	writeJSON(w, http.StatusOK, out)
}

func hasCapability(caps []string, k string) bool {
	for _, c := range caps {
		if c == k {
			return true
		}
	}
	return false
}

// WakeTargets lists a machine's MACs (not Tailscale or tunnels: no MAC) and
// its IPv4 addresses, primary interface first.
func WakeTargets(ifs []protocol.Interface) ([]protocol.WakeTarget, []netip.Addr) {
	var ts []protocol.WakeTarget
	var ips []netip.Addr
	seen := map[string]bool{}
	for _, i := range ifs {
		if i.IsTailscale {
			continue
		}
		for _, s := range i.IPv4 {
			if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
				ips = append(ips, a)
			}
		}
		if i.MAC == nil {
			continue
		}
		mac, err := protocol.ParseMAC(*i.MAC)
		if err != nil || seen[mac.String()] {
			continue
		}
		seen[mac.String()] = true
		t := protocol.WakeTarget{Interface: i.Name, MAC: mac.String(), Primary: i.Primary}
		if len(i.IPv4) > 0 {
			t.IPv4 = i.IPv4[0]
		}
		ts = append(ts, t)
	}
	sort.SliceStable(ts, func(a, b int) bool { return ts[a].Primary && !ts[b].Primary })
	if ts == nil {
		ts = []protocol.WakeTarget{}
	}
	return ts, ips
}

// RelayFor picks the relay's interface for waking: one whose subnet holds a
// target address (sameSubnet), else its primary (default route) one. Only
// interfaces with a prefix (newer agents) and a broadcast address count.
func RelayFor(id, name string, ifs []protocol.Interface, targets []netip.Addr) (protocol.WakeRelay, bool) {
	var fallback *protocol.WakeRelay
	for _, i := range ifs {
		if i.IsTailscale {
			continue
		}
		for _, c := range i.IPv4CIDRs {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				continue
			}
			bc, err := protocol.BroadcastOf(c)
			if err != nil {
				continue
			}
			rl := protocol.WakeRelay{MachineID: id, Name: name, Interface: i.Name, Address: c, Broadcast: bc.String()}
			for _, t := range targets {
				if p.Masked().Contains(t) {
					rl.SameSubnet = true
					return rl, true
				}
			}
			if fallback == nil || (i.Primary && !isPrimary(ifs, fallback.Interface)) {
				f := rl
				fallback = &f
			}
		}
	}
	if fallback == nil {
		return protocol.WakeRelay{}, false
	}
	return *fallback, true
}

func isPrimary(ifs []protocol.Interface, name string) bool {
	for _, i := range ifs {
		if i.Name == name {
			return i.Primary
		}
	}
	return false
}
