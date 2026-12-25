package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// GET /api/v1/software?name=openssl[&exact=1]: which machines have it, in
// which versions (from their latest inventories). Name matching is
// case-insensitive, substring unless exact=1.
func (s *Server) searchSoftware(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("name")))
	exact := r.URL.Query().Get("exact") == "1"
	if len(q) < 2 || len(q) > 200 {
		writeError(w, http.StatusBadRequest, "name: 2 to 200 characters")
		return
	}
	machines, err := s.Store.ListMachines(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	out := []protocol.SoftwareMatch{}
	for _, m := range filter(principal(r), protocol.ScopeFleet, machines, func(m store.Machine) string { return m.ID }) {
		raw, err := s.Store.GetInventory(r.Context(), m.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			internalError(w, err)
			return
		}
		var inv struct {
			Software []protocol.Software `json:"software"`
		}
		if json.Unmarshal(raw, &inv) != nil {
			continue
		}
		for _, sw := range inv.Software {
			n := strings.ToLower(sw.Name)
			if (exact && n == q) || (!exact && strings.Contains(n, q)) {
				out = append(out, protocol.SoftwareMatch{MachineID: m.ID, Software: sw})
				if len(out) >= 5000 {
					break
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.MachineID < b.MachineID
	})
	writeJSON(w, http.StatusOK, out)
}
