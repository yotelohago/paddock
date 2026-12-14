package api

import (
	"context"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestSoftwareSearch(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	for i, inv := range []string{
		`{"software":[{"name":"openssl","version":"3.0.15","source":"deb"},{"name":"libssl3","version":"3.0.15","source":"deb"}]}`,
		`{"software":[{"name":"openssl","version":"3.5.0","source":"rpm"},{"name":"bash","version":"5.2","source":"rpm"}]}`,
		`{"agentVersion":"old"}`,
	} {
		id := []string{"m1", "m2", "m3"}[i]
		if _, err := h.st.EnrollMachine(ctx, store.EnrollParams{NewMachineID: id, HardwareUUID: "hw" + id, Hostname: id, Now: now,
			AgentToken: store.TokenRecord{ID: "t" + id, Salt: []byte{}, Hash: []byte{}}}); err != nil {
			t.Fatal(err)
		}
		if err := h.st.SetInventory(ctx, id, now, []byte(inv)); err != nil {
			t.Fatal(err)
		}
	}
	var got []protocol.SoftwareMatch
	if c := h.do("GET", "/api/v1/software?name=openssl&exact=1", adminToken, nil, &got); c != 200 || len(got) != 2 ||
		got[0].MachineID != "m1" || got[0].Version != "3.0.15" || got[1].MachineID != "m2" {
		t.Fatalf("exact: %d %+v", c, got)
	}
	if c := h.do("GET", "/api/v1/software?name=SSL", adminToken, nil, &got); c != 200 || len(got) != 3 {
		t.Fatalf("substring: %d %+v", c, got)
	}
	if c := h.do("GET", "/api/v1/software?name=x", adminToken, nil, nil); c != 400 {
		t.Fatalf("too short: %d", c)
	}
	if c := h.do("GET", "/api/v1/software?name=openssl", "", nil, nil); c != 401 {
		t.Fatalf("unauthenticated: %d", c)
	}
}
