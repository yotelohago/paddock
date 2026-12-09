package status

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/clock"
	"github.com/yotelohago/paddock/go/internal/hub/store"
)

func TestEngineRecordsTransitions(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "e.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t0 := time.Date(2026, 12, 7, 22, 0, 0, 0, time.UTC)
	c := clock.NewFake(t0)
	var got []Transition
	e := &Engine{Store: st, Clock: c, Config: DefaultConfig(), OnTransition: func(tr Transition) { got = append(got, tr) }}

	if _, err := st.EnrollMachine(ctx, store.EnrollParams{NewMachineID: "m1", HardwareUUID: "HW", Now: t0,
		AgentToken: store.TokenRecord{ID: "a", Salt: []byte{}, Hash: []byte{}}}); err != nil {
		t.Fatal(err)
	}
	// Enrolled machine starts as neverSeen; a sweep is a no-op.
	if err := e.Sweep(ctx); err != nil || len(got) != 0 {
		t.Fatalf("sweep on neverSeen: %v %v", err, got)
	}
	// Connect + heartbeat.
	st.UpdateMachine(ctx, "m1", func(m *store.Machine) error {
		now := c.Now()
		m.ConnectedAt, m.LastHeartbeatAt = &now, &now
		return nil
	})
	e.Recompute(ctx, "m1")
	c.Advance(50 * time.Second)
	e.Sweep(ctx)
	c.Advance(80 * time.Second)
	e.Sweep(ctx)
	e.Sweep(ctx) // no duplicate transition

	want := []State{Online, Unresponsive, Offline}
	if len(got) != len(want) {
		t.Fatalf("transitions: %+v", got)
	}
	for i, w := range want {
		if got[i].To != w {
			t.Fatalf("transition %d = %s, want %s", i, got[i].To, w)
		}
	}
	hist, _ := st.ListStatusEvents(ctx, "m1", t0)
	if len(hist) != 3 || hist[0].From != "neverSeen" || hist[2].Reason != ReasonHeartbeatTimeout {
		t.Fatalf("history: %+v", hist)
	}
}
