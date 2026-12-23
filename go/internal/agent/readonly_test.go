//go:build readonly

package agent

import (
	"io"
	"log/slog"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// go test -tags readonly ./internal/agent
func TestReadOnlyAgentRefusesEveryCommand(t *testing.T) {
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.handleCommand(protocol.Command{CommandID: "c1"})
	if len(a.outbox) != 1 || a.outbox[0].typ != protocol.TypeCommandRejected {
		t.Fatalf("outbox: %+v", a.outbox)
	}
	if r := a.outbox[0].payload.(protocol.CommandRejected); r.Reason != protocol.RejectReadOnly || r.CommandID != "c1" {
		t.Fatalf("%+v", r)
	}
	if inv := CollectInventory(t.Context(), nil); !inv.ReadOnly {
		t.Fatal("inventory doesn't say read-only")
	}
}

func TestReadOnlyAgentRefusesPowerSettings(t *testing.T) {
	p := &fakePmset{capable: true}
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), autoRestart: newAutoRestart()}
	a.autoRestart.os = fakeAutoRestartOS("darwin", p, "", false)
	a.handleCommand(protocol.Command{CommandID: "p1"})
	if r := a.outbox[0].payload.(protocol.CommandRejected); r.Reason != protocol.RejectReadOnly {
		t.Fatalf("%+v", r)
	}
	if st := a.autoRestart.status(t.Context(), ReadOnly); st.Supported || st.Reason != protocol.AutoRestartReadOnly {
		t.Fatalf("status %+v", st)
	}
	if w := p.writes(); len(w) != 0 {
		t.Fatalf("a read-only agent ran %q", w)
	}
}
