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
