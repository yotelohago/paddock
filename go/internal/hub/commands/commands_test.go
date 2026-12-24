package commands

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/clock"
	"github.com/yotelohago/paddock/go/internal/hub/events"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

var t0 = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

func newService(t *testing.T, statuses ...string) (*Service, store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "hub.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	st.EnrollMachine(ctx, store.EnrollParams{NewMachineID: "m1", HardwareUUID: "HW-1", AgentToken: store.TokenRecord{ID: "a", Salt: []byte{}, Hash: []byte{}}, Now: t0})
	var cmds []store.Command
	for i, s := range statuses {
		cmds = append(cmds, store.Command{ID: "c" + string(rune('0'+i)), BatchID: "b1", MachineID: "m1", Kind: "shell",
			Args: []byte(`{"script":"echo hi"}`), RunAs: "root", TimeoutSec: 60, Status: s, CreatedAt: t0})
	}
	if err := st.CreateBatch(ctx, store.Batch{BatchID: "b1", Payload: "cGF5", KeyID: "k1", Signature: "c2ln", Kind: "shell",
		Actor: "Alex's Mac (k1)", CreatedAt: t0, ExpiresAt: t0.Add(10 * time.Minute)}, cmds); err != nil {
		t.Fatal(err)
	}
	return &Service{Store: st, Clock: clock.NewFake(t0), Bus: events.NewBus(), HubID: "hub_test"}, st
}

func status(t *testing.T, st store.Store, id string) string {
	t.Helper()
	c, err := st.GetCommand(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return c.Status
}

// An agent reports only known final statuses, only for commands that
// haven't finished, and never moves one back a step.
func TestAgentReportsFollowTheLifecycle(t *testing.T) {
	ctx := context.Background()
	zero, one := int64(0), int64(1)
	for _, final := range []string{protocol.CmdSucceeded, protocol.CmdFailed, protocol.CmdTimedOut, protocol.CmdCancelled, protocol.CmdRejected, protocol.CmdExpired} {
		t.Run("after "+final, func(t *testing.T) {
			s, st := newService(t, final)
			s.Accepted(ctx, "m1", protocol.CommandAccepted{CommandID: "c0", StartedAt: t0})
			s.Result(ctx, "m1", protocol.CommandResult{CommandID: "c0", ExitCode: &one, Status: protocol.CmdFailed})
			s.Rejected(ctx, "m1", protocol.CommandRejected{CommandID: "c0", Reason: "badSignature"})
			if got := status(t, st, "c0"); got != final {
				t.Fatalf("a finished command changed: %s -> %s", final, got)
			}
		})
	}
	s, st := newService(t, protocol.CmdSent, protocol.CmdSent, protocol.CmdSent)
	// Made-up and hub-only statuses in a result: ignored.
	for _, bad := range []string{"queued", "sent", "running", "rejected", "expired", "pwned", ""} {
		s.Result(ctx, "m1", protocol.CommandResult{CommandID: "c0", ExitCode: &zero, Status: bad})
		if got := status(t, st, "c0"); got != protocol.CmdSent {
			t.Fatalf("result status %q gave %s", bad, got)
		}
	}
	// The normal path: accepted, then a result; a second result doesn't overwrite it.
	s.Accepted(ctx, "m1", protocol.CommandAccepted{CommandID: "c0", StartedAt: t0})
	if got := status(t, st, "c0"); got != protocol.CmdRunning {
		t.Fatalf("accepted: %s", got)
	}
	s.Result(ctx, "m1", protocol.CommandResult{CommandID: "c0", ExitCode: &zero, Status: protocol.CmdSucceeded})
	s.Result(ctx, "m1", protocol.CommandResult{CommandID: "c0", ExitCode: &one, Status: protocol.CmdFailed})
	s.Accepted(ctx, "m1", protocol.CommandAccepted{CommandID: "c0", StartedAt: t0})
	if got := status(t, st, "c0"); got != protocol.CmdSucceeded {
		t.Fatalf("after a second result and a late accept: %s", got)
	}
	// Running, then rejected (a late signature check): allowed, then final.
	s.Accepted(ctx, "m1", protocol.CommandAccepted{CommandID: "c1", StartedAt: t0})
	s.Rejected(ctx, "m1", protocol.CommandRejected{CommandID: "c1", Reason: "badSignature"})
	s.Result(ctx, "m1", protocol.CommandResult{CommandID: "c1", ExitCode: &zero, Status: protocol.CmdSucceeded})
	if got := status(t, st, "c1"); got != protocol.CmdRejected {
		t.Fatalf("rejected then a result: %s", got)
	}
	// Another machine's report: ignored.
	s.Result(ctx, "m2", protocol.CommandResult{CommandID: "c2", ExitCode: &zero, Status: protocol.CmdSucceeded})
	if got := status(t, st, "c2"); got != protocol.CmdSent {
		t.Fatalf("a foreign report: %s", got)
	}
}

// Delivery marks a command sent only while it is still queued: an agent
// that answered first isn't moved back.
func TestSentOnlyFromQueued(t *testing.T) {
	ctx := context.Background()
	_, st := newService(t, protocol.CmdRunning)
	if _, err := st.UpdateCommand(ctx, "c0", sentIfQueued); err == nil {
		t.Fatal("sentIfQueued changed a running command")
	}
	if got := status(t, st, "c0"); got != protocol.CmdRunning {
		t.Fatalf("status %s", got)
	}
}

// A Windows exit code (unsigned 32-bit, 0xC0000005 = 3221225477) goes from
// the agent's result through the store to the command record whole, and is
// 64-bit in every type it passes through, so a 32-bit hub (linux/arm) can
// hold it.
func TestWindowsExitCodeKeptWhole(t *testing.T) {
	const crash = 3221225477
	for _, typ := range []reflect.Type{reflect.TypeOf(protocol.CommandResult{}), reflect.TypeOf(protocol.CommandRecord{}),
		reflect.TypeOf(store.Command{}), reflect.TypeOf(protocol.Container{})} {
		f, _ := typ.FieldByName("ExitCode")
		if f.Type != reflect.TypeOf((*int64)(nil)) {
			t.Errorf("%s.ExitCode is %s: a 32-bit hub can't hold %d", typ, f.Type, int64(crash))
		}
	}
	ctx := context.Background()
	s, st := newService(t, protocol.CmdSent)
	var res protocol.CommandResult
	if err := json.Unmarshal([]byte(`{"commandId":"c0","exitCode":3221225477,"durationMs":5,"status":"failed"}`), &res); err != nil {
		t.Fatal(err)
	}
	s.Result(ctx, "m1", res)
	c, err := st.GetCommand(ctx, "c0")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(Record(c))
	if !strings.Contains(string(b), `"exitCode":3221225477`) {
		t.Fatalf("record %s", b)
	}
}
