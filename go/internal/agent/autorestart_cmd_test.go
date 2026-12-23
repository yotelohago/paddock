//go:build !readonly

package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestPowerSettingsCommand(t *testing.T) {
	s := newSigner()
	a, _ := testAgent(t, s, nil)
	p := &fakePmset{capable: true}
	a.autoRestart.os = fakeAutoRestartOS("darwin", p, "", false)

	run(a, s, batch("P1", protocol.KindPowerSettings, map[string]any{"autoRestart": true}, "root", 30))
	if r := waitResult(t, a, "P1"); r.Status != protocol.CmdSucceeded {
		t.Fatalf("result %+v", r)
	}
	if !p.on || !strings.Contains(output(a, "P1", "stdout"), "on") {
		t.Fatalf("on=%v output %q", p.on, output(a, "P1", "stdout"))
	}
	if st := a.autoRestart.status(context.Background(), false); !st.On || !st.Supported {
		t.Fatalf("status %+v", st)
	}

	// Malformed args, and a machine whose firmware decides: failed, nothing run.
	for i, args := range []any{map[string]any{}, map[string]any{"autoRestart": false, "lid": true}} {
		id := "PX" + string(rune('0'+i))
		run(a, s, batch(id, protocol.KindPowerSettings, args, "root", 30))
		if r := waitResult(t, a, id); r.Status != protocol.CmdFailed {
			t.Fatalf("%v: %+v", args, r)
		}
	}
	a.autoRestart.os = fakeAutoRestartOS("windows", nil, "", false)
	run(a, s, batch("PW", protocol.KindPowerSettings, map[string]any{"autoRestart": true}, "root", 30))
	if r := waitResult(t, a, "PW"); r.Status != protocol.CmdFailed || r.Error == nil || !strings.Contains(*r.Error, "BIOS/UEFI") {
		t.Fatalf("firmware: %+v", r)
	}

	// Signed by a key the agent doesn't trust: rejected before it runs.
	other := newSigner()
	a.autoRestart.os = fakeAutoRestartOS("darwin", p, "", false)
	run(a, other, batch("PU", protocol.KindPowerSettings, map[string]any{"autoRestart": false}, "root", 30))
	if rj := a.messages(protocol.TypeCommandRejected, "PU"); len(rj) != 1 || rj[0].(protocol.CommandRejected).Reason != protocol.RejectUnknownKey {
		t.Fatalf("untrusted key: %+v", rj)
	}
	if w := p.writes(); len(w) != 1 || !p.on {
		t.Fatalf("writes %q on=%v", w, p.on)
	}
}
