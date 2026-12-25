//go:build readonly

package agent

import (
	"context"
	"encoding/json"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// ReadOnly: this agent was built with -tags readonly (SPEC C1). The command
// runner (shell scripts, updates, power actions, config changes) isn't
// compiled in, so nothing a hub or admin sends can change the machine.
const ReadOnly = true

func defaultHooks() Hooks { return Hooks{} }

type runner struct{ a *Agent }

func newRunner(a *Agent) *runner { return &runner{a: a} }

func (r *runner) start(context.Context, verified) {}

func (r *runner) cancel(string, func(kind string, args json.RawMessage) error) (bool, bool) {
	return false, true
}

// refuseReadOnly answers every command without looking at it.
func (a *Agent) refuseReadOnly(c protocol.Command) {
	detail := "this agent is read-only: it has no command runner"
	a.Log.Info("refused command (read-only agent)", "command", c.CommandID)
	a.sendCmd(protocol.TypeCommandRejected, protocol.CommandRejected{CommandID: c.CommandID, Reason: protocol.RejectReadOnly, Detail: &detail})
}
