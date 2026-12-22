//go:build !readonly

package agent

import (
	"context"
)

// container carries out a verified `container` command: an Engine API call,
// or the engine's CLI with an argv list (compose, run). The inventory is
// refreshed afterwards so the counts follow.
func (r *runner) container(ctx context.Context, v verified) cmdResult {
	a := r.a
	if a.containers == nil {
		return failed("containers aren't available on this agent")
	}
	defer signal(a.invReq)
	plan, err := a.containers.Plan(ctx, v.Batch.Args)
	if err != nil {
		return failed("%v", err)
	}
	if plan.API != nil {
		seq := int64(0)
		say := func(s string) { r.output(v.CommandID, "stdout", seq, s); seq++ }
		if err := plan.API(ctx, say); err != nil {
			return failed("%v", err)
		}
		return ok()
	}
	if len(plan.Argv) == 0 {
		return failed("nothing to run")
	}
	return r.runArgvEnv(ctx, v, "", plan.Argv, plan.Env)
}
