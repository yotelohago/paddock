package platform

import (
	"context"
	"os/exec"
)

// Start starts argv (never through a shell) in the background with Run's
// clean environment plus env, as asUser when set. The caller must Wait.
func Start(asUser string, env []string, name string, args ...string) (*exec.Cmd, error) {
	path, err := LookPath(name)
	if err != nil {
		return nil, err
	}
	// A context that never ends: prepare sets Cancel, which needs one.
	cmd := exec.CommandContext(context.Background(), path, args...)
	if err := prepare(cmd, asUser); err != nil {
		return nil, err
	}
	cmd.Env = append(cmd.Env, env...)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return cmd, nil
}
