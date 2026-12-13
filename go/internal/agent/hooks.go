package agent

import "context"

// Hooks isolate actions that must never run during tests on a real machine.
type Hooks struct {
	// PowerAction reboots or powers off the machine ("reboot" | "shutdown").
	PowerAction func(ctx context.Context, action string) error
	// Restart re-executes the agent to apply a new config.
	Restart func()
}
