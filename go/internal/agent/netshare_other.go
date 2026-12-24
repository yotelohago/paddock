//go:build !windows

package agent

// reachesNetworkShare is Windows only; elsewhere network filesystems are
// reached through automount points (reachesAutomount).
func reachesNetworkShare(string) bool { return false }
