//go:build !darwin && !linux && !windows

package agent

func gatherInstallFacts(*installFacts) {}
