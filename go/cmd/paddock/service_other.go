//go:build !windows

package main

import "errors"

func runningAsService() bool { return false }

func runService() {}

func agentService([]string) error {
	return errors.New("`paddock agent service` is for Windows; on macOS and Linux the agent runs under launchd or systemd")
}
