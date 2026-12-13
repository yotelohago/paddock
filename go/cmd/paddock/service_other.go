//go:build !windows && !darwin

package main

import "errors"

func runningAsService() bool { return false }

func runService() {}

func agentService([]string) error {
	return errors.New("`paddock agent service` is for Windows and macOS; on Linux the packages install a systemd or OpenRC service")
}
