//go:build !windows

package platform

import "syscall"

// SignalProcess asks a process to quit (SIGTERM) or ends it (SIGKILL).
func SignalProcess(pid int, force bool) error {
	sig := syscall.SIGTERM
	if force {
		sig = syscall.SIGKILL
	}
	return syscall.Kill(pid, sig)
}

// ProcessAlive reports whether pid still exists (signal 0).
func ProcessAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
