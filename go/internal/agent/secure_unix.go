//go:build !windows

package agent

// SecureDataDir is a no-op on Unix: directories are created 0700 and files
// 0600, owned by root.
func SecureDataDir(Paths) error { return nil }
