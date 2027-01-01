//go:build !windows

package agent

import "os"

// replaceFile renames tmp over path: atomic, and readers keep the old file.
func replaceFile(tmp, path string) error { return os.Rename(tmp, path) }
