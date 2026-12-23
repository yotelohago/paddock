//go:build !readonly

package agent

import "golang.org/x/sys/unix"

// swapPaths atomically exchanges two directory entries (tests: a user
// swapping ~/.ssh for a symlink while root works in it).
func swapPaths(a, b string) error { return unix.RenamexNp(a, b, unix.RENAME_SWAP) }
