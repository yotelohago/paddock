//go:build windows

package main

import (
	"errors"
	"os"
)

// File modes and owners don't describe who can read a file on Windows (its
// ACL does), so --token-file isn't offered there: use PADDOCK_ENROLL_TOKEN.
func checkTokenFileOwner(string, os.FileInfo) error {
	return errors.New("--token-file isn't supported on Windows: set " + enrollTokenEnv + " instead")
}

func openNoFollow(path string) (*os.File, error) { return os.Open(path) }
