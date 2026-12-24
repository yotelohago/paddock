package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// The enrollment token can reach `paddock agent enroll` and `paddock agent
// service install` without being in the process's arguments, where any local
// user can read it (/proc/<pid>/cmdline, ps):
//
//   - PADDOCK_ENROLL_TOKEN in the environment. Only the process's owner (and
//     root) can read its environment on Linux and macOS. install.sh and the
//     package scripts use this.
//   - --token-file PATH: a regular file (not a symlink), mode 0600, owned by
//     root or the user running the command (or sudo/pkexec's caller), holding
//     just the token; on Windows, owned by SYSTEM, Administrators or an
//     administrator and readable by no one else (its ACL). For people
//     enrolling by hand and the MSI's ENROLL_TOKEN_FILE; the caller deletes it.
//
// --token still works. Giving more than one of the three is refused, so a
// stale variable can't silently win over what was typed.
const enrollTokenEnv = "PADDOCK_ENROLL_TOKEN"

// maxTokenFile bounds what --token-file reads: a token is ~50 bytes.
const maxTokenFile = 4096

// tokenFlags registers --token and --token-file. install.sh looks for
// PADDOCK_ENROLL_TOKEN in `paddock agent enroll --help` to know that this
// binary takes the token from the environment: keep it in the usage text.
func tokenFlags(fs *flag.FlagSet, token, file *string) {
	fs.StringVar(token, "token", "", "enrollment token (et_…); visible to other local users in the process list: prefer --token-file or "+enrollTokenEnv)
	fs.StringVar(file, "token-file", "", "read the enrollment token from this file (mode 0600, owned by root or you; on Windows readable only by SYSTEM and Administrators), or set "+enrollTokenEnv+" in the environment")
}

// enrollToken returns the token from exactly one of --token, --token-file and
// PADDOCK_ENROLL_TOKEN (empty if none was given), and removes the variable
// from this process's environment so the commands it runs don't inherit it.
// Errors never contain the token or the file's contents.
func enrollToken(flagToken, file string) (string, error) {
	envToken, inEnv := os.LookupEnv(enrollTokenEnv)
	if inEnv {
		os.Unsetenv(enrollTokenEnv)
	}
	n := 0
	for _, given := range []bool{flagToken != "", file != "", inEnv && envToken != ""} {
		if given {
			n++
		}
	}
	if n > 1 {
		return "", errors.New("give the enrollment token once: --token, --token-file or " + enrollTokenEnv)
	}
	switch {
	case file != "":
		return readTokenFile(file)
	case inEnv && envToken != "":
		t := strings.TrimSpace(envToken)
		if !tokenChars(t) {
			return "", errors.New(enrollTokenEnv + " has unexpected characters")
		}
		return t, nil
	}
	return flagToken, nil
}

// tokenChars reports whether t is a non-empty token of the characters
// enrollment tokens use (the same set install.sh allows).
func tokenChars(t string) bool {
	if t == "" {
		return false
	}
	for _, c := range t {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// readTokenFile reads --token-file after checking that only its owner can
// read it, that the owner is someone who could have run this command anyway,
// and that it isn't a symlink or swapped while it's read.
func readTokenFile(path string) (string, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("--token-file: %w", err)
	}
	if before.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("--token-file: %s is a symbolic link", path)
	}
	if !before.Mode().IsRegular() {
		return "", fmt.Errorf("--token-file: %s is not a regular file", path)
	}
	if err := checkTokenFileOwner(path, before); err != nil {
		return "", err
	}
	f, err := openNoFollow(path)
	if err != nil {
		return "", fmt.Errorf("--token-file: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxTokenFile+1))
	if err != nil {
		return "", fmt.Errorf("--token-file: read %s: %w", path, err)
	}
	after, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("--token-file: %w", err)
	}
	if !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) || before.Mode() != after.Mode() {
		return "", fmt.Errorf("--token-file: %s changed while it was read", path)
	}
	if len(b) > maxTokenFile {
		return "", fmt.Errorf("--token-file: %s is too large for a token", path)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("--token-file: %s is empty", path)
	}
	if !tokenChars(t) {
		return "", fmt.Errorf("--token-file: %s must hold only the token (one line)", path)
	}
	return t, nil
}
