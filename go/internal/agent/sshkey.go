//go:build !readonly

package agent

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

// installSSHKey (SPEC §17): adds a public key to a local user's
// authorized_keys, natively (no shell): ~user/.ssh is created 0700 and the
// file kept 0600, both owned by the user. A key already present is left alone.

var (
	sshUserName     = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$|^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)
	sshKeyTypes     = map[string]bool{"ssh-ed25519": true, "ssh-rsa": true, "ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true, "sk-ssh-ed25519@openssh.com": true}
	sshKeyCommentOK = regexp.MustCompile(`^[A-Za-z0-9 _.@:+=,/-]{0,200}$`)
)

// ParseAuthorizedKey validates one public key line ("type base64 [comment]")
// and returns its normalized form and its type+key (for duplicate checks).
func ParseAuthorizedKey(line string) (normalized, identity string, err error) {
	line = strings.TrimSpace(line)
	if strings.ContainsAny(line, "\r\n\x00") || len(line) > 16384 {
		return "", "", errors.New("the public key must be a single line")
	}
	f := strings.Fields(line)
	if len(f) < 2 || !sshKeyTypes[f[0]] {
		return "", "", errors.New("not an SSH public key (ssh-ed25519, ssh-rsa or ecdsa-sha2-…)")
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(blob) < 4 {
		return "", "", errors.New("the public key's data isn't valid base64")
	}
	// The blob starts with the key type: a key can't claim another type.
	n := int(blob[0])<<24 | int(blob[1])<<16 | int(blob[2])<<8 | int(blob[3])
	if n <= 0 || 4+n > len(blob) || string(blob[4:4+n]) != f[0] {
		return "", "", errors.New("the public key's type doesn't match its data")
	}
	comment := strings.Join(f[2:], " ")
	if !sshKeyCommentOK.MatchString(comment) {
		return "", "", errors.New("the key comment has unexpected characters")
	}
	normalized = f[0] + " " + f[1]
	if comment != "" {
		normalized += " " + comment
	}
	return normalized, f[0] + " " + f[1], nil
}

func installAuthorizedKey(userName, keyLine string) (added bool, path string, err error) {
	if runtime.GOOS == "windows" {
		return false, "", errors.New("installing SSH keys isn't supported on Windows yet")
	}
	if !sshUserName.MatchString(userName) {
		return false, "", fmt.Errorf("%q isn't a valid user name", userName)
	}
	line, identity, err := ParseAuthorizedKey(keyLine)
	if err != nil {
		return false, "", err
	}
	u, err := user.Lookup(userName)
	if err != nil {
		return false, "", fmt.Errorf("no local user %q", userName)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if u.HomeDir == "" || !filepath.IsAbs(u.HomeDir) {
		return false, "", fmt.Errorf("user %q has no home directory", userName)
	}
	return appendAuthorizedKey(u.HomeDir, uid, gid, line, identity)
}
