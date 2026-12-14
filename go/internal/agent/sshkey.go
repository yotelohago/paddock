//go:build !readonly

package agent

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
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

// appendAuthorizedKey does the file work for installAuthorizedKey (tests
// use a temporary home).
func appendAuthorizedKey(home string, uid, gid int, line, identity string) (added bool, path string, err error) {
	dir := filepath.Join(home, ".ssh")
	// Refuse symlinks: a user mustn't redirect root's write elsewhere.
	if fi, err := os.Lstat(dir); err == nil && (fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir()) {
		return false, "", fmt.Errorf("%s isn't a plain directory", dir)
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return false, "", err
		}
		if err := os.Lchown(dir, uid, gid); err != nil {
			return false, "", err
		}
	} else if err != nil {
		return false, "", err
	}
	path = filepath.Join(dir, "authorized_keys")
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return false, "", fmt.Errorf("%s isn't a regular file", path)
	}
	cur, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, "", err
	}
	sc := bufio.NewScanner(bytes.NewReader(cur))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if _, id, err := ParseAuthorizedKey(sc.Text()); err == nil && id == identity {
			return false, path, nil
		}
		// Lines with options ("from=… ssh-ed25519 …") also count.
		if strings.Contains(sc.Text(), " "+strings.Fields(identity)[1]) {
			return false, path, nil
		}
	}
	out := cur
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, []byte(line+"\n")...)
	tmp := path + ".paddock-tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, "", err
	}
	if _, err := f.Write(out); err != nil {
		f.Close()
		os.Remove(tmp)
		return false, "", err
	}
	f.Close()
	if err := os.Lchown(tmp, uid, gid); err != nil {
		os.Remove(tmp)
		return false, "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return false, "", err
	}
	return true, path, nil
}
