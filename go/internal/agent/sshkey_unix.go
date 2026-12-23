//go:build !readonly && !windows

package agent

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// appendAuthorizedKey does the file work for installAuthorizedKey (tests
// use a temporary home). The user owns their home and can swap anything in
// it at any moment, so every step happens relative to directories opened
// once (os.Root: nothing resolves outside home), symlinks are refused, not
// followed, and ownership is set on open handles, never by path.
func appendAuthorizedKey(home string, uid, gid int, line, identity string) (added bool, path string, err error) {
	dir := filepath.Join(home, ".ssh")
	path = filepath.Join(dir, "authorized_keys")
	hr, err := os.OpenRoot(home)
	if err != nil {
		return false, "", err
	}
	defer hr.Close()
	sr, err := openSSHDir(hr, dir, uid, gid)
	if err != nil {
		return false, "", err
	}
	defer sr.Close()
	cur, err := readAuthorizedKeys(sr, path, uid)
	if err != nil {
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
	if err := replaceInRoot(sr, "authorized_keys", out, uid, gid); err != nil {
		return false, "", err
	}
	return true, path, nil
}

// openSSHDir opens home's .ssh (creating it 0700 for the user when it's
// missing) and checks that what was opened is the plain directory named
// .ssh: not a symlink, not swapped between the check and the open.
func openSSHDir(hr *os.Root, dir string, uid, gid int) (*os.Root, error) {
	created := false
	if _, err := hr.Lstat(".ssh"); errors.Is(err, fs.ErrNotExist) {
		if err := hr.Mkdir(".ssh", 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		created = true
	} else if err != nil {
		return nil, err
	}
	sr, err := hr.OpenRoot(".ssh")
	if err != nil {
		return nil, fmt.Errorf("%s isn't a plain directory", dir)
	}
	d, err := sr.Open(".")
	if err != nil {
		sr.Close()
		return nil, err
	}
	defer d.Close()
	opened, err1 := d.Stat()
	named, err2 := hr.Lstat(".ssh")
	if err1 != nil || err2 != nil || named.Mode()&fs.ModeSymlink != 0 || !named.IsDir() || !os.SameFile(opened, named) {
		sr.Close()
		return nil, fmt.Errorf("%s isn't a plain directory", dir)
	}
	if created {
		if err := d.Chown(uid, gid); err != nil {
			sr.Close()
			return nil, err
		}
		if err := d.Chmod(0o700); err != nil {
			sr.Close()
			return nil, err
		}
	}
	return sr, nil
}

// maxAuthorizedKeys caps what is read back (a real file is a few KB).
const maxAuthorizedKeys = 4 << 20

// readAuthorizedKeys reads the current file (nil when there is none). It
// must be a regular file with no other name (a hard link would let root copy
// a file the user can't read, such as a password database, into one they
// own), belonging to the user or root, and not swapped while it's opened.
func readAuthorizedKeys(sr *os.Root, path string, uid int) ([]byte, error) {
	named, err := sr.Lstat("authorized_keys")
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !named.Mode().IsRegular() {
		return nil, fmt.Errorf("%s isn't a regular file", path)
	}
	// O_NONBLOCK: a FIFO swapped in after the check can't hang the open.
	f, err := sr.OpenFile("authorized_keys", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(fi, named) {
		return nil, fmt.Errorf("%s isn't a regular file", path)
	}
	if links, owner, ok := fileLinksOwner(fi); ok {
		if links != 1 {
			return nil, fmt.Errorf("%s has other names (hard links): refusing to copy it", path)
		}
		if owner != uid && owner != 0 {
			return nil, fmt.Errorf("%s belongs to another user", path)
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, maxAuthorizedKeys+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxAuthorizedKeys {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxAuthorizedKeys)
	}
	return b, nil
}

// replaceInRoot writes data to a new, exclusively created file in r (owned
// by uid:gid, 0600, set on the open file) and renames it over name.
func replaceInRoot(r *os.Root, name string, data []byte, uid, gid int) error {
	var f *os.File
	var tmp string
	for i := 0; ; i++ {
		tmp = "." + name + ".paddock-" + newEpoch()[:12]
		var err error
		// O_CREATE|O_EXCL: never follows or reuses whatever is there.
		f, err = r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) || i >= 3 {
			return err
		}
	}
	err := f.Chown(uid, gid)
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = r.Rename(tmp, name)
	}
	if err != nil {
		r.Remove(tmp)
	}
	return err
}

// fileLinksOwner: the file's link count and owner uid.
func fileLinksOwner(fi fs.FileInfo) (links uint64, uid int, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return uint64(st.Nlink), int(st.Uid), true
}
