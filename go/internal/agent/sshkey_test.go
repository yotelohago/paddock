//go:build !readonly && !windows

package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ed25519Line(t *testing.T, comment string) string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	var b []byte
	b = binary.BigEndian.AppendUint32(b, 11)
	b = append(b, "ssh-ed25519"...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(pub)))
	b = append(b, pub...)
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(b) + " " + comment
}

func TestParseAuthorizedKey(t *testing.T) {
	good := ed25519Line(t, "paddock-web")
	if n, id, err := ParseAuthorizedKey("  " + good + "\n"); err != nil || n != good || !strings.HasPrefix(id, "ssh-ed25519 AAAA") {
		t.Fatalf("%q %q %v", n, id, err)
	}
	f := strings.Fields(good)
	for name, bad := range map[string]string{
		"two lines":     good + "\n" + good,
		"unknown type":  "ssh-dss " + f[1],
		"type mismatch": "ssh-rsa " + f[1],
		"not base64":    "ssh-ed25519 !!!!",
		"command opts":  `command="rm -rf /" ` + good,
		"odd comment":   f[0] + " " + f[1] + " $(reboot)",
	} {
		if _, _, err := ParseAuthorizedKey(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAppendAuthorizedKey(t *testing.T) {
	home := t.TempDir()
	uid, gid := os.Getuid(), os.Getgid()
	k1 := ed25519Line(t, "one")
	line, id, _ := ParseAuthorizedKey(k1)
	added, path, err := appendAuthorizedKey(home, uid, gid, line, id)
	if err != nil || !added {
		t.Fatalf("%v %v", added, err)
	}
	if fi, _ := os.Stat(filepath.Join(home, ".ssh")); fi.Mode().Perm() != 0o700 {
		t.Fatalf(".ssh mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("authorized_keys mode %v", fi.Mode().Perm())
	}
	// Again: already there (also with another comment).
	f := strings.Fields(k1)
	line2, id2, _ := ParseAuthorizedKey(f[0] + " " + f[1] + " other-comment")
	if added, _, err := appendAuthorizedKey(home, uid, gid, line2, id2); err != nil || added {
		t.Fatalf("duplicate: %v %v", added, err)
	}
	// A second key is appended, existing lines kept.
	k2 := ed25519Line(t, "two")
	l2, i2, _ := ParseAuthorizedKey(k2)
	appendAuthorizedKey(home, uid, gid, l2, i2)
	b, _ := os.ReadFile(path)
	if got := strings.Count(string(b), "\n"); got != 2 || !strings.Contains(string(b), "one") || !strings.Contains(string(b), "two") {
		t.Fatalf("file: %q", b)
	}
	// A symlinked .ssh (pointing somewhere else) is refused.
	evil := t.TempDir()
	h2 := t.TempDir()
	os.Symlink(evil, filepath.Join(h2, ".ssh"))
	if _, _, err := appendAuthorizedKey(h2, uid, gid, line, id); err == nil {
		t.Fatal("symlinked .ssh accepted")
	}
}

// The target user owns their home: while root installs a key they can swap
// ~/.ssh for a symlink at any moment (atomically, so it's always there).
// Nothing may ever land outside home.
func TestAppendAuthorizedKeyRaceNeverWritesOutside(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	uid, gid := os.Getuid(), os.Getgid()
	ssh, link := filepath.Join(home, ".ssh"), filepath.Join(home, "link")
	if err := os.Mkdir(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Symlink(outside, link)
	if err := swapPaths(ssh, link); err != nil {
		t.Skip("no atomic rename exchange here:", err)
	}
	swapPaths(ssh, link) // back: .ssh is the directory again
	keys := make([][2]string, 1500)
	for i := range keys {
		keys[i][0], keys[i][1], _ = ParseAuthorizedKey(ed25519Line(t, "race"))
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				swapPaths(ssh, link)
			}
		}
	}()
	for _, k := range keys {
		appendAuthorizedKey(home, uid, gid, k[0], k[1])
	}
	close(stop)
	<-done
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("wrote outside home: %v", names)
	}
}

// A hard link to a file the user can't read (macOS allows linking to any
// file): root must not copy its contents into a file the user owns.
func TestAppendAuthorizedKeyRefusesHardLink(t *testing.T) {
	home, elsewhere := t.TempDir(), t.TempDir()
	uid, gid := os.Getuid(), os.Getgid()
	secret := filepath.Join(elsewhere, "master.passwd")
	os.WriteFile(secret, []byte("root:secret-hash\n"), 0o600)
	os.Mkdir(filepath.Join(home, ".ssh"), 0o700)
	if err := os.Link(secret, filepath.Join(home, ".ssh", "authorized_keys")); err != nil {
		t.Skip("hard links unavailable:", err)
	}
	line, id, _ := ParseAuthorizedKey(ed25519Line(t, "x"))
	if _, _, err := appendAuthorizedKey(home, uid, gid, line, id); err == nil {
		t.Fatal("a hard-linked authorized_keys was accepted")
	}
	b, _ := os.ReadFile(secret)
	if string(b) != "root:secret-hash\n" {
		t.Fatalf("linked file changed: %q", b)
	}
	// A symlinked authorized_keys is refused too.
	h2 := t.TempDir()
	os.Mkdir(filepath.Join(h2, ".ssh"), 0o700)
	os.Symlink(secret, filepath.Join(h2, ".ssh", "authorized_keys"))
	if _, _, err := appendAuthorizedKey(h2, uid, gid, line, id); err == nil {
		t.Fatal("a symlinked authorized_keys was accepted")
	}
}
