package backup

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const pass = "correct horse battery"

func makeBackup(t *testing.T, dbSize int) ([]byte, map[string][]byte) {
	t.Helper()
	src := t.TempDir()
	db := make([]byte, dbSize)
	rand.Read(db)
	files := map[string][]byte{DBFile: db, "hub-tls.key": []byte("KEY"), "hub-tls.crt": []byte("CRT"), "hub-identity.json": []byte(`{"hubId":"hub_x"}`)}
	for n, b := range files {
		if n != DBFile {
			os.WriteFile(filepath.Join(src, n), b, 0o600)
		}
	}
	var out bytes.Buffer
	err := Write(&out, Source{DataDir: src, Snapshot: func(dest string) error { return os.WriteFile(dest, db, 0o600) },
		Header: Header{HubID: "hub_x", Fingerprint: "ab12", Machines: 3, CreatedAt: time.Unix(1_796_000_000, 0).UTC()}}, pass)
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), files
}

func TestRoundTrip(t *testing.T) {
	for _, size := range []int{0, 10, chunkSize - 30, 3*chunkSize + 7} {
		b, files := makeBackup(t, size)
		h, err := ReadHeader(bytes.NewReader(b))
		if err != nil || h.HubID != "hub_x" || h.Machines != 3 || h.Fingerprint != "ab12" {
			t.Fatalf("header %+v %v", h, err)
		}
		dst := filepath.Join(t.TempDir(), "hub")
		if _, err := Restore(bytes.NewReader(b), pass, dst, false, time.Now()); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		for n, want := range files {
			got, err := os.ReadFile(filepath.Join(dst, n))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("size %d: %s differs (%v)", size, n, err)
			}
		}
		if bytes.Contains(b, []byte("KEY")) && size == 0 {
			t.Fatal("key stored in clear")
		}
	}
}

func TestWrongPassphraseAndTampering(t *testing.T) {
	b, _ := makeBackup(t, 2*chunkSize+100)
	dst := t.TempDir()
	if _, err := Restore(bytes.NewReader(b), "wrong passphrase!", dst, false, time.Now()); !errors.Is(err, ErrPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	cases := map[string][]byte{
		"truncated":    b[:len(b)-200],
		"cut at chunk": b[:len(b)/2],
		"bit flip":     flip(b, len(b)-50),
		"header edit":  bytes.Replace(b, []byte(`"machines":3`), []byte(`"machines":4`), 1),
		"trailing":     append(append([]byte{}, b...), 0, 0, 0, 1, 9),
	}
	for name, c := range cases {
		d := filepath.Join(t.TempDir(), "hub")
		if _, err := Restore(bytes.NewReader(c), pass, d, false, time.Now()); err == nil {
			t.Fatalf("%s: restored", name)
		}
		if _, err := os.Stat(filepath.Join(d, DBFile)); err == nil {
			t.Fatalf("%s: wrote a database", name)
		}
	}
	entries, _ := os.ReadDir(dst)
	if len(entries) != 0 {
		t.Fatalf("failed restore left files: %v", entries)
	}
}

func TestRestoreKeepsExistingHub(t *testing.T) {
	b, files := makeBackup(t, 100)
	dst := t.TempDir()
	os.WriteFile(filepath.Join(dst, DBFile), []byte("old db"), 0o600)
	if _, err := Restore(bytes.NewReader(b), pass, dst, false, time.Now()); !errors.Is(err, ErrDestination) {
		t.Fatalf("over existing hub: %v", err)
	}
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	if _, err := Restore(bytes.NewReader(b), pass, dst, true, now); err != nil {
		t.Fatal(err)
	}
	if old, _ := os.ReadFile(filepath.Join(dst, "pre-restore-20261210-090000", DBFile)); string(old) != "old db" {
		t.Fatal("previous database not kept")
	}
	if got, _ := os.ReadFile(filepath.Join(dst, DBFile)); !bytes.Equal(got, files[DBFile]) {
		t.Fatal("database not restored")
	}
}

func TestShortPassphraseAndNotABackup(t *testing.T) {
	if err := Write(&bytes.Buffer{}, Source{}, "short"); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	if _, err := ReadHeader(bytes.NewReader([]byte("SQLite format 3\x00"))); !errors.Is(err, ErrNotBackup) {
		t.Fatal(err)
	}
}

func flip(b []byte, i int) []byte {
	c := append([]byte{}, b...)
	c[i] ^= 1
	return c
}
