// Package backup writes and restores encrypted hub backups.
//
// A backup holds everything needed to bring the same hub back on another
// machine: the database, the hub's TLS identity (so agents' pins still match)
// and its settings. It doesn't hold Tailscale or ACME state: the new host
// signs in and obtains certificates on its own.
//
// Because it contains the hub's private key, a backup is always encrypted with
// a passphrase: scrypt → AES-256-GCM in 64 KiB chunks (counter nonces, the last
// chunk flagged, the clear header authenticated), so it can be streamed and
// any truncation or reordering is detected.
package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/scrypt"
)

const (
	magic         = "paddock-backup v1\n"
	chunkSize     = 64 << 10
	MinPassphrase = 10
	DBFile        = "paddock.db"
)

// Files restored next to the database, besides it. Missing ones are skipped.
var dataFiles = []string{"hub-tls.key", "hub-tls.crt", "hub-identity.json", "hub-settings.json", "vault.json", "aws.json", "aws-credentials.json", "notify.json"}

var (
	ErrPassphrase  = errors.New("wrong passphrase, or the backup is damaged")
	ErrShort       = fmt.Errorf("the passphrase must be at least %d characters", MinPassphrase)
	ErrNotBackup   = errors.New("not a Paddock hub backup")
	ErrDestination = errors.New("the data directory already holds a hub")
)

// Header is stored in clear (and authenticated) so a backup can be identified
// before asking for the passphrase.
type Header struct {
	CreatedAt   time.Time `json:"createdAt"`
	HubID       string    `json:"hubId"`
	Fingerprint string    `json:"fingerprint"`
	Machines    int       `json:"machines"`
	KDF         KDF       `json:"kdf"`
	Nonce       []byte    `json:"noncePrefix"`
}

type KDF struct {
	Name string `json:"name"` // scrypt
	N    int    `json:"n"`
	R    int    `json:"r"`
	P    int    `json:"p"`
	Salt []byte `json:"salt"`
}

// Source describes the hub being backed up.
type Source struct {
	DataDir string
	// Snapshot writes a consistent copy of the database to the given path.
	Snapshot func(dest string) error
	Header   Header // CreatedAt, HubID, Fingerprint, Machines
}

// Write streams an encrypted backup of src to w.
func Write(w io.Writer, src Source, passphrase string) error {
	if len(passphrase) < MinPassphrase {
		return ErrShort
	}
	// Stage next to the data (same disk, 0700): works with a read-only root
	// filesystem and keeps the database copy out of a shared /tmp.
	tmp, err := os.MkdirTemp(src.DataDir, ".backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	snap := filepath.Join(tmp, DBFile)
	if err := src.Snapshot(snap); err != nil {
		return fmt.Errorf("database snapshot: %w", err)
	}

	h := src.Header
	h.KDF = KDF{Name: "scrypt", N: 1 << 16, R: 8, P: 1, Salt: random(16)}
	h.Nonce = random(7)
	head, aead, err := seal(h, passphrase)
	if err != nil {
		return err
	}
	if _, err := w.Write(head); err != nil {
		return err
	}
	cw := &chunkWriter{w: w, aead: aead, prefix: h.Nonce, aad: head, buf: make([]byte, 0, chunkSize)}
	gz := gzip.NewWriter(cw)
	tw := tar.NewWriter(gz)
	add := func(name, path string) error {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: st.Size(), ModTime: st.ModTime(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err = io.Copy(tw, f)
		return err
	}
	if err := add(DBFile, snap); err != nil {
		return err
	}
	for _, name := range dataFiles {
		p := filepath.Join(src.DataDir, name)
		if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := add(name, p); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return cw.Close()
}

// ReadHeader reads the clear header (no passphrase needed).
func ReadHeader(r io.Reader) (Header, error) {
	h, _, err := readHead(bufio.NewReader(r))
	return h, err
}

// Restore decrypts a backup into dataDir, which must not already hold a hub
// unless force is set; then the existing files are moved to a
// pre-restore-<time> folder (never deleted). It returns the backup header.
func Restore(r io.Reader, passphrase, dataDir string, force bool, now time.Time) (Header, error) {
	br := bufio.NewReader(r)
	h, head, err := readHead(br)
	if err != nil {
		return h, err
	}
	aead, err := key(h.KDF, passphrase)
	if err != nil {
		return h, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return h, err
	}
	// Decrypt everything into a staging folder first: nothing in dataDir
	// changes unless the whole backup decrypts and verifies.
	stage, err := os.MkdirTemp(dataDir, ".restore-")
	if err != nil {
		return h, err
	}
	defer os.RemoveAll(stage)
	cr := &chunkReader{r: br, aead: aead, prefix: h.Nonce, aad: head}
	gz, err := gzip.NewReader(cr)
	if err != nil {
		return h, translate(err)
	}
	tr := tar.NewReader(gz)
	allowed := map[string]bool{DBFile: true}
	for _, n := range dataFiles {
		allowed[n] = true
	}
	var got []string
	for {
		th, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return h, translate(err)
		}
		if !allowed[th.Name] || th.Typeflag != tar.TypeReg {
			return h, fmt.Errorf("unexpected entry %q in backup", th.Name)
		}
		f, err := os.OpenFile(filepath.Join(stage, th.Name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return h, err
		}
		_, err = io.Copy(f, tr)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return h, translate(err)
		}
		got = append(got, th.Name)
	}
	// Drain to the authenticated final chunk (detects truncation).
	if _, err := io.Copy(io.Discard, cr); err != nil {
		return h, translate(err)
	}
	if !cr.final {
		return h, ErrPassphrase
	}
	if _, err := os.Stat(filepath.Join(stage, DBFile)); err != nil {
		return h, errors.New("backup has no database")
	}

	existing := []string{}
	for _, n := range append([]string{DBFile, DBFile + "-wal", DBFile + "-shm"}, dataFiles...) {
		if _, err := os.Stat(filepath.Join(dataDir, n)); err == nil {
			existing = append(existing, n)
		}
	}
	if len(existing) > 0 {
		if !force {
			return h, ErrDestination
		}
		keep := filepath.Join(dataDir, "pre-restore-"+now.UTC().Format("20060102-150405"))
		if err := os.Mkdir(keep, 0o700); err != nil {
			return h, err
		}
		for _, n := range existing {
			if err := os.Rename(filepath.Join(dataDir, n), filepath.Join(keep, n)); err != nil {
				return h, err
			}
		}
	}
	for _, n := range got {
		if err := os.Rename(filepath.Join(stage, n), filepath.Join(dataDir, n)); err != nil {
			return h, err
		}
	}
	return h, nil
}

func translate(err error) error {
	if errors.Is(err, errAuth) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, gzip.ErrHeader) {
		return ErrPassphrase
	}
	return err
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func seal(h Header, passphrase string) ([]byte, cipher.AEAD, error) {
	j, err := json.Marshal(h)
	if err != nil {
		return nil, nil, err
	}
	aead, err := key(h.KDF, passphrase)
	if err != nil {
		return nil, nil, err
	}
	return append(append([]byte(magic), j...), '\n'), aead, nil
}

func readHead(r *bufio.Reader) (Header, []byte, error) {
	var h Header
	m := make([]byte, len(magic))
	if _, err := io.ReadFull(r, m); err != nil || string(m) != magic {
		return h, nil, ErrNotBackup
	}
	line, err := r.ReadBytes('\n')
	if err != nil || len(line) > 4096 {
		return h, nil, ErrNotBackup
	}
	if err := json.Unmarshal(line, &h); err != nil || h.KDF.Name != "scrypt" || len(h.Nonce) != 7 || len(h.KDF.Salt) < 16 {
		return h, nil, ErrNotBackup
	}
	// Bound the work a crafted header can demand.
	if h.KDF.N < 1<<14 || h.KDF.N > 1<<20 || h.KDF.R < 1 || h.KDF.R > 16 || h.KDF.P < 1 || h.KDF.P > 4 {
		return h, nil, ErrNotBackup
	}
	return h, append(m, line...), nil
}

func key(k KDF, passphrase string) (cipher.AEAD, error) {
	dk, err := scrypt.Key([]byte(passphrase), k.Salt, k.N, k.R, k.P, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(dk)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// nonce = 7-byte random prefix ‖ 4-byte chunk counter ‖ 1 byte final flag.
func nonce(prefix []byte, n uint32, final bool) []byte {
	b := make([]byte, 12)
	copy(b, prefix)
	binary.BigEndian.PutUint32(b[7:], n)
	if final {
		b[11] = 1
	}
	return b
}

type chunkWriter struct {
	w      io.Writer
	aead   cipher.AEAD
	prefix []byte
	aad    []byte
	buf    []byte
	n      uint32
}

func (c *chunkWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		room := chunkSize - len(c.buf)
		take := min(room, len(p))
		c.buf = append(c.buf, p[:take]...)
		p = p[take:]
		// Flush only when more data follows, so the final chunk is never empty-by-accident.
		if len(c.buf) == chunkSize && len(p) > 0 {
			if err := c.flush(false); err != nil {
				return 0, err
			}
		}
	}
	return total, nil
}

func (c *chunkWriter) flush(final bool) error {
	if c.n == ^uint32(0) {
		return errors.New("backup too large")
	}
	ct := c.aead.Seal(nil, nonce(c.prefix, c.n, final), c.buf, c.aad)
	c.n++
	c.buf = c.buf[:0]
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(ct)))
	if _, err := c.w.Write(l[:]); err != nil {
		return err
	}
	_, err := c.w.Write(ct)
	return err
}

// Close writes the last (flagged) chunk.
func (c *chunkWriter) Close() error { return c.flush(true) }

var errAuth = errors.New("authentication failed")

type chunkReader struct {
	r      io.Reader
	aead   cipher.AEAD
	prefix []byte
	aad    []byte
	plain  bytes.Buffer
	n      uint32
	final  bool
}

func (c *chunkReader) Read(p []byte) (int, error) {
	for c.plain.Len() == 0 {
		if c.final {
			return 0, io.EOF
		}
		var l [4]byte
		if _, err := io.ReadFull(c.r, l[:]); err != nil {
			return 0, io.ErrUnexpectedEOF
		}
		size := binary.BigEndian.Uint32(l[:])
		if size > chunkSize+uint32(c.aead.Overhead()) || size < uint32(c.aead.Overhead()) {
			return 0, errAuth
		}
		ct := make([]byte, size)
		if _, err := io.ReadFull(c.r, ct); err != nil {
			return 0, io.ErrUnexpectedEOF
		}
		// A chunk is either final or not; try "not final" first (the common case).
		pt, err := c.aead.Open(nil, nonce(c.prefix, c.n, false), ct, c.aad)
		if err != nil {
			if pt, err = c.aead.Open(nil, nonce(c.prefix, c.n, true), ct, c.aad); err != nil {
				return 0, errAuth
			}
			c.final = true
			// Nothing may follow the final chunk.
			var one [1]byte
			if k, _ := c.r.Read(one[:]); k > 0 {
				return 0, errAuth
			}
		}
		c.n++
		c.plain.Write(pt)
	}
	return c.plain.Read(p)
}
