package platform

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// The SSH server's host public keys (ssh_host_*_key.pub), reported so the
// admin apps can pin them: their SSH client then refuses a server whose key
// isn't one of these, instead of asking the user to trust it on first use.
// Only public keys are read; the private keys next to them never are.

// sshHostKeyTypes: what a host key can be (OpenSSH's current host key types).
var sshHostKeyTypes = map[string]bool{
	"ssh-ed25519": true, "ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true, "ssh-rsa": true,
}

// ParseSSHPublicKey reads one OpenSSH public key line ("type base64 [comment]")
// and returns its type and SHA-256 fingerprint, as `ssh-keygen -lf` prints it.
// The key blob must name the same type as the line.
func ParseSSHPublicKey(line []byte) (protocol.SSHHostKey, bool) {
	f := strings.Fields(string(line))
	if len(f) < 2 || !sshHostKeyTypes[f[0]] {
		return protocol.SSHHostKey{}, false
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(blob) < 4 {
		return protocol.SSHHostKey{}, false
	}
	n := binary.BigEndian.Uint32(blob)
	if uint64(n) > uint64(len(blob)-4) || string(blob[4:4+n]) != f[0] {
		return protocol.SSHHostKey{}, false
	}
	sum := sha256.Sum256(blob)
	return protocol.SSHHostKey{Type: f[0], Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])}, true
}

// ParseSSHHostKeys parses the contents of several .pub files: one key per
// type and fingerprint, sorted by type.
func ParseSSHHostKeys(files [][]byte) []protocol.SSHHostKey {
	seen := map[protocol.SSHHostKey]bool{}
	var out []protocol.SSHHostKey
	for _, b := range files {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			if k, ok := ParseSSHPublicKey(sc.Bytes()); ok && !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Fingerprint < out[j].Fingerprint
	})
	return out
}

// ReadSSHHostKeys reads dir/ssh_host_*_key.pub (no SSH server: none).
func ReadSSHHostKeys(dir string) []protocol.SSHHostKey {
	paths, _ := filepath.Glob(filepath.Join(dir, "ssh_host_*_key.pub"))
	var files [][]byte
	for _, p := range paths {
		if b, err := os.ReadFile(p); err == nil && len(b) < 64<<10 {
			files = append(files, b)
		}
	}
	return ParseSSHHostKeys(files)
}

func sshHostKeysCollector(dir string) Collector {
	return collector{"sshHostKeys", defaultTimeout, func(_ context.Context, inv *protocol.Inventory) error {
		if l := ReadSSHHostKeys(dir); len(l) > 0 {
			inv.SSHHostKeys = l
		}
		return nil
	}}
}
