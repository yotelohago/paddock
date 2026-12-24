package platform

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Throwaway example keys; fingerprints as `ssh-keygen -lf` prints them.
const (
	exampleEd25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIxA9cP2OK8aDUz8Apq3RvHOCE4DsdZ2kp2ZHgb/tG/U root@example.com\n"
	exampleECDSA   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBNexZ4rm616vVhAXJ+LunZ0WRE7SBeT87uz1ZWACDl6pt8Yp550RO1qPId2IO7bVdJiRaABJovDl1vZnNWKC9PA= root@example.com\n"
	exampleRSA     = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDMKrVpqmhF4gLyfJJ6FLl5o7x4R88VMGp7n/RtVdp5CfvC8aBus5neaQVsH72IKpyFKrXzRUuRkfVCZcGh+GzJey0U4PZqkaln33t122hOe/+rUsQbImV7QGIkkCBkmSbPjeuVxXx8swEZyzBQ5CHCPFxnQpEI+GAiSJYucfUlbw== root@example.com\n"
)

var exampleHostKeys = []protocol.SSHHostKey{
	{Type: "ecdsa-sha2-nistp256", Fingerprint: "SHA256:zp8i0QkRuxJEF00Sg2NyyIhGvk1UA8TqD+feDspnceE"},
	{Type: "ssh-ed25519", Fingerprint: "SHA256:r14yXER44cUHGj5QsC3vqModAtHOttjUB50q1d/beuY"},
	{Type: "ssh-rsa", Fingerprint: "SHA256:8khT/ST4+P/ZpSaO4mNLl7WUCq3HvbfegKKTAs7CCfA"},
}

func TestParseSSHHostKeys(t *testing.T) {
	got := ParseSSHHostKeys([][]byte{[]byte(exampleRSA), []byte(exampleEd25519), []byte(exampleECDSA), []byte(exampleEd25519)})
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	for i := range got {
		if got[i] != exampleHostKeys[i] {
			t.Errorf("%d: got %+v, want %+v", i, got[i], exampleHostKeys[i])
		}
	}
	// CRLF (Windows), no comment.
	if k, ok := ParseSSHPublicKey([]byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIxA9cP2OK8aDUz8Apq3RvHOCE4DsdZ2kp2ZHgb/tG/U\r")); !ok || k != exampleHostKeys[1] {
		t.Fatalf("crlf: %+v %v", k, ok)
	}
}

func TestParseSSHPublicKeyRejectsGarbage(t *testing.T) {
	for _, line := range []string{
		"",
		"# comment",
		"ssh-dss AAAAB3NzaC1kc3MAAACBAP root@x", // not a host key type we report
		"ssh-ed25519 not-base64!",               // bad base64
		"ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIIxA9cP2OK8aDUz8Apq3RvHOCE4DsdZ2kp2ZHgb/tG/U", // blob says ed25519
		"ssh-ed25519 AAAA",                    // too short
		"ssh-ed25519 /////w==",                // length past the end
		"-----BEGIN OPENSSH PRIVATE KEY-----", // a private key file (only the header; secret-scan:allow)
	} {
		if k, ok := ParseSSHPublicKey([]byte(line)); ok {
			t.Errorf("%q parsed as %+v", line, k)
		}
	}
}

func TestReadSSHHostKeys(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"ssh_host_ed25519_key.pub": exampleEd25519,
		"ssh_host_ecdsa_key.pub":   exampleECDSA,
		"ssh_host_rsa_key.pub":     exampleRSA,
		"ssh_host_ed25519_key":     "-----BEGIN OPENSSH PRIVATE KEY-----\n", // never read (only the header; secret-scan:allow)
		"ssh_config":               exampleRSA,
	} {
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600)
	}
	if got := ReadSSHHostKeys(dir); len(got) != 3 || got[1] != exampleHostKeys[1] {
		t.Fatalf("got %+v", got)
	}
	if got := ReadSSHHostKeys(filepath.Join(dir, "missing")); got != nil {
		t.Fatalf("no server: %+v", got)
	}
}
