package protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"time"
)

// Machine secrets (SPEC §26): an admin Mac encrypts a vault value separately
// for each machine (HPKE to the agent's key), signs the bundle, and the hub
// only stores and relays it. The agent verifies the signature against its
// pinned admin keys, decrypts locally and writes a file.

const SecretPayloadType = "paddock.secret.v1"

// HPKE suites for machine secrets: KEM, then HKDF-SHA256 and the AEAD.
//   - "xwing": X-Wing (ML-KEM-768 + X25519, KEM 0x647a) with AES-256-GCM,
//     post-quantum; used by admin Macs on macOS 26 and later.
//   - "x25519": DHKEM(X25519, HKDF-SHA256) (KEM 0x0020) with
//     ChaCha20-Poly1305; for older admin Macs.
const (
	SecretKEMXWing  = "xwing"
	SecretKEMX25519 = "x25519"
)

// SecretKey is one of an agent's public keys for machine secrets.
type SecretKey struct {
	KEM string `json:"kem"` // xwing | x25519
	Key string `json:"key"` // base64 of the serialized HPKE public key
}

// Secret destination formats.
const (
	SecretFormatFile = "file" // the value as is
	SecretFormatEnv  = "env"  // NAME="value", for systemd EnvironmentFile and similar
)

// SecretTarget is one machine's entry in a signed bundle. The ciphertext
// itself travels next to the bundle (so a bundle for many machines stays
// small); the signed digest pins it, so the hub can't substitute its own
// ciphertext even though it knows every agent's public key.
type SecretTarget struct {
	MachineID string `json:"machineId"`
	KEM       string `json:"kem,omitempty"`
	// Digest: base64 SHA-256 of the ciphertext bytes.
	Digest string `json:"digest,omitempty"`
}

// The ciphertext is base64 of the HPKE encapsulated key followed by the
// sealed value (single-shot HPKE, no AAD), info = SecretInfo(...).

// SecretPayload is what an admin signs (Signed.Payload). Remove is a signed
// tombstone: the agent deletes the file. Version must grow for each name
// on each machine; the agent ignores older or equal versions, so the hub
// can't roll a secret back or replay a removed one.
type SecretPayload struct {
	T        string         `json:"t"`
	HubID    string         `json:"hubId"`
	Name     string         `json:"name"`
	Version  int64          `json:"version"`
	IssuedAt time.Time      `json:"issuedAt"`
	Remove   bool           `json:"remove,omitempty"`
	Format   string         `json:"format,omitempty"`  // file (default) | env
	EnvName  string         `json:"envName,omitempty"` // for format env
	Owner    string         `json:"owner,omitempty"`   // user who may read the file; default root
	Restart  string         `json:"restart,omitempty"` // service to restart after a change
	Targets  []SecretTarget `json:"targets"`
}

// SecretInfo is the HPKE info string: it binds a ciphertext to its hub,
// machine, name and version, so the hub can't move it elsewhere.
func SecretInfo(hubID, machineID, name string, version int64) []byte {
	return []byte(SecretPayloadType + "\n" + hubID + "\n" + machineID + "\n" + name + "\n" + strconv.FormatInt(version, 10))
}

var (
	secretNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	envNameRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	ownerRe      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}$`)
)

// ValidSecretName: a file name, nothing that could leave the secrets folder.
func ValidSecretName(s string) bool { return secretNameRe.MatchString(s) }

// MaxSecretTargets and MaxSecretSize bound a bundle.
const (
	MaxSecretTargets = 500
	MaxSecretSize    = 64 << 10
)

// Validate checks the shape of a payload (the hub and the agent both call it).
func (p SecretPayload) Validate() error {
	switch {
	case p.T != SecretPayloadType:
		return fmt.Errorf("type %q", p.T)
	case p.HubID == "":
		return fmt.Errorf("hubId is required")
	case !ValidSecretName(p.Name):
		return fmt.Errorf("name %q: letters, digits, dot, dash, underscore; up to 64", p.Name)
	case p.Version < 1:
		return fmt.Errorf("version must be positive")
	case len(p.Targets) == 0 || len(p.Targets) > MaxSecretTargets:
		return fmt.Errorf("1 to %d machines", MaxSecretTargets)
	}
	if !p.Remove {
		switch p.Format {
		case "", SecretFormatFile:
		case SecretFormatEnv:
			if !envNameRe.MatchString(p.EnvName) {
				return fmt.Errorf("environment variable name %q", p.EnvName)
			}
		default:
			return fmt.Errorf("format %q", p.Format)
		}
		if p.Owner != "" && !ownerRe.MatchString(p.Owner) {
			return fmt.Errorf("owner %q", p.Owner)
		}
		if p.Restart != "" {
			if err := ValidServiceName(p.Restart); err != nil {
				return fmt.Errorf("restart: %w", err)
			}
		}
	}
	seen := map[string]bool{}
	for _, t := range p.Targets {
		if t.MachineID == "" || seen[t.MachineID] {
			return fmt.Errorf("machine ids must be unique")
		}
		seen[t.MachineID] = true
		if p.Remove {
			continue
		}
		if t.KEM != SecretKEMXWing && t.KEM != SecretKEMX25519 {
			return fmt.Errorf("kem %q", t.KEM)
		}
		if len(t.Digest) != 44 {
			return fmt.Errorf("digest for %s", t.MachineID)
		}
	}
	return nil
}

// Target returns the entry for a machine.
func (p SecretPayload) Target(machineID string) (SecretTarget, bool) {
	for _, t := range p.Targets {
		if t.MachineID == machineID {
			return t, true
		}
	}
	return SecretTarget{}, false
}

// SecretDelivery is one signed bundle and this machine's ciphertext (empty
// for a removal).
type SecretDelivery struct {
	Bundle     Signed `json:"bundle"`
	Ciphertext string `json:"ciphertext,omitempty"`
}

// Secrets is hub -> agent: the latest delivery per name the hub holds for
// the machine, removals included. Sent on connect and on change.
type Secrets struct {
	Deliveries []SecretDelivery `json:"deliveries"`
}

// SecretStatus is what the agent reports per name (never the value).
type SecretStatus struct {
	Name      string    `json:"name"`
	Version   int64     `json:"version"`
	Path      string    `json:"path,omitempty"`
	Removed   bool      `json:"removed,omitempty"`
	AppliedAt time.Time `json:"appliedAt"`
	Error     string    `json:"error,omitempty"`
}

// SecretAssignment is one (machine, name) as the hub stores it, for the app.
type SecretAssignment struct {
	MachineID string    `json:"machineId"`
	Name      string    `json:"name"`
	Version   int64     `json:"version"`
	Removed   bool      `json:"removed,omitempty"`
	Format    string    `json:"format,omitempty"`
	EnvName   string    `json:"envName,omitempty"`
	Owner     string    `json:"owner,omitempty"`
	Restart   string    `json:"restart,omitempty"`
	Actor     string    `json:"actor"`
	UpdatedAt time.Time `json:"updatedAt"`
	// Status: what the machine last reported for this name, if anything.
	Status *SecretStatus `json:"status,omitempty"`
}

// SecretsRequest is POST /api/v1/secrets: the signed bundle and, unless it
// is a removal, each target's ciphertext by machine id.
type SecretsRequest struct {
	Bundle      Signed            `json:"bundle"`
	Ciphertexts map[string]string `json:"ciphertexts,omitempty"`
}

// MaxSecretCiphertext bounds one machine's ciphertext (base64): the value
// limit plus the X-Wing encapsulated key and the AEAD tag.
const MaxSecretCiphertext = (MaxSecretSize+2048)*4/3 + 4

// CheckCiphertext verifies that ct (base64) is the one the bundle signed.
func CheckCiphertext(t SecretTarget, ct string) ([]byte, error) {
	if ct == "" || len(ct) > MaxSecretCiphertext {
		return nil, fmt.Errorf("ciphertext for %s is missing or too large", t.MachineID)
	}
	raw, err := base64.StdEncoding.DecodeString(ct)
	if err != nil {
		return nil, fmt.Errorf("ciphertext for %s: %w", t.MachineID, err)
	}
	sum := sha256.Sum256(raw)
	if base64.StdEncoding.EncodeToString(sum[:]) != t.Digest {
		return nil, fmt.Errorf("ciphertext for %s doesn't match the signed digest", t.MachineID)
	}
	return raw, nil
}
