//go:build !readonly

package agent

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

// Machine secrets (SPEC §26). The agent holds two HPKE private keys (X-Wing
// and X25519) in its root-only state dir, verifies each bundle against its
// pinned admin keys, decrypts locally and writes the value under SecretsDir.
// It keeps the latest bundle per name (ciphertext only) so values come back
// after a reboot without the hub. Values are never logged or reported.

func secretKEM(name string) (hpke.KEM, hpke.AEAD, bool) {
	switch name {
	case protocol.SecretKEMXWing:
		return hpke.MLKEM768X25519(), hpke.AES256GCM(), true
	case protocol.SecretKEMX25519:
		return hpke.DHKEM(ecdh.X25519()), hpke.ChaCha20Poly1305(), true
	}
	return nil, nil, false
}

var secretKEMs = []string{protocol.SecretKEMXWing, protocol.SecretKEMX25519}

type secretStore struct {
	mu    sync.Mutex
	a     *Agent
	keys  map[string]hpke.PrivateKey
	state map[string]storedSecret
}

type storedSecret struct {
	Delivery protocol.SecretDelivery `json:"delivery"`
	Status   protocol.SecretStatus   `json:"status"`
}

func secretKeysPath(p Paths) string  { return filepath.Join(p.StateDir, "secret-keys.json") }
func secretStatePath(p Paths) string { return filepath.Join(p.StateDir, "secrets.json") }

// openSecrets loads (or creates) the keys and the stored bundles.
func openSecrets(a *Agent) (*secretStore, error) {
	s := &secretStore{a: a, keys: map[string]hpke.PrivateKey{}, state: map[string]storedSecret{}}
	raw := map[string]string{}
	if b, err := os.ReadFile(secretKeysPath(a.Paths)); err == nil {
		if err := json.Unmarshal(b, &raw); err != nil {
			return nil, fmt.Errorf("secret-keys.json: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	changed := false
	for _, name := range secretKEMs {
		kem, _, _ := secretKEM(name)
		if enc, ok := raw[name]; ok {
			b, err := base64.StdEncoding.DecodeString(enc)
			if err != nil {
				return nil, fmt.Errorf("secret key %s: %w", name, err)
			}
			k, err := kem.NewPrivateKey(b)
			if err != nil {
				return nil, fmt.Errorf("secret key %s: %w", name, err)
			}
			s.keys[name] = k
			continue
		}
		k, err := kem.GenerateKey()
		if err != nil {
			return nil, err
		}
		b, err := k.Bytes()
		if err != nil {
			return nil, err
		}
		raw[name] = base64.StdEncoding.EncodeToString(b)
		s.keys[name] = k
		changed = true
	}
	if changed {
		b, _ := json.Marshal(raw)
		if err := writePrivate(secretKeysPath(a.Paths), b); err != nil {
			return nil, err
		}
	}
	if b, err := os.ReadFile(secretStatePath(a.Paths)); err == nil {
		if err := json.Unmarshal(b, &s.state); err != nil {
			a.Log.Warn("secrets.json unreadable; secrets will be re-sent by the hub", "err", err)
			s.state = map[string]storedSecret{}
		}
	}
	return s, nil
}

func writePrivate(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// publicKeys for the inventory.
func (s *secretStore) publicKeys() []protocol.SecretKey {
	out := make([]protocol.SecretKey, 0, len(secretKEMs))
	for _, name := range secretKEMs {
		if k, ok := s.keys[name]; ok {
			out = append(out, protocol.SecretKey{KEM: name, Key: base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())})
		}
	}
	return out
}

func (s *secretStore) statuses() []protocol.SecretStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]protocol.SecretStatus, 0, len(s.state))
	for _, st := range s.state {
		out = append(out, st.Status)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *secretStore) save() {
	b, _ := json.Marshal(s.state)
	if err := writePrivate(secretStatePath(s.a.Paths), b); err != nil {
		s.a.Log.Warn("save secrets state", "err", err)
	}
}

// apply handles the hub's full list. It returns whether anything changed.
func (s *secretStore) apply(ctx context.Context, deliveries []protocol.SecretDelivery, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.a.mu.Lock()
	trust := s.a.trust
	s.a.mu.Unlock()
	kr, err := signing.NewKeyring(trust.AdminKeys)
	if err != nil {
		s.a.Log.Warn("secrets: pinned keys", "err", err)
		return false
	}
	changed := false
	for _, d := range deliveries {
		b := d.Bundle
		p, err := kr.VerifySecret(b)
		if err != nil {
			s.a.Log.Warn("secrets: bundle refused", "key", b.KeyID, "err", err)
			continue
		}
		if trust.HubID == "" || p.HubID != trust.HubID {
			s.a.Log.Warn("secrets: bundle for another hub refused", "name", p.Name)
			continue
		}
		// Roles and access (SPEC §34.2, §34.4): placing a secret needs vault
		// read and the destructive command class (a key with access:
		// cmd.secrets on this machine, and vault.read). Never stored, so
		// never restored.
		if k, found := protocol.AccessOf(trust.AdminKeys, trust.Groups, b.KeyID); !found || !allowedSecret(k, s.a.Creds.AgentID) {
			s.a.Log.Warn("secrets: bundle refused: the signer may not place secrets here", "name", p.Name, "key", short(b.KeyID),
				"role", protocol.EffectiveRole(k.Role), "access", k.Customised())
			continue
		}
		t, ok := p.Target(s.a.Creds.AgentID)
		if !ok {
			continue
		}
		prev, had := s.state[p.Name]
		switch {
		case had && p.Version < prev.Status.Version:
			s.a.Log.Warn("secrets: older version refused", "name", p.Name, "version", p.Version, "have", prev.Status.Version)
			continue
		case had && p.Version == prev.Status.Version && prev.Status.Error == "" && s.inPlace(prev.Status):
			continue
		}
		st := s.materialize(ctx, p, t, d.Ciphertext, !had || p.Version > prev.Status.Version, now)
		s.state[p.Name] = storedSecret{Delivery: d, Status: st}
		changed = true
		if st.Error != "" {
			s.a.Log.Warn("secrets: not applied", "name", p.Name, "version", p.Version, "err", st.Error)
		} else {
			s.a.Log.Info("secrets: applied", "name", p.Name, "version", p.Version, "removed", p.Remove, "actor", b.KeyID[:min(8, len(b.KeyID))])
		}
	}
	if changed {
		s.save()
	}
	return changed
}

// restore writes the stored values again at start (the secrets dir is
// cleared at boot). Bundles were verified when received; no restarts.
func (s *secretStore) restore(ctx context.Context, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for name, st := range s.state {
		if st.Status.Removed || (st.Status.Error == "" && s.inPlace(st.Status)) {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(st.Delivery.Bundle.Payload)
		if err != nil {
			continue
		}
		var p protocol.SecretPayload
		if json.Unmarshal(raw, &p) != nil || p.Validate() != nil {
			continue
		}
		t, ok := p.Target(s.a.Creds.AgentID)
		if !ok {
			continue
		}
		p.Restart = ""
		st.Status = s.materialize(ctx, p, t, st.Delivery.Ciphertext, false, now)
		s.state[name] = st
		changed = true
	}
	if changed {
		s.save()
	}
}

func (s *secretStore) inPlace(st protocol.SecretStatus) bool {
	if st.Removed {
		return true
	}
	fi, err := os.Lstat(st.Path)
	return err == nil && fi.Mode().IsRegular()
}

// materialize decrypts and writes (or removes) one secret; the returned
// status carries any error. restart: a changed value restarts p.Restart.
func (s *secretStore) materialize(ctx context.Context, p protocol.SecretPayload, t protocol.SecretTarget, ciphertext string, restart bool, now time.Time) protocol.SecretStatus {
	path := filepath.Join(s.a.Paths.SecretsDir, p.Name)
	st := protocol.SecretStatus{Name: p.Name, Version: p.Version, Path: path, AppliedAt: now.UTC(), Removed: p.Remove}
	fail := func(format string, a ...any) protocol.SecretStatus {
		st.Error = fmt.Sprintf(format, a...)
		return st
	}
	if p.Remove {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fail("remove: %v", err)
		}
		st.Path = ""
		return st
	}
	key, ok := s.keys[t.KEM]
	_, aead, known := secretKEM(t.KEM)
	if !ok || !known {
		return fail("no %s key on this machine", t.KEM)
	}
	ct, err := protocol.CheckCiphertext(t, ciphertext)
	if err != nil {
		return fail("%v", err)
	}
	value, err := hpke.Open(key, hpke.HKDFSHA256(), aead, protocol.SecretInfo(p.HubID, t.MachineID, p.Name, p.Version), ct)
	if err != nil {
		return fail("decrypt: the bundle wasn't sealed to this machine's current key")
	}
	content := value
	if p.Format == protocol.SecretFormatEnv {
		if content, err = envLine(p.EnvName, value); err != nil {
			return fail("%v", err)
		}
	}
	if err := writeSecretFile(s.a.Paths.SecretsDir, path, content, p.Owner); err != nil {
		return fail("write: %v", err)
	}
	clear(value)
	if restart && p.Restart != "" {
		if err := restartService(ctx, p.Restart); err != nil {
			return fail("written; restarting %s failed: %v", p.Restart, err)
		}
	}
	return st
}

// envLine: NAME="value" for systemd EnvironmentFile, launchd wrappers and
// `set -a; . file`. Backslash, double quote, dollar and backtick are escaped;
// multi-line values don't fit an environment file.
func envLine(name string, v []byte) ([]byte, error) {
	if strings.ContainsAny(string(v), "\n\r\x00") {
		return nil, errors.New("a multi-line value can't go in an environment file; use format file")
	}
	var b strings.Builder
	b.WriteString(name)
	b.WriteString(`="`)
	for _, r := range string(v) {
		if strings.ContainsRune("\\\"$`", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteString("\"\n")
	return []byte(b.String()), nil
}

// writeSecretFile writes atomically: a temp file in the same folder, owned
// and locked down first, then renamed over the old one.
func writeSecretFile(dir, path string, content []byte, owner string) error {
	if err := os.MkdirAll(dir, 0o711); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a folder", dir)
	}
	if err := secureSecretsDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	_, werr := tmp.Write(content)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	if err := secureSecretFile(name, owner); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// ---- agent wiring ----

func (a *Agent) initSecrets() {
	s, err := openSecrets(a)
	if err != nil {
		a.Log.Warn("machine secrets unavailable", "err", err)
		return
	}
	a.secrets = s
	s.restore(context.Background(), time.Now())
}

func (a *Agent) handleSecrets(ctx context.Context, m protocol.Secrets) {
	if a.secrets == nil {
		return
	}
	if a.secrets.apply(ctx, m.Deliveries, time.Now()) {
		signal(a.invReq) // report the new state now
	}
}

func (a *Agent) decorateInventory(inv *protocol.Inventory) {
	if a.secrets == nil {
		return
	}
	inv.SecretKeys = a.secrets.publicKeys()
	inv.Secrets = a.secrets.statuses()
}

func allowedSecret(k protocol.KeyAccess, agentID string) bool {
	ok, _ := k.AllowsSecretDelivery(agentID)
	return ok
}
