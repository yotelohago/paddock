// Package settings persists hub settings and identity next to the database.
package settings

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Store keeps HubSettings in <dir>/hub-settings.json. Values saved from the UI
// override the env-provided defaults.
type Store struct {
	mu       sync.Mutex
	path     string
	current  protocol.HubSettings
	onChange func(protocol.HubSettings)
}

func Open(dir string, defaults protocol.HubSettings, onChange func(protocol.HubSettings)) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "hub-settings.json"), current: defaults, onChange: onChange}
	b, err := os.ReadFile(s.path)
	if err == nil {
		var saved protocol.HubSettings
		if json.Unmarshal(b, &saved) == nil && saved.Validate() == nil {
			s.current = saved
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return s, nil
}

func (s *Store) Get() protocol.HubSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current
}

func (s *Store) Put(h protocol.HubSettings) error {
	if err := h.Validate(); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(h, "", "  ")
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.mu.Lock()
	s.current = h
	s.mu.Unlock()
	if s.onChange != nil {
		s.onChange(h)
	}
	return nil
}

// HubID returns the persistent hub identity from <dir>/hub-identity.json,
// creating it on first start. Signed batches name the hub they are for.
func HubID(dir string) (string, error) {
	path := filepath.Join(dir, "hub-identity.json")
	var id struct {
		HubID string `json:"hubId"`
	}
	if b, err := os.ReadFile(path); err == nil {
		if json.Unmarshal(b, &id) == nil && id.HubID != "" {
			return id.HubID, nil
		}
		return "", errors.New(path + " is corrupt; restore it from backup (agents and admin apps are bound to this id)")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var r [8]byte
	rand.Read(r[:])
	id.HubID = "hub_" + hex.EncodeToString(r[:])
	b, _ := json.MarshalIndent(id, "", "  ")
	return id.HubID, os.WriteFile(path, append(b, '\n'), 0o600)
}
