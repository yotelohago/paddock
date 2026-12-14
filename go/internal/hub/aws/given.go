package aws

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Credentials an admin gave the hub (SPEC §18). An access key is stored in
// <data>/aws-credentials.json (0600, in backups like the hub's TLS key); a
// pushed session lives in memory only and the admin Mac renews it.

type givenCreds struct {
	Info  protocol.AWSHubCredentials `json:"info"`
	Creds Credentials                `json:"creds"`
}

func (s *Service) credsPath() string {
	return filepath.Join(filepath.Dir(s.path), "aws-credentials.json")
}

func (s *Service) loadGiven() {
	b, err := os.ReadFile(s.credsPath())
	if err != nil {
		return
	}
	var g givenCreds
	if json.Unmarshal(b, &g) == nil && g.Creds.AccessKeyID != "" {
		s.given = &g
	}
}

// SetCredentials replaces what the hub uses to reach AWS.
func (s *Service) SetCredentials(r protocol.AWSCredentialsRequest, by string) error {
	now := s.Now()
	if err := r.Validate(now); err != nil {
		return err
	}
	g := &givenCreds{
		Info: protocol.AWSHubCredentials{Kind: r.Kind, Label: r.Label, KeyHint: r.AccessKeyID[len(r.AccessKeyID)-4:],
			ExpiresAt: r.Expiration, SetBy: by, SetAt: now.UTC()},
		Creds: Credentials{AccessKeyID: r.AccessKeyID, SecretAccessKey: r.SecretAccessKey, SessionToken: r.SessionToken},
	}
	if r.Expiration != nil {
		g.Creds.Expires = *r.Expiration
	}
	if r.Kind == protocol.AWSCredAccessKey {
		b, _ := json.Marshal(g)
		tmp := s.credsPath() + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, s.credsPath()); err != nil {
			return err
		}
	} else if err := os.Remove(s.credsPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err // a stored key must not outlive its replacement
	}
	s.mu.Lock()
	s.given = g
	s.mu.Unlock()
	s.prov.forget()
	s.Kick()
	return nil
}

// ClearCredentials goes back to the environment or instance role.
func (s *Service) ClearCredentials() error {
	if err := os.Remove(s.credsPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.mu.Lock()
	s.given = nil
	s.mu.Unlock()
	s.prov.forget()
	s.Kick()
	return nil
}

// givenNow is the provider hook: "" source when nothing was given.
func (s *Service) givenNow(now time.Time) (Credentials, string, error) {
	s.mu.Lock()
	g := s.given
	s.mu.Unlock()
	if g == nil {
		return Credentials{}, "", nil
	}
	if g.Info.Kind == protocol.AWSCredSession {
		if !g.Creds.Expires.After(now) {
			return Credentials{}, "", fmt.Errorf("the AWS session from “%s” (pushed by %s) expired %s; it renews while that admin Mac is on and signed in",
				g.Info.Label, g.Info.SetBy, g.Creds.Expires.Format(time.RFC3339))
		}
		return g.Creds, "session “" + g.Info.Label + "” from " + g.Info.SetBy, nil
	}
	return g.Creds, "access key “" + g.Info.Label + "” (…" + g.Info.KeyHint + ")", nil
}
