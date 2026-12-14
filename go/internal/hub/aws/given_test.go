package aws

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestGivenCredentials(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	env := map[string]string{"AWS_ACCESS_KEY_ID": "AKIAENVENVENVENV", "AWS_SECRET_ACCESS_KEY": "envsecretenvsecret"}
	s, err := New(dir, func(k string) string { return env[k] }, false)
	if err != nil {
		t.Fatal(err)
	}
	s.Now = func() time.Time { return now }
	ctx := context.Background()
	c, src, _ := s.prov.credentials(ctx, Settings{Regions: []string{"us-east-1"}}, now)
	if c.AccessKeyID != "AKIAENVENVENVENV" || src != "environment" {
		t.Fatalf("env first when nothing given: %s %s", c.AccessKeyID, src)
	}

	// An access key: stored 0600, used before the environment, survives a restart.
	key := protocol.AWSCredentialsRequest{Kind: protocol.AWSCredAccessKey, Label: "discovery", AccessKeyID: "AKIAGIVENGIVEN1234", SecretAccessKey: "givensecretgivensecret"}
	if err := s.SetCredentials(key, "Alex's Mac"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "aws-credentials.json"))
	if err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("stored file: %v %v", fi, err)
	}
	c, src, _ = s.prov.credentials(ctx, Settings{Regions: []string{"us-east-1"}}, now)
	if c.AccessKeyID != "AKIAGIVENGIVEN1234" || !strings.Contains(src, "…1234") {
		t.Fatalf("given key: %s %s", c.AccessKeyID, src)
	}
	if st := s.Status(); st.HubCredentials == nil || st.HubCredentials.KeyHint != "1234" || st.HubCredentials.SetBy != "Alex's Mac" {
		t.Fatalf("status %+v", st.HubCredentials)
	}
	s2, _ := New(dir, func(string) string { return "" }, false)
	if s2.given == nil || s2.given.Creds.SecretAccessKey != "givensecretgivensecret" {
		t.Fatal("access key not reloaded")
	}

	// A session replaces it, is not written to disk, and stops working when it expires.
	exp := now.Add(time.Hour)
	sess := protocol.AWSCredentialsRequest{Kind: protocol.AWSCredSession, Label: "personal", AccessKeyID: "ASIASESSIONSESS99", SecretAccessKey: "sessionsecretsession",
		SessionToken: "token", Expiration: &exp}
	if err := s.SetCredentials(sess, "Alex's Mac"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "aws-credentials.json")); !os.IsNotExist(err) {
		t.Fatal("the stored access key outlived its replacement")
	}
	c, _, _ = s.prov.credentials(ctx, Settings{Regions: []string{"us-east-1"}}, now)
	if c.SessionToken != "token" {
		t.Fatal("session not used")
	}
	s.prov.forget()
	if _, _, err := s.prov.credentials(ctx, Settings{Regions: []string{"us-east-1"}}, now.Add(2*time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired session: %v", err)
	}

	// Validation.
	bad := []protocol.AWSCredentialsRequest{
		{Kind: "root", Label: "x", AccessKeyID: "AKIAGIVENGIVEN1234", SecretAccessKey: "givensecretgivensecret"},
		{Kind: protocol.AWSCredSession, Label: "x", AccessKeyID: "ASIASESSIONSESS99", SecretAccessKey: "sessionsecretsession"},
		{Kind: protocol.AWSCredAccessKey, Label: "x", AccessKeyID: "akia lower", SecretAccessKey: "givensecretgivensecret"},
	}
	for i, b := range bad {
		if s.SetCredentials(b, "x") == nil {
			t.Fatalf("bad %d accepted", i)
		}
	}
	if err := s.ClearCredentials(); err != nil || s.Status().HubCredentials != nil {
		t.Fatal("clear")
	}
}
