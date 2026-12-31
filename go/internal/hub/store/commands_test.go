package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPairing(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	code := TokenRecord{ID: "p1", Salt: []byte("s"), Hash: []byte("h"), CreatedAt: t0}
	if err := s.CreatePairingCode(ctx, code, t0.Add(15*time.Minute), ""); err != nil {
		t.Fatal(err)
	}
	match := func(r TokenRecord) bool { return r.ID == "p1" }
	approved, _, err := s.Pair(ctx, PairParams{Now: t0, VerifyCode: match, Key: AdminKey{KeyID: "k1", PublicKey: "pk1", DeviceName: "Mac A"},
		Token: TokenRecord{ID: "t1", Salt: []byte{}, Hash: []byte{}}})
	if err != nil || !approved {
		t.Fatalf("first pair: %v %v", approved, err)
	}
	// Codes are single-use.
	if _, _, err := s.Pair(ctx, PairParams{Now: t0, VerifyCode: match, Key: AdminKey{KeyID: "k2"}, Token: TokenRecord{ID: "t2", Salt: []byte{}, Hash: []byte{}}}); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("reuse: %v", err)
	}
	// A second device needs approval.
	s.CreatePairingCode(ctx, TokenRecord{ID: "p2", Salt: []byte{}, Hash: []byte{}, CreatedAt: t0}, t0.Add(time.Minute), "")
	approved, _, err = s.Pair(ctx, PairParams{Now: t0, VerifyCode: func(r TokenRecord) bool { return r.ID == "p2" },
		Key: AdminKey{KeyID: "k2", PublicKey: "pk2", DeviceName: "Mac B"}, Token: TokenRecord{ID: "t2", Salt: []byte{}, Hash: []byte{}}})
	if err != nil || approved {
		t.Fatalf("second pair: %v %v", approved, err)
	}
	// Pairing an existing key again needs proof of holding it.
	s.CreatePairingCode(ctx, TokenRecord{ID: "p4", Salt: []byte{}, Hash: []byte{}, CreatedAt: t0}, t0.Add(time.Minute), "")
	if _, _, err := s.Pair(ctx, PairParams{Now: t0, VerifyCode: func(r TokenRecord) bool { return r.ID == "p4" },
		Key: AdminKey{KeyID: "k1", PublicKey: "pk1", DeviceName: "Evil"}, Token: TokenRecord{ID: "t4", Salt: []byte{}, Hash: []byte{}}}); !errors.Is(err, ErrKeyPaired) {
		t.Fatalf("existing key, unproven: %v", err)
	}
	if _, err := s.GetAdminToken(ctx, "t4"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unproven pair issued a token: %v", err)
	}
	// Expired codes don't work.
	s.CreatePairingCode(ctx, TokenRecord{ID: "p3", Salt: []byte{}, Hash: []byte{}, CreatedAt: t0}, t0.Add(time.Minute), "")
	if _, _, err := s.Pair(ctx, PairParams{Now: t0.Add(2 * time.Minute), VerifyCode: func(r TokenRecord) bool { return true }, Key: AdminKey{KeyID: "k3"},
		Token: TokenRecord{ID: "t3", Salt: []byte{}, Hash: []byte{}}}); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("expired: %v", err)
	}
	keys, _ := s.ListAdminKeys(ctx)
	if len(keys) != 2 || !keys[0].Approved || keys[1].Approved {
		t.Fatalf("keys: %+v", keys)
	}
	tok, err := s.GetAdminToken(ctx, "t1")
	if err != nil || tok.KeyID != "k1" || tok.RevokedAt != nil {
		t.Fatalf("token: %+v %v", tok, err)
	}
}

// A token's use retires its key's tokens issued before it, by issue time
// and insertion order both: a hub clock that went back can't let an older
// token end a newer one. Other keys and revoked tokens are untouched.
func TestRetireOlderAdminTokens(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	pair := func(code, key, tok string, now time.Time) {
		t.Helper()
		s.CreatePairingCode(ctx, TokenRecord{ID: code, Salt: []byte{}, Hash: []byte{}, CreatedAt: now}, now.Add(time.Minute), "")
		if _, _, err := s.Pair(ctx, PairParams{Proven: true, Now: now, VerifyCode: func(r TokenRecord) bool { return r.ID == code },
			Key: AdminKey{KeyID: key, PublicKey: "pk-" + key, DeviceName: key}, Token: TokenRecord{ID: tok, Salt: []byte{}, Hash: []byte{}}}); err != nil {
			t.Fatal(err)
		}
	}
	revoked := func(tok string) bool {
		t.Helper()
		got, err := s.GetAdminToken(ctx, tok)
		if err != nil {
			t.Fatal(err)
		}
		return got.RevokedAt != nil
	}
	pair("p1", "k1", "t1", t0)
	pair("p2", "k2", "u1", t0)
	pair("p3", "k1", "t2", t0.Add(time.Hour))
	pair("p4", "k1", "t3", t0.Add(-time.Hour)) // the hub's clock went back
	if n, err := s.RetireOlderAdminTokens(ctx, "t1", t0); err != nil || n != 0 {
		t.Fatalf("the oldest token retires nothing: %d %v", n, err)
	}
	if n, err := s.RetireOlderAdminTokens(ctx, "t3", t0); err != nil || n != 0 || revoked("t1") || revoked("t2") {
		t.Fatalf("inserted last but stamped earlier: %d %v", n, err)
	}
	if n, err := s.RetireOlderAdminTokens(ctx, "t2", t0.Add(2*time.Hour)); err != nil || n != 1 || !revoked("t1") || revoked("t3") || revoked("u1") {
		t.Fatalf("t2 ends t1 only: %d %v", n, err)
	}
	if n, err := s.RetireOlderAdminTokens(ctx, "t2", t0.Add(3*time.Hour)); err != nil || n != 0 {
		t.Fatalf("again: %d %v", n, err)
	}
	if n, err := s.RetireOlderAdminTokens(ctx, "nope", t0); err != nil || n != 0 {
		t.Fatalf("unknown token: %d %v", n, err)
	}
}

func TestCommandLifecycle(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	s.EnrollMachine(ctx, EnrollParams{NewMachineID: "m1", HardwareUUID: "HW", AgentToken: TokenRecord{ID: "a", Salt: []byte{}, Hash: []byte{}}, Now: t0})
	b := Batch{BatchID: "b1", Payload: "cGF5", KeyID: "k1", Signature: "c2ln", Kind: "shell", Actor: "Mac A (k1)", CreatedAt: t0, ExpiresAt: t0.Add(10 * time.Minute)}
	until := t0.Add(10 * time.Minute)
	cmds := []Command{{ID: "c1", BatchID: "b1", MachineID: "m1", Kind: "shell", Args: []byte(`{"script":"echo hi"}`), RunAs: "root", TimeoutSec: 60, Status: "queued", CreatedAt: t0, QueuedUntil: &until}}
	if err := s.CreateBatch(ctx, b, cmds); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateBatch(ctx, b, cmds); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate batch: %v", err)
	}
	c, err := s.GetCommand(ctx, "c1")
	if err != nil || c.Actor != "Mac A (k1)" || string(c.Args) != `{"script":"echo hi"}` {
		t.Fatalf("%+v %v", c, err)
	}
	// Output: chunks are stored in order, duplicates ignored, capped per stream.
	s.AppendOutput(ctx, "c1", "stdout", 1, "world\n", t0)
	s.AppendOutput(ctx, "c1", "stdout", 0, "hello ", t0)
	if ok, _ := s.AppendOutput(ctx, "c1", "stdout", 0, "dup", t0); ok {
		t.Fatal("duplicate chunk stored")
	}
	big := strings.Repeat("x", MaxOutputPerStream)
	if ok, _ := s.AppendOutput(ctx, "c1", "stderr", 0, big, t0); !ok {
		t.Fatal("exactly 1 MiB should fit")
	}
	if ok, _ := s.AppendOutput(ctx, "c1", "stderr", 1, "y", t0); ok {
		t.Fatal("over cap stored")
	}
	// The cap is per stream: made-up stream names would each get another 1 MiB.
	for _, stream := range []string{"stdout2", "", "STDOUT", "stderr\x00"} {
		if ok, _ := s.AppendOutput(ctx, "c1", stream, 0, "z", t0); ok {
			t.Fatalf("stream %q stored", stream)
		}
	}
	out, errOut, _ := s.GetOutput(ctx, "c1")
	if out != "hello world\n" || len(errOut) != MaxOutputPerStream {
		t.Fatalf("output %q / %d", out, len(errOut))
	}
	// Expiry.
	ids, _ := s.ExpireQueued(ctx, t0.Add(11*time.Minute))
	if len(ids) != 1 {
		t.Fatalf("expired %v", ids)
	}
	c, _ = s.GetCommand(ctx, "c1")
	if c.Status != "expired" {
		t.Fatalf("status %s", c.Status)
	}
	list, _ := s.ListCommands(ctx, CommandFilter{MachineID: "m1"})
	if len(list) != 1 {
		t.Fatalf("list %+v", list)
	}
	s.AddAudit(ctx, Audit{At: t0, Actor: "Mac A", Action: "commands.create", Targets: []string{"m1"}, Args: []byte(`{"script":"echo hi"}`)})
	au, _ := s.ListAudit(ctx, 10)
	if len(au) != 1 || au[0].Targets[0] != "m1" || string(au[0].Args) != `{"script":"echo hi"}` {
		t.Fatalf("audit %+v", au)
	}
}

func TestPruneCommandsAndAudit(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	s.EnrollMachine(ctx, EnrollParams{NewMachineID: "m1", HardwareUUID: "HW", AgentToken: TokenRecord{ID: "a", Salt: []byte{}, Hash: []byte{}}, Now: t0})
	old, recent := t0.Add(-40*24*time.Hour), t0
	for i, at := range []time.Time{old, old, recent} {
		id := string(rune('a' + i))
		b := Batch{BatchID: "b" + id, Payload: "cA==", KeyID: "k", Signature: "cw==", Kind: "shell", Actor: "x", CreatedAt: at, ExpiresAt: at.Add(time.Hour)}
		if err := s.CreateBatch(ctx, b, []Command{{ID: "c" + id, BatchID: "b" + id, MachineID: "m1", Kind: "shell", Args: []byte(`{}`), RunAs: "root", TimeoutSec: 60, Status: "queued", CreatedAt: at}}); err != nil {
			t.Fatal(err)
		}
	}
	// ca finished long ago, cb still queued (old but never finished), cc recent.
	for _, id := range []string{"ca", "cc"} {
		if _, err := s.UpdateCommand(ctx, id, func(c *Command) error {
			c.Status = "succeeded"
			f := c.CreatedAt.Add(time.Minute)
			c.FinishedAt = &f
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	// MCP proposals: an old decided one, an old pending one, a recent decided one.
	for _, p := range []Proposal{{ID: "p-old", Status: "rejected", CreatedAt: old}, {ID: "p-pending", Status: "pending", CreatedAt: old},
		{ID: "p-new", Status: "approved", CreatedAt: recent}} {
		p.TokenID, p.TokenName, p.MachineIDs, p.Kind, p.RunAs, p.TimeoutSec, p.Reason, p.ExpiresAt = "mt", "Claude", []string{"m1"}, "shell", "root", 60, "why", p.CreatedAt.Add(time.Hour)
		if err := s.CreateProposal(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.PruneCommands(ctx, t0.Add(-30*24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	left, _ := s.ListCommands(ctx, CommandFilter{Limit: 10})
	if len(left) != 2 {
		t.Fatalf("left: %+v", left)
	}
	// The pruned command's batch (its script) goes with it; batches still
	// needed (cb is queued) or recent stay.
	if _, err := s.GetBatch(ctx, "ba"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("batch of a pruned command kept: %v", err)
	}
	for _, id := range []string{"bb", "bc"} {
		if _, err := s.GetBatch(ctx, id); err != nil {
			t.Fatalf("batch %s: %v", id, err)
		}
	}
	for id, want := range map[string]bool{"p-old": false, "p-pending": true, "p-new": true} {
		if _, err := s.GetProposal(ctx, id); (err == nil) != want {
			t.Fatalf("proposal %s kept=%v, want %v", id, err == nil, want)
		}
	}
	// Pairing codes: gone a while after they expire, used or not.
	s.CreatePairingCode(ctx, TokenRecord{ID: "pc-old", Salt: []byte{}, Hash: []byte{}}, old.Add(15*time.Minute), "")
	s.CreatePairingCode(ctx, TokenRecord{ID: "pc-new", Salt: []byte{}, Hash: []byte{}}, recent.Add(15*time.Minute), "")
	if n, err := s.PrunePairingCodes(ctx, recent.Add(-24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("pairing codes pruned %d, %v", n, err)
	}
	s.AddAudit(ctx, Audit{At: old, Actor: "x", Action: "old", Targets: []string{}})
	s.AddAudit(ctx, Audit{At: recent, Actor: "x", Action: "new", Targets: []string{}})
	if n, err := s.PruneAudit(ctx, t0.Add(-30*24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("audit pruned %d, %v", n, err)
	}
}
