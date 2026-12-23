//go:build !readonly

package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
	"github.com/yotelohago/paddock/go/internal/signing"
)

func timedBatch(t *testing.T, k testKey, id string, issued, expires time.Time) protocol.Command {
	return protocol.Command{CommandID: id, Batch: k.sign(t, protocol.BatchPayload{T: protocol.BatchPayloadType, BatchID: "B-" + id, HubID: rolesHub,
		Targets: []protocol.Target{{MachineID: "M1", CommandID: id}}, Kind: protocol.KindRefreshInventory, RunAs: "root", TimeoutSec: 30,
		IssuedAt: issued, ExpiresAt: expires})}
}

// Setting the machine's clock back can't revive a command whose replay
// entry was pruned: expiry is judged against the newest signed issuedAt the
// machine accepted, which is persisted and only moves forward.
func TestReplayAfterClockRollback(t *testing.T) {
	k := newTestKey(t)
	a := roleAgent(t, k.admin)
	t0 := time.Date(2026, 12, 7, 22, 0, 0, 0, time.UTC)
	old := timedBatch(t, k, "C-OLD", t0, t0.Add(10*time.Minute))
	if _, err := a.verifyCommand(old, t0); err != nil {
		t.Fatal(err)
	}
	later := t0.Add(time.Hour)
	if _, err := a.verifyCommand(timedBatch(t, k, "C-NEW", later, later.Add(10*time.Minute)), later); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.replay.seen["C-OLD"]; ok {
		t.Fatal("the expired entry wasn't pruned")
	}
	// The clock goes back to t0: the old command is refused all the same,
	// also after a restart (the newest issuedAt is persisted).
	a.replay = openReplayCache(a.Paths)
	var rj *rejection
	if _, err := a.verifyCommand(old, t0.Add(time.Minute)); !errors.As(err, &rj) || rj.reason != protocol.RejectExpired {
		t.Fatalf("a pruned command ran again after a clock rollback: %v", err)
	}
	// A replay cache in the older format (no latest) is read, conservatively.
	raw, _ := json.Marshal(map[string]time.Time{"C-X": later.Add(10 * time.Minute)})
	os.WriteFile(filepath.Join(a.Paths.StateDir, "replay.json"), raw, 0o600)
	r := openReplayCache(a.Paths)
	if _, ok := r.seen["C-X"]; !ok || !r.latest.Equal(later.Add(10*time.Minute).Add(-signing.MaxLifetime)) {
		t.Fatalf("old format: %+v %v", r.seen, r.latest)
	}
}

// A batch valid for longer than signing.MaxLifetime is malformed.
func TestBatchLifetimeCapped(t *testing.T) {
	k := newTestKey(t)
	a := roleAgent(t, k.admin)
	now := time.Now().UTC()
	var rj *rejection
	if _, err := a.verifyCommand(timedBatch(t, k, "C-LONG", now, now.Add(signing.MaxLifetime+time.Minute)), now); !errors.As(err, &rj) || rj.reason != protocol.RejectMalformed {
		t.Fatalf("a batch valid for more than %v: %v", signing.MaxLifetime, err)
	}
	if _, err := a.verifyCommand(timedBatch(t, k, "C-OK", now, now.Add(10*time.Minute)), now); err != nil {
		t.Fatal(err)
	}
}
