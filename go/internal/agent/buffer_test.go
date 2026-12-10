package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

type hb struct {
	Seq       int64     `json:"seq"`
	SampledAt time.Time `json:"sampledAt"`
	Pad       string    `json:"pad,omitempty"`
}

func add(t *testing.T, b *Buffer, pad string) Rec {
	t.Helper()
	r, err := b.Add("heartbeat", func(seq int64, at time.Time) any { return hb{seq, at, pad} })
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestBufferPersistsSeqAndRecords(t *testing.T) {
	dir := t.TempDir()
	b, err := OpenBuffer(dir, time.Hour, 1<<20)
	closeLater(t, b) // Windows can't delete open files in TempDir
	if err != nil {
		t.Fatal(err)
	}
	epoch := b.Epoch()
	for i := 0; i < 5; i++ {
		add(t, b, "")
	}
	b.Ack(2)
	b.Close()

	b2, err := OpenBuffer(dir, time.Hour, 1<<20)
	closeLater(t, b2) // Windows can't delete open files in TempDir
	if err != nil {
		t.Fatal(err)
	}
	if b2.Epoch() != epoch || b2.LastSeq() != 5 {
		t.Fatalf("epoch %s lastSeq %d", b2.Epoch(), b2.LastSeq())
	}
	recs := b2.After(0, 100)
	if len(recs) != 3 || recs[0].Seq != 3 || recs[2].Seq != 5 {
		t.Fatalf("pending after reopen: %+v", recs)
	}
	if r := add(t, b2, ""); r.Seq != 6 {
		t.Fatalf("next seq = %d", r.Seq)
	}
	if got := b2.After(4, 1); len(got) != 1 || got[0].Seq != 5 {
		t.Fatalf("After(4,1) = %+v", got)
	}
}

func TestBufferCapsCountDropped(t *testing.T) {
	b, _ := OpenBuffer(t.TempDir(), time.Hour, 2000)
	closeLater(t, b) // Windows can't delete open files in TempDir
	pad := string(make([]byte, 300))
	for i := 0; i < 20; i++ {
		add(t, b, pad)
	}
	n, size := b.Stats()
	if size > 2000 || n == 0 || n == 20 {
		t.Fatalf("n=%d size=%d", n, size)
	}
	if d := b.TakeDropped(); d != int64(20-n) {
		t.Fatalf("dropped %d, want %d", d, 20-n)
	}
	if b.TakeDropped() != 0 {
		t.Fatal("dropped not reset")
	}

	// Age cap.
	now := time.Now().UTC()
	b2, _ := OpenBuffer(t.TempDir(), time.Minute, 1<<20)
	closeLater(t, b2) // Windows can't delete open files in TempDir
	b2.now = func() time.Time { return now.Add(-2 * time.Minute) }
	add(t, b2, "")
	b2.now = func() time.Time { return now }
	add(t, b2, "")
	if recs := b2.After(0, 10); len(recs) != 1 || recs[0].Seq != 2 {
		t.Fatalf("age cap: %+v", recs)
	}
}

func TestBufferCorruptStateStartsNewEpoch(t *testing.T) {
	dir := t.TempDir()
	b, _ := OpenBuffer(dir, time.Hour, 1<<20)
	closeLater(t, b) // Windows can't delete open files in TempDir
	old := b.Epoch()
	add(t, b, "")
	b.Close()
	os.WriteFile(filepath.Join(dir, "seq.json"), []byte("{garbage"), 0o600)
	b2, err := OpenBuffer(dir, time.Hour, 1<<20)
	closeLater(t, b2) // Windows can't delete open files in TempDir
	if err != nil {
		t.Fatal(err)
	}
	if b2.Epoch() == old || b2.LastSeq() != 0 || len(b2.After(0, 10)) != 0 {
		t.Fatalf("expected fresh state: epoch=%s last=%d", b2.Epoch(), b2.LastSeq())
	}
}

func closeLater(t *testing.T, b *Buffer) {
	t.Cleanup(func() {
		if b != nil {
			b.Close()
		}
	})
}
