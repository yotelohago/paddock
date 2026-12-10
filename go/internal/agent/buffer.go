package agent

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Rec is one buffered record (heartbeat or power). Payload already contains seq and sampledAt.
type Rec struct {
	Seq       int64           `json:"seq"`
	Type      string          `json:"type"`
	SampledAt time.Time       `json:"sampledAt"`
	Payload   json.RawMessage `json:"payload"`
}

type bufState struct {
	Epoch   string `json:"epoch"`
	LastSeq int64  `json:"lastSeq"`
	Dropped int64  `json:"dropped"`
}

// Buffer is the on-disk ring buffer of records not yet acknowledged by the hub
// (SPEC §4.4). It also owns the persistent seq counter and state epoch.
// Records are kept in memory and mirrored to records.jsonl; the file is small
// (default cap 10 MB), so trims rewrite it atomically.
type Buffer struct {
	mu       sync.Mutex
	dir      string
	maxAge   time.Duration
	maxBytes int64
	now      func() time.Time

	st      bufState
	recs    []Rec
	sizes   []int
	size    int64
	appendF *os.File
}

func OpenBuffer(dir string, maxAge time.Duration, maxBytes int64) (*Buffer, error) {
	b := &Buffer{dir: dir, maxAge: maxAge, maxBytes: maxBytes, now: func() time.Time { return time.Now().UTC() }}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(b.statePath())
	switch {
	case errors.Is(err, os.ErrNotExist):
		b.st.Epoch = newEpoch()
		if err := b.saveState(); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(raw, &b.st); err != nil || b.st.Epoch == "" {
			// Corrupt state: start a new epoch so the hub resets its seq tracking.
			b.st = bufState{Epoch: newEpoch()}
			os.Remove(b.recordsPath())
		}
	}
	if f, err := os.Open(b.recordsPath()); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			var r Rec
			if json.Unmarshal(sc.Bytes(), &r) == nil && r.Seq > 0 && r.Seq <= b.st.LastSeq {
				b.recs = append(b.recs, r)
				b.sizes = append(b.sizes, len(sc.Bytes())+1)
				b.size += int64(len(sc.Bytes()) + 1)
			}
		}
		f.Close()
	}
	return b, nil
}

func newEpoch() string {
	var x [8]byte
	rand.Read(x[:])
	return hex.EncodeToString(x[:])
}

func (b *Buffer) statePath() string   { return filepath.Join(b.dir, "seq.json") }
func (b *Buffer) recordsPath() string { return filepath.Join(b.dir, "records.jsonl") }

func (b *Buffer) saveState() error {
	raw, _ := json.Marshal(b.st)
	return writeFileAtomic(b.statePath(), raw, 0o600)
}

func (b *Buffer) Epoch() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.st.Epoch
}

func (b *Buffer) LastSeq() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.st.LastSeq
}

// Add assigns the next seq, builds the payload with build(seq, sampledAt) and persists it.
func (b *Buffer) Add(typ string, build func(seq int64, at time.Time) any) (Rec, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	seq, at := b.st.LastSeq+1, b.now()
	payload, err := json.Marshal(build(seq, at))
	if err != nil {
		return Rec{}, err
	}
	r := Rec{Seq: seq, Type: typ, SampledAt: at, Payload: payload}
	line, _ := json.Marshal(r)
	line = append(line, '\n')
	b.st.LastSeq = seq
	if err := b.saveState(); err != nil {
		return Rec{}, err
	}
	if b.appendF == nil {
		f, err := os.OpenFile(b.recordsPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return Rec{}, err
		}
		b.appendF = f
	}
	if _, err := b.appendF.Write(line); err != nil {
		return Rec{}, err
	}
	b.recs = append(b.recs, r)
	b.sizes = append(b.sizes, len(line))
	b.size += int64(len(line))
	b.enforceCapsLocked()
	return r, nil
}

// enforceCapsLocked drops the oldest records beyond the age/size caps.
func (b *Buffer) enforceCapsLocked() {
	cut := 0
	cutoff := b.now().Add(-b.maxAge)
	size := b.size
	for cut < len(b.recs) && (b.recs[cut].SampledAt.Before(cutoff) || size > b.maxBytes) {
		size -= int64(b.sizes[cut])
		cut++
	}
	if cut > 0 {
		b.st.Dropped += int64(cut)
		b.dropLocked(cut)
		b.saveState()
	}
}

func (b *Buffer) dropLocked(n int) {
	for i := 0; i < n; i++ {
		b.size -= int64(b.sizes[i])
	}
	b.recs = append([]Rec(nil), b.recs[n:]...)
	b.sizes = append([]int(nil), b.sizes[n:]...)
	b.rewriteLocked()
}

func (b *Buffer) rewriteLocked() {
	if b.appendF != nil {
		b.appendF.Close()
		b.appendF = nil
	}
	var data []byte
	for _, r := range b.recs {
		line, _ := json.Marshal(r)
		data = append(append(data, line...), '\n')
	}
	writeFileAtomic(b.recordsPath(), data, 0o600)
}

// After returns up to limit pending records with seq > after.
func (b *Buffer) After(after int64, limit int) []Rec {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Rec
	for _, r := range b.recs {
		if r.Seq > after {
			out = append(out, r)
			if len(out) == limit {
				break
			}
		}
	}
	return out
}

// Ack removes records the hub has stored.
func (b *Buffer) Ack(seq int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for n < len(b.recs) && b.recs[n].Seq <= seq {
		n++
	}
	if n > 0 {
		b.dropLocked(n)
	}
}

// TakeDropped returns and resets the overflow counter.
func (b *Buffer) TakeDropped() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	d := b.st.Dropped
	if d > 0 {
		b.st.Dropped = 0
		b.saveState()
	}
	return d
}

// Stats reports pending record count and bytes.
func (b *Buffer) Stats() (pending int, bytes int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.recs), b.size
}

func (b *Buffer) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.appendF != nil {
		err := b.appendF.Close()
		b.appendF = nil
		return err
	}
	return nil
}
