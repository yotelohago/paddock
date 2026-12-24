package api

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// An agent sending more samples than its budget is slowed down: its
// messages wait. (Real agents stay far below: the defaults are a burst of
// 10000 and 50 a second.)
func TestAgentSampleFloodIsSlowedDown(t *testing.T) {
	h := newHarness(t)
	h.api.Agents.SampleBurst, h.api.Agents.SampleRate = 5, 10
	m := enrollMachine(t, h, "HW-FLOOD")
	c := h.dial("/agent/v1/connect", m.AgentToken)
	defer c.CloseNow()
	send(t, c, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	readUntil(t, c, protocol.TypeWelcome, &protocol.Welcome{})
	start := time.Now()
	for i := int64(1); i <= 25; i++ {
		send(t, c, protocol.TypeHeartbeat, protocol.Heartbeat{Seq: i, SampledAt: time.Now()})
	}
	var ack protocol.Ack
	for ack.AckSeq < 25 {
		readUntil(t, c, protocol.TypeAck, &ack)
	}
	// 20 over a burst of 5, at 10 a second: about 2 s.
	if d := time.Since(start); d < 1500*time.Millisecond {
		t.Fatalf("25 heartbeats took %v: not slowed down", d)
	}
}

// One backfill message keeps at most 1000 records (agents send 500), and
// none dated far ahead of the hub's clock: those are acked, not stored.
func TestBackfillCapsAndFutureSamples(t *testing.T) {
	h := newHarness(t)
	m := enrollMachine(t, h, "HW-BACKFILL")
	c := h.dial("/agent/v1/connect", m.AgentToken)
	defer c.CloseNow()
	send(t, c, protocol.TypeHello, protocol.Hello{Epoch: "e1", OS: "linux"})
	readUntil(t, c, protocol.TypeWelcome, &protocol.Welcome{})
	now := time.Now()
	rec := func(seq int64, at time.Time) protocol.Record {
		b, _ := json.Marshal(protocol.Heartbeat{Seq: seq, SampledAt: at})
		return protocol.Record{Type: protocol.TypeHeartbeat, Payload: b}
	}
	var recs []protocol.Record
	recs = append(recs, rec(1, now.Add(-time.Minute)), rec(2, now.Add(365*24*time.Hour)))
	for i := int64(3); i <= 1500; i++ {
		recs = append(recs, rec(i, now.Add(-time.Duration(1500-i)*time.Second)))
	}
	send(t, c, protocol.TypeBackfill, protocol.Backfill{Records: recs})
	var ack protocol.Ack
	readUntil(t, c, protocol.TypeAck, &ack)
	if ack.AckSeq != 1000 {
		t.Fatalf("acked up to %d, want 1000 (the rest comes again)", ack.AckSeq)
	}
	hubNow := h.clock.Now()
	samples, err := h.st.ListSamples(context.Background(), m.AgentID, hubNow.Add(-24*time.Hour), hubNow.Add(2*365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(samples) != 999 {
		t.Fatalf("%d samples stored, want 999 (1000 minus the one from the future)", len(samples))
	}
	for _, x := range samples {
		if x.Seq == 2 || x.SampledAt.After(hubNow.Add(5*time.Minute)) {
			t.Fatalf("a sample from the future was stored: %+v", x)
		}
	}
}
