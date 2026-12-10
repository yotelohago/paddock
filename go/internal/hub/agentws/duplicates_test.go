package agentws

import (
	"testing"
	"time"
)

func TestDuplicatesFlagAndClear(t *testing.T) {
	var d Duplicates
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	for i := 0; i < dupThreshold-1; i++ {
		if d.Replaced("m1", "10.0.0.1:5000", "10.0.0.2:6000", t0.Add(time.Duration(i)*time.Minute)) {
			t.Fatalf("flagged after %d replacements", i+1)
		}
	}
	if d.Since("m1", t0.Add(5*time.Minute)) != nil {
		t.Fatal("flagged below threshold")
	}
	at := t0.Add(time.Duration(dupThreshold-1) * time.Minute)
	if !d.Replaced("m1", "10.0.0.2:6001", "10.0.0.1:5001", at) {
		t.Fatal("not flagged at threshold")
	}
	if d.Replaced("m1", "10.0.0.1:5002", "10.0.0.2:6002", at.Add(time.Second)) {
		t.Fatal("flagged twice")
	}
	if s := d.Since("m1", at.Add(time.Minute)); s == nil || !s.Equal(at) {
		t.Fatalf("since = %v, want %v", s, at)
	}
	if r := d.Remotes("m1"); len(r) != 2 || r[0] != "10.0.0.1" || r[1] != "10.0.0.2" {
		t.Fatalf("remotes = %v", r)
	}
	if d.Since("other", at) != nil {
		t.Fatal("unrelated machine flagged")
	}
	// Quiet for a whole window: cleared, and counting starts over.
	if d.Since("m1", at.Add(time.Second+dupWindow)) != nil {
		t.Fatal("not cleared after a quiet window")
	}
	if d.Replaced("m1", "a:1", "b:2", at.Add(2*dupWindow)) {
		t.Fatal("old replacements still counted")
	}
}

func TestDuplicatesSpreadOutReconnectsDontFlag(t *testing.T) {
	var d Duplicates
	t0 := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	// A flaky network: a live replacement every 3 minutes for an hour.
	for i := 0; i < 20; i++ {
		if d.Replaced("m1", "10.0.0.1:1", "10.0.0.1:2", t0.Add(time.Duration(i)*3*time.Minute)) {
			t.Fatalf("flagged at reconnect %d", i)
		}
	}
}
