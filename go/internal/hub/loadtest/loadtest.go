// Package loadtest records load tests on the hub (SPEC §23, M11): while a
// recording runs it holds a live traffic watch on the target machines, keeps
// their 1-second samples, and computes a saturation report from them.
// Paddock never generates load.
package loadtest

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/events"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Watcher is the live traffic manager (traffic.Manager).
type Watcher interface {
	Watch(admin string, req protocol.TrafficWatchRequest, unknown func(id string) string) protocol.TrafficWatchResponse
}

var ErrTooMany = errors.New("too many recordings running")

// Tick: how often samples are written and watches renewed (well inside
// the 30-second watch lease).
const Tick = 5 * time.Second

type Recorder struct {
	Store   store.Store
	Traffic Watcher
	Bus     *events.Bus
	Now     func() time.Time
	NewID   func() string

	mu      sync.Mutex
	running map[string]*recording
	pending []store.LoadTestSample
}

type recording struct {
	test     store.LoadTest
	port     int
	machines map[string]bool
	ids      []string
}

func leaseKey(id string) string { return "loadtest:" + id }

func (r *Recorder) init() {
	if r.running == nil {
		r.running = map[string]*recording{}
	}
}

// Start creates a recording and starts watching its machines.
func (r *Recorder) Start(ctx context.Context, actor string, req protocol.LoadTestStartRequest, machines []protocol.LoadTestMachine) (protocol.LoadTest, error) {
	minutes := req.MaxMinutes
	if minutes == 0 {
		minutes = protocol.DefaultLoadTestMinutes
	}
	now := r.Now().UTC()
	mj, err := json.Marshal(machines)
	if err != nil {
		return protocol.LoadTest{}, err
	}
	t := store.LoadTest{ID: r.NewID(), Name: req.Name, Note: req.Note, Port: req.Port, Machines: mj, CreatedBy: actor,
		StartedAt: now, EndsBy: now.Add(time.Duration(minutes) * time.Minute)}
	r.mu.Lock()
	r.init()
	if len(r.running) >= protocol.MaxRunningLoadTests {
		r.mu.Unlock()
		return protocol.LoadTest{}, ErrTooMany
	}
	if err := r.Store.CreateLoadTest(ctx, t); err != nil {
		r.mu.Unlock()
		return protocol.LoadTest{}, err
	}
	rec := r.track(t, machines)
	r.mu.Unlock()
	r.watch(rec)
	out := r.toProtocol(t)
	r.publish(out, false)
	return out, nil
}

// track adds a running recording (r.mu held).
func (r *Recorder) track(t store.LoadTest, machines []protocol.LoadTestMachine) *recording {
	rec := &recording{test: t, port: t.Port, machines: map[string]bool{}}
	for _, m := range machines {
		rec.machines[m.ID] = true
		rec.ids = append(rec.ids, m.ID)
	}
	r.running[t.ID] = rec
	return rec
}

func (r *Recorder) watch(rec *recording) {
	r.Traffic.Watch(leaseKey(rec.test.ID), protocol.TrafficWatchRequest{MachineIDs: rec.ids, Ports: []int{rec.port}},
		func(string) string { return "" })
}

// Sample stores a live sample for every running recording of its machine.
func (r *Recorder) Sample(machineID string, s protocol.TrafficSample) {
	now := r.Now()
	at := s.SampledAt
	if at.IsZero() {
		at = now
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, rec := range r.running {
		if !rec.machines[machineID] || !now.Before(rec.test.EndsBy) {
			continue
		}
		data, err := json.Marshal(protocol.LoadTestPointFrom(at.UTC(), rec.port, s))
		if err != nil {
			continue
		}
		r.pending = append(r.pending, store.LoadTestSample{TestID: id, MachineID: machineID, At: at, Data: data})
	}
}

// flush writes buffered samples.
func (r *Recorder) flush(ctx context.Context) error {
	r.mu.Lock()
	batch := r.pending
	r.pending = nil
	r.mu.Unlock()
	if err := r.Store.AddLoadTestSamples(ctx, batch); err != nil {
		r.mu.Lock()
		r.pending = append(batch, r.pending...) // retry on the next tick
		r.mu.Unlock()
		return err
	}
	return nil
}

// Stop ends a running recording (store.ErrNotFound if it isn't running).
func (r *Recorder) Stop(ctx context.Context, id, reason string) (protocol.LoadTest, error) {
	r.mu.Lock()
	r.init()
	rec, ok := r.running[id]
	if ok {
		delete(r.running, id)
	}
	r.mu.Unlock()
	if !ok {
		return protocol.LoadTest{}, store.ErrNotFound
	}
	r.Traffic.Watch(leaseKey(id), protocol.TrafficWatchRequest{}, func(string) string { return "" })
	if err := r.flush(ctx); err != nil {
		slog.Warn("load test: writing samples", "err", err)
	}
	at := r.Now().UTC()
	if reason == protocol.LoadTestTimeLimit || at.After(rec.test.EndsBy) {
		at = rec.test.EndsBy
	}
	t, err := r.Store.EndLoadTest(ctx, id, at, reason)
	if err != nil {
		return protocol.LoadTest{}, err
	}
	out := r.toProtocol(t)
	r.publish(out, false)
	return out, nil
}

// Delete removes a recording and its samples, stopping it first.
func (r *Recorder) Delete(ctx context.Context, id string) error {
	if _, err := r.Stop(ctx, id, protocol.LoadTestStopped); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	t, err := r.Store.GetLoadTest(ctx, id)
	if err != nil {
		return err
	}
	if err := r.Store.DeleteLoadTest(ctx, id); err != nil {
		return err
	}
	r.publish(r.toProtocol(t), true)
	return nil
}

// Resume picks up recordings a previous hub process left running; those
// past their time limit end at it.
func (r *Recorder) Resume(ctx context.Context) error {
	list, err := r.Store.ListLoadTests(ctx)
	if err != nil {
		return err
	}
	now := r.Now()
	for _, t := range list {
		if t.EndedAt != nil {
			continue
		}
		if !now.Before(t.EndsBy) {
			if _, err := r.Store.EndLoadTest(ctx, t.ID, t.EndsBy, protocol.LoadTestTimeLimit); err != nil {
				return err
			}
			continue
		}
		var machines []protocol.LoadTestMachine
		json.Unmarshal(t.Machines, &machines)
		r.mu.Lock()
		r.init()
		rec := r.track(t, machines)
		r.mu.Unlock()
		r.watch(rec)
	}
	return nil
}

// Run writes samples, renews the watches and ends recordings at their limit.
func (r *Recorder) Run(ctx context.Context) {
	if err := r.Resume(ctx); err != nil {
		slog.Error("load test: resuming recordings", "err", err)
	}
	t := time.NewTicker(Tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			r.flush(context.Background()) // the store is still open until the server returns
			return
		case <-t.C:
			r.Tick(ctx)
		}
	}
}

// Tick writes samples, ends recordings at their limit and renews watches.
func (r *Recorder) Tick(ctx context.Context) {
	if err := r.flush(ctx); err != nil {
		slog.Warn("load test: writing samples", "err", err)
	}
	now := r.Now()
	var expired []string
	var renew []*recording
	r.mu.Lock()
	for id, rec := range r.running {
		if !now.Before(rec.test.EndsBy) {
			expired = append(expired, id)
		} else {
			renew = append(renew, rec)
		}
	}
	r.mu.Unlock()
	for _, id := range expired {
		if _, err := r.Stop(ctx, id, protocol.LoadTestTimeLimit); err != nil {
			slog.Warn("load test: ending at its time limit", "err", err)
		}
	}
	for _, rec := range renew {
		r.watch(rec)
	}
}

// Get returns one recording.
func (r *Recorder) Get(ctx context.Context, id string) (protocol.LoadTest, error) {
	t, err := r.Store.GetLoadTest(ctx, id)
	if err != nil {
		return protocol.LoadTest{}, err
	}
	return r.toProtocol(t), nil
}

// List returns every recording, newest first.
func (r *Recorder) List(ctx context.Context) ([]protocol.LoadTest, error) {
	list, err := r.Store.ListLoadTests(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.LoadTest, 0, len(list))
	for _, t := range list {
		out = append(out, r.toProtocol(t))
	}
	return out, nil
}

// Samples returns every stored second per machine (buffered ones included).
func (r *Recorder) Samples(ctx context.Context, id string) (protocol.LoadTest, protocol.LoadTestSamples, error) {
	if err := r.flush(ctx); err != nil {
		slog.Warn("load test: writing samples", "err", err)
	}
	t, err := r.Store.GetLoadTest(ctx, id)
	if err != nil {
		return protocol.LoadTest{}, protocol.LoadTestSamples{}, err
	}
	rows, err := r.Store.ListLoadTestSamples(ctx, id)
	if err != nil {
		return protocol.LoadTest{}, protocol.LoadTestSamples{}, err
	}
	pt := r.toProtocol(t)
	byMachine := map[string][]protocol.LoadTestPoint{}
	for _, x := range rows {
		var p protocol.LoadTestPoint
		if json.Unmarshal(x.Data, &p) == nil {
			byMachine[x.MachineID] = append(byMachine[x.MachineID], p)
		}
	}
	out := protocol.LoadTestSamples{TestID: id, Series: []protocol.LoadTestSeries{}}
	for _, m := range pt.Machines {
		points := byMachine[m.ID]
		if points == nil {
			points = []protocol.LoadTestPoint{}
		}
		out.Series = append(out.Series, protocol.LoadTestSeries{MachineID: m.ID, Points: points})
	}
	return pt, out, nil
}

// Report sums up a recording per machine.
func (r *Recorder) Report(ctx context.Context, id string) (protocol.LoadTestReport, error) {
	t, samples, err := r.Samples(ctx, id)
	if err != nil {
		return protocol.LoadTestReport{}, err
	}
	rep := protocol.LoadTestReport{Test: t, Machines: []protocol.LoadTestMachineReport{}}
	for i, m := range t.Machines {
		rep.Machines = append(rep.Machines, MachineReport(m, samples.Series[i].Points))
	}
	return rep, nil
}

func (r *Recorder) toProtocol(t store.LoadTest) protocol.LoadTest {
	out := protocol.LoadTest{ID: t.ID, Name: t.Name, Note: t.Note, Port: t.Port, Machines: []protocol.LoadTestMachine{},
		CreatedBy: t.CreatedBy, StartedAt: t.StartedAt, EndsBy: t.EndsBy, EndedAt: t.EndedAt, StopReason: t.StopReason,
		Recording: t.EndedAt == nil, Samples: t.Samples}
	json.Unmarshal(t.Machines, &out.Machines)
	if out.Recording {
		r.mu.Lock()
		for _, x := range r.pending {
			if x.TestID == t.ID {
				out.Samples++
			}
		}
		r.mu.Unlock()
	}
	return out
}

func (r *Recorder) publish(t protocol.LoadTest, deleted bool) {
	if r.Bus != nil {
		r.Bus.Publish(protocol.TypeLoadTestChanged, protocol.LoadTestChanged{Test: t, Deleted: deleted})
	}
}
