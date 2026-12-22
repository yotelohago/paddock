// Package metrics keeps each machine's CPU, memory, system-disk usage and
// disk I/O per minute (SPEC §29) from its heartbeats, and serves it as
// history. Live mode's fast heartbeats just add more samples to a minute.
package metrics

import (
	"context"
	"log/slog"
	"math"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

type Recorder struct {
	Store store.Store
	Now   func() time.Time
}

// Long ranges read the hourly rollup; a year is the most kept.
const (
	hourlyAfter    = 24 * 7 // hours: beyond a week, hourly rows
	HourRetention  = 365 * 24 * time.Hour
	MaxHistoryHour = 365 * 24
)

// Run keeps the hourly rollup current (SPEC §29 step 3): at start, the
// hours whose minutes are surely all still there (minutes are kept 30 days;
// an older hour may have lost some, and recomputing it would shrink it), then
// the last two hours every 5 minutes; and drops hourly rows older than a year
// once an hour.
func (r *Recorder) Run(ctx context.Context) {
	now := r.now
	if err := r.Store.RollupHours(ctx, now().Add(-29*24*time.Hour)); err != nil && ctx.Err() == nil {
		slog.Error("rollup hours", "err", err)
	}
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	var lastPrune time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		n := now()
		if err := r.Store.RollupHours(ctx, n.Add(-2*time.Hour)); err != nil && ctx.Err() == nil {
			slog.Error("rollup hours", "err", err)
		}
		if n.Sub(lastPrune) > time.Hour {
			if err := r.Store.PruneHours(ctx, n.Add(-HourRetention)); err != nil && ctx.Err() == nil {
				slog.Error("prune hours", "err", err)
			}
			lastPrune = n
		}
	}
}

func (r *Recorder) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Heartbeat adds one heartbeat to its minute. Older agents send no metrics:
// then nothing is written.
func (r *Recorder) Heartbeat(ctx context.Context, machineID string, at time.Time, hb protocol.Heartbeat) {
	row, ok := Row(machineID, at, hb)
	if !ok {
		return
	}
	if err := r.Store.AddMetricMinute(ctx, row); err != nil && ctx.Err() == nil {
		slog.Error("metrics minute", "machine", machineID, "err", err)
	}
}

// Row turns a heartbeat into one minute's sums and counts.
func Row(machineID string, at time.Time, hb protocol.Heartbeat) (store.MetricMinute, bool) {
	m := store.MetricMinute{MachineID: machineID, Minute: at.UTC().Truncate(time.Minute)}
	if c := hb.CPU; c != nil {
		m.CPUN, m.CPU = 1, c.UsedPercent
		if c.User != nil {
			m.User = *c.User
		}
		if c.System != nil {
			m.System = *c.System
		}
		if c.IOWait != nil {
			m.IOWaitN, m.IOWait = 1, *c.IOWait
		}
		if c.Steal != nil {
			m.StealN, m.Steal = 1, *c.Steal
		}
	}
	if mem := hb.Memory; mem != nil && mem.TotalBytes > 0 {
		m.MemN, m.Mem = 1, pct(mem.UsedBytes, mem.TotalBytes)
		if mem.CachedBytes != nil {
			m.CacheN, m.Cache = 1, pct(*mem.CachedBytes, mem.TotalBytes)
		}
	}
	if d := systemDisk(hb.Disks); d != nil && d.TotalBytes > 0 {
		used := max(d.TotalBytes-d.FreeBytes, 0)
		m.DiskN, m.Disk = 1, float64(used)*100/float64(d.TotalBytes)
	}
	if io := hb.DiskIO; io != nil && finite(io.ReadBytesPerSec) && finite(io.WriteBytesPerSec) {
		m.ION, m.IORead, m.IOWrite = 1, io.ReadBytesPerSec, io.WriteBytesPerSec
		if io.ReadOpsPerSec != nil && io.WriteOpsPerSec != nil && finite(*io.ReadOpsPerSec) && finite(*io.WriteOpsPerSec) {
			m.IOOpsN, m.IOReadOps, m.IOWriteOps = 1, *io.ReadOpsPerSec, *io.WriteOpsPerSec
		}
	}
	return m, m.CPUN+m.MemN+m.DiskN+m.ION > 0
}

// finite: a usable rate (an agent bug must not poison a minute's sum).
func finite(v float64) bool { return v >= 0 && !math.IsInf(v, 0) && !math.IsNaN(v) }

func pct(a, b uint64) float64 { return min(100, float64(a)*100/float64(b)) }

func systemDisk(d []protocol.DiskUsage) *protocol.DiskUsage {
	for i := range d {
		if d[i].Mount == "/" {
			return &d[i]
		}
	}
	if len(d) > 0 {
		return &d[0]
	}
	return nil
}

// Step picks the averaging step for a range so a chart gets at most a few
// hundred points.
func Step(hours int) time.Duration {
	switch {
	case hours <= 6:
		return time.Minute
	case hours <= 24:
		return 5 * time.Minute
	case hours <= 72:
		return 15 * time.Minute
	case hours <= 24*7:
		return 30 * time.Minute
	case hours <= 24*30:
		return 2 * time.Hour
	}
	return 24 * time.Hour
}

// History averages the minutes between since and now into steps.
func (r *Recorder) History(ctx context.Context, machineID string, since, now time.Time, step time.Duration) ([]protocol.MetricsPoint, error) {
	list := r.Store.ListMetricMinutes
	if now.Sub(since) > hourlyAfter*time.Hour {
		list = r.Store.ListMetricHours
	}
	rows, err := list(ctx, machineID, since.Truncate(step), now)
	if err != nil {
		return nil, err
	}
	return Average(rows, step), nil
}

// Average merges minute rows into steps (rows sorted by minute).
func Average(rows []store.MetricMinute, step time.Duration) []protocol.MetricsPoint {
	out := []protocol.MetricsPoint{}
	var acc store.MetricMinute
	var cur time.Time
	flush := func() {
		if cur.IsZero() {
			return
		}
		p := protocol.MetricsPoint{At: cur}
		avg := func(sum float64, n int) *float64 {
			if n == 0 {
				return nil
			}
			v := sum / float64(n)
			return &v
		}
		p.CPU, p.User, p.System = avg(acc.CPU, acc.CPUN), avg(acc.User, acc.CPUN), avg(acc.System, acc.CPUN)
		p.IOWait, p.Steal = avg(acc.IOWait, acc.IOWaitN), avg(acc.Steal, acc.StealN)
		p.Memory, p.Cache, p.Disk = avg(acc.Mem, acc.MemN), avg(acc.Cache, acc.CacheN), avg(acc.Disk, acc.DiskN)
		p.DiskRead, p.DiskWrite = avg(acc.IORead, acc.ION), avg(acc.IOWrite, acc.ION)
		p.DiskReadOps, p.DiskWriteOps = avg(acc.IOReadOps, acc.IOOpsN), avg(acc.IOWriteOps, acc.IOOpsN)
		out = append(out, p)
	}
	for _, r := range rows {
		b := r.Minute.Truncate(step)
		if !b.Equal(cur) {
			flush()
			cur, acc = b, store.MetricMinute{}
		}
		acc.CPUN += r.CPUN
		acc.CPU += r.CPU
		acc.User += r.User
		acc.System += r.System
		acc.IOWaitN += r.IOWaitN
		acc.IOWait += r.IOWait
		acc.StealN += r.StealN
		acc.Steal += r.Steal
		acc.MemN += r.MemN
		acc.Mem += r.Mem
		acc.CacheN += r.CacheN
		acc.Cache += r.Cache
		acc.DiskN += r.DiskN
		acc.Disk += r.Disk
		acc.ION += r.ION
		acc.IORead += r.IORead
		acc.IOWrite += r.IOWrite
		acc.IOOpsN += r.IOOpsN
		acc.IOReadOps += r.IOReadOps
		acc.IOWriteOps += r.IOWriteOps
	}
	flush()
	return out
}
