// Package metrics keeps each machine's CPU, memory and system-disk usage
// per minute (SPEC §29) from its heartbeats, and serves it as history.
package metrics

import (
	"context"
	"log/slog"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

type Recorder struct {
	Store store.Store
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
	return m, m.CPUN+m.MemN+m.DiskN > 0
}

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
	}
	return 2 * time.Hour
}

// History averages the minutes between since and now into steps.
func (r *Recorder) History(ctx context.Context, machineID string, since, now time.Time, step time.Duration) ([]protocol.MetricsPoint, error) {
	rows, err := r.Store.ListMetricMinutes(ctx, machineID, since.Truncate(step), now)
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
	}
	flush()
	return out
}
