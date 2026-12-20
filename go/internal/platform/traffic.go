package platform

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Live traffic (SPEC §22). NetCounters runs every heartbeat and must stay
// cheap; TrafficSnapshot runs once a second only while an admin watches.

// TrafficStats is one reading of cumulative counters; the agent turns two
// readings into rates. A nil pointer means "not available on this system".
type TrafficStats struct {
	Interfaces     []protocol.InterfaceCounters
	PassiveOpens   *uint64 // new inbound TCP connections since boot (every port)
	ListenDrops    *uint64 // connections dropped on a full listen queue since boot
	CPUBusy        uint64  // CPU time spent not idle (any unit), with CPUTotal
	CPUTotal       uint64
	CPUOK          bool
	MemUsedPercent *float64
	Load1          *float64
	// Conntrack: entries in the kernel firewall's connection-tracking table
	// and its size (Linux with netfilter; nil elsewhere). A full table drops
	// new connections.
	ConntrackCount *uint64
	ConntrackMax   *uint64
	// Conns: per requested port, the remote endpoints of its established
	// connections (nil when no ports were asked for or they couldn't be read).
	Conns map[int]map[string]struct{}
}

var errNoCounters = errors.New("interface counters unavailable")

// NetCounters returns cumulative counters for the non-loopback interfaces,
// at most protocol.MaxInterfaces.
func NetCounters() ([]protocol.InterfaceCounters, error) {
	list, err := netCounters()
	if err != nil {
		return nil, err
	}
	return SelectInterfaces(list), nil
}

// TrafficSnapshot reads every counter a live sample needs.
func TrafficSnapshot(ctx context.Context, ports []int) TrafficStats {
	st := trafficSnapshot(ctx, ports)
	st.Interfaces = SelectInterfaces(st.Interfaces)
	return st
}

// Names of virtual interfaces that only matter when there are too many to send.
var noisyPrefixes = []string{"veth", "docker", "br-", "virbr", "vmnet", "bridge", "awdl", "llw", "anpi", "ap", "gif", "stf", "cali", "flannel", "cni", "vEthernet"}

func isLoopback(name string) bool {
	n := strings.ToLower(name)
	return n == "lo" || strings.HasPrefix(n, "lo0") || strings.Contains(n, "loopback")
}

// SelectInterfaces drops loopback; over the cap it drops noisy virtual
// interfaces first, then keeps the busiest. Sorted by name.
func SelectInterfaces(list []protocol.InterfaceCounters) []protocol.InterfaceCounters {
	out := make([]protocol.InterfaceCounters, 0, len(list))
	for _, i := range list {
		if i.Name != "" && !isLoopback(i.Name) {
			out = append(out, i)
		}
	}
	if len(out) > protocol.MaxInterfaces {
		quiet := out[:0:0]
		for _, i := range out {
			noisy := false
			for _, p := range noisyPrefixes {
				if strings.HasPrefix(i.Name, p) {
					noisy = true
					break
				}
			}
			if !noisy {
				quiet = append(quiet, i)
			}
		}
		if len(quiet) > 0 {
			out = quiet
		}
	}
	if len(out) > protocol.MaxInterfaces {
		sort.SliceStable(out, func(a, b int) bool {
			return out[a].RxBytes+out[a].TxBytes > out[b].RxBytes+out[b].TxBytes
		})
		out = out[:protocol.MaxInterfaces]
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	return out
}

// ParseProcNetDev reads Linux /proc/net/dev.
func ParseProcNetDev(b []byte) []protocol.InterfaceCounters {
	var out []protocol.InterfaceCounters
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 16 {
			continue
		}
		n := func(i int) uint64 { v, _ := strconv.ParseUint(f[i], 10, 64); return v }
		out = append(out, protocol.InterfaceCounters{Name: strings.TrimSpace(name), RxBytes: n(0), RxPackets: n(1), TxBytes: n(8), TxPackets: n(9)})
	}
	return out
}

// ParseProcKV reads the two-line "Prefix: names…" / "Prefix: values…" blocks
// of /proc/net/snmp and /proc/net/netstat and returns one value.
func ParseProcKV(b []byte, prefix, field string) (uint64, bool) {
	var names []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, prefix+":") {
			continue
		}
		f := strings.Fields(strings.TrimPrefix(line, prefix+":"))
		if names == nil {
			names = f
			continue
		}
		for i, n := range names {
			if n == field && i < len(f) {
				v, err := strconv.ParseInt(f[i], 10, 64)
				if err != nil || v < 0 {
					return 0, false
				}
				return uint64(v), true
			}
		}
		return 0, false
	}
	return 0, false
}

// ParseProcNetTCP collects the remote endpoints of established connections
// (state 01) on the given local ports, from /proc/net/tcp or tcp6.
func ParseProcNetTCP(b []byte, ports []int, into map[int]map[string]struct{}) {
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] != "01" {
			continue
		}
		_, lp, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		p, err := strconv.ParseUint(lp, 16, 16)
		if err != nil || !want[int(p)] {
			continue
		}
		if into[int(p)] == nil {
			into[int(p)] = map[string]struct{}{}
		}
		into[int(p)][f[2]] = struct{}{}
	}
}

// ParseSystemCPU reads the aggregate "cpu" line of /proc/stat: busy and total jiffies.
func ParseSystemCPU(b []byte) (busy, total uint64, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 || f[0] != "cpu" {
			continue
		}
		var idle uint64
		for i, s := range f[1:] {
			v, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			if i >= 8 { // guest and guest_nice are already counted in user and nice
				break
			}
			total += v
			if i == 3 || i == 4 { // idle, iowait
				idle += v
			}
		}
		return total - idle, total, true
	}
	return 0, 0, false
}

// ParseNetstatAn reads `netstat -an -p tcp` (macOS): established
// connections on the given local ports. Addresses end in .port.
func ParseNetstatAn(b []byte, ports []int, into map[int]map[string]struct{}) {
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || !strings.HasPrefix(f[0], "tcp") || f[5] != "ESTABLISHED" {
			continue
		}
		i := strings.LastIndexByte(f[3], '.')
		if i < 0 {
			continue
		}
		p, err := strconv.Atoi(f[3][i+1:])
		if err != nil || !want[p] {
			continue
		}
		if into[p] == nil {
			into[p] = map[string]struct{}{}
		}
		into[p][f[4]] = struct{}{}
	}
}

// memUsedFromMeminfo: (MemTotal - MemAvailable) / MemTotal, from ParseMeminfo.
func memUsedFromMeminfo(m map[string]int64) *float64 {
	total, avail := m["MemTotal"], m["MemAvailable"]
	if total <= 0 || avail < 0 || avail > total {
		return nil
	}
	v := float64(total-avail) * 100 / float64(total)
	return &v
}

// emptyConns gives a map with an entry for every requested port (measured, none found).
func emptyConns(ports []int) map[int]map[string]struct{} {
	if len(ports) == 0 {
		return nil
	}
	m := make(map[int]map[string]struct{}, len(ports))
	for _, p := range ports {
		m[p] = map[string]struct{}{}
	}
	return m
}
