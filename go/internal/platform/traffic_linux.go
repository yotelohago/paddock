//go:build linux

package platform

import (
	"context"
	"os"
	"strconv"
	"strings"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func netCounters() ([]protocol.InterfaceCounters, error) {
	b, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil, err
	}
	return ParseProcNetDev(b), nil
}

func trafficSnapshot(_ context.Context, ports []int) TrafficStats {
	var st TrafficStats
	st.Interfaces, _ = netCounters()
	if b, err := os.ReadFile("/proc/net/snmp"); err == nil {
		if v, ok := ParseProcKV(b, "Tcp", "PassiveOpens"); ok {
			st.PassiveOpens = &v
		}
	}
	if b, err := os.ReadFile("/proc/net/netstat"); err == nil {
		if v, ok := ParseProcKV(b, "TcpExt", "ListenDrops"); ok {
			st.ListenDrops = &v
		}
	}
	if b, err := os.ReadFile("/proc/stat"); err == nil {
		st.CPUBusy, st.CPUTotal, st.CPUOK = ParseSystemCPU(b)
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		st.MemUsedPercent = memUsedFromMeminfo(ParseMeminfo(b))
	}
	if f := strings.Fields(readTrim("/proc/loadavg")); len(f) > 0 {
		if v, err := strconv.ParseFloat(f[0], 64); err == nil {
			st.Load1 = &v
		}
	}
	if len(ports) > 0 {
		conns := emptyConns(ports)
		read := false
		for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
			if b, err := os.ReadFile(p); err == nil {
				ParseProcNetTCP(b, ports, conns)
				read = true
			}
		}
		if read {
			st.Conns = conns
		}
	}
	return st
}
