//go:build darwin

package platform

/*
#include "darwin.h"
#include "traffic_darwin.h"
*/
import "C"

import (
	"bytes"
	"context"
	"time"
	"unsafe"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

const maxDarwinIfs = 128

func netCounters() ([]protocol.InterfaceCounters, error) {
	buf := make([]C.paddock_ifc, maxDarwinIfs)
	n := int(C.paddock_if_counters((*C.paddock_ifc)(unsafe.Pointer(&buf[0])), C.int(len(buf))))
	if n < 0 {
		return nil, errNoCounters
	}
	out := make([]protocol.InterfaceCounters, 0, n)
	for _, c := range buf[:n] {
		out = append(out, protocol.InterfaceCounters{Name: C.GoString(&c.name[0]), RxBytes: uint64(c.ibytes), TxBytes: uint64(c.obytes),
			RxPackets: uint64(c.ipackets), TxPackets: uint64(c.opackets)})
	}
	return out, nil
}

func trafficSnapshot(ctx context.Context, ports []int) TrafficStats {
	var st TrafficStats
	st.Interfaces, _ = netCounters()
	var acc, drops C.uint64_t
	if C.paddock_tcp_stats(&acc, &drops) == 0 {
		a, d := uint64(acc), uint64(drops)
		st.PassiveOpens, st.ListenDrops = &a, &d
	}
	var busy, total C.uint64_t
	if C.paddock_cpu_ticks(&busy, &total) == 0 {
		st.CPUBusy, st.CPUTotal, st.CPUOK = uint64(busy), uint64(total), true
	}
	if m := float64(C.paddock_mem_used_percent()); m >= 0 {
		st.MemUsedPercent = &m
	}
	var l C.double
	if C.paddock_loadavg(&l, 1) == 1 {
		v := float64(l)
		st.Load1 = &v
	}
	if len(ports) > 0 {
		// Per-port connections: netstat's own pcblist parsing; one short
		// subprocess per second, arguments only, only while someone watches ports.
		cctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
		out, err := Run(cctx, "", "/usr/sbin/netstat", "-a", "-n", "-p", "tcp")
		cancel()
		// macOS hides the Internet section from processes its privacy rules
		// don't allow (it prints only the headers, no error): then the counts
		// are unknown, not zero.
		if err == nil && bytes.Contains(out, []byte("Active Internet connections")) {
			conns := emptyConns(ports)
			ParseNetstatAn(out, ports, conns)
			st.Conns = conns
		}
	}
	return st
}
