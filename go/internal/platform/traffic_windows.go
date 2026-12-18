//go:build windows

package platform

import (
	"context"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

var (
	iphlpapi                = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetTcpStatisticsEx  = iphlpapi.NewProc("GetTcpStatisticsEx")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	errTcpTable             = fmt.Errorf("GetExtendedTcpTable failed")
)

const (
	filterInterfaceFlag     = 0x02 // InterfaceAndOperStatusFlags: FilterInterface (WFP, QoS, … layers)
	tcpTableOwnerPIDConns   = 4    // TCP_TABLE_OWNER_PID_CONNECTIONS
	tcpStatsPassiveOpensIdx = 5    // MIB_TCPSTATS: dwRtoAlgorithm, dwRtoMin, dwRtoMax, dwMaxConn, dwActiveOpens, dwPassiveOpens, …
)

func netCounters() ([]protocol.InterfaceCounters, error) {
	var t *windows.MibIfTable2
	if err := windows.GetIfTable2Ex(windows.MibIfTableNormal, &t); err != nil {
		return nil, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(t))
	rows := unsafe.Slice(&t.Table[0], t.NumEntries)
	out := make([]protocol.InterfaceCounters, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		if r.Type == windows.IF_TYPE_SOFTWARE_LOOPBACK || r.InterfaceAndOperStatusFlags&filterInterfaceFlag != 0 || r.OperStatus != windows.IfOperStatusUp {
			continue
		}
		out = append(out, protocol.InterfaceCounters{Name: windows.UTF16ToString(r.Alias[:]), RxBytes: r.InOctets, TxBytes: r.OutOctets,
			RxPackets: r.InUcastPkts + r.InNUcastPkts, TxPackets: r.OutUcastPkts + r.OutNUcastPkts})
	}
	return out, nil
}

// passiveOpens sums MIB_TCPSTATS.dwPassiveOpens for IPv4 and IPv6 (32-bit counters).
func passiveOpens() (uint64, bool) {
	var total uint64
	ok := false
	for _, family := range []uintptr{windows.AF_INET, windows.AF_INET6} {
		var stats [15]uint32
		if r, _, _ := procGetTcpStatisticsEx.Call(uintptr(unsafe.Pointer(&stats[0])), family); r == 0 {
			total += uint64(stats[tcpStatsPassiveOpensIdx])
			ok = true
		}
	}
	return total, ok
}

// tcpTable returns the raw GetExtendedTcpTable buffer for one address family.
func tcpTable(family uintptr) ([]byte, error) {
	size := uint32(64 << 10)
	for range 4 {
		buf := make([]byte, size)
		r, _, _ := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, family, tcpTableOwnerPIDConns, 0)
		switch r {
		case 0:
			return buf[:size], nil
		case uintptr(windows.ERROR_INSUFFICIENT_BUFFER):
			size += 16 << 10
			continue
		}
		return nil, errTcpTable
	}
	return nil, errTcpTable
}

func trafficSnapshot(_ context.Context, ports []int) TrafficStats {
	var st TrafficStats
	st.Interfaces, _ = netCounters()
	if v, ok := passiveOpens(); ok {
		st.PassiveOpens = &v
	}
	if idle, total, ok := systemTimes(); ok && total >= idle {
		st.CPUBusy, st.CPUTotal, st.CPUOK = total-idle, total, true
	}
	if m, ok := memoryStatus(); ok {
		v := float64(m.MemoryLoad)
		st.MemUsedPercent = &v
	}
	if len(ports) > 0 {
		conns := emptyConns(ports)
		read := false
		if b, err := tcpTable(windows.AF_INET); err == nil {
			ParseTCPTable4(b, ports, conns)
			read = true
		}
		if b, err := tcpTable(windows.AF_INET6); err == nil {
			ParseTCPTable6(b, ports, conns)
			read = true
		}
		if read {
			st.Conns = conns
		}
	}
	return st
}
