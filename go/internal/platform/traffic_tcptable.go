package platform

import (
	"encoding/binary"
	"net/netip"
)

// Windows GetExtendedTcpTable (TCP_TABLE_OWNER_PID_CONNECTIONS) layouts;
// plain byte parsing so it's testable on every OS.

const mibTCPStateEstablished = 5

// ParseTCPTable4 reads MIB_TCPTABLE_OWNER_PID: dwNumEntries, then rows of
// dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid.
func ParseTCPTable4(b []byte, ports []int, into map[int]map[string]struct{}) {
	parseTCPTable(b, 24, ports, into, func(row []byte) (state uint32, lport int, remote string) {
		le := binary.LittleEndian
		state = le.Uint32(row[0:])
		lport = int(binary.BigEndian.Uint16(row[8:10]))
		ra := netip.AddrFrom4([4]byte(row[12:16]))
		rp := binary.BigEndian.Uint16(row[16:18])
		return state, lport, netip.AddrPortFrom(ra, rp).String()
	})
}

// ParseTCPTable6 reads MIB_TCP6TABLE_OWNER_PID: rows of ucLocalAddr[16],
// dwLocalScopeId, dwLocalPort, ucRemoteAddr[16], dwRemoteScopeId,
// dwRemotePort, dwState, dwOwningPid.
func ParseTCPTable6(b []byte, ports []int, into map[int]map[string]struct{}) {
	parseTCPTable(b, 56, ports, into, func(row []byte) (state uint32, lport int, remote string) {
		le := binary.LittleEndian
		lport = int(binary.BigEndian.Uint16(row[20:22]))
		ra := netip.AddrFrom16([16]byte(row[24:40]))
		rp := binary.BigEndian.Uint16(row[44:46])
		state = le.Uint32(row[48:])
		return state, lport, netip.AddrPortFrom(ra, rp).String()
	})
}

func parseTCPTable(b []byte, rowSize int, ports []int, into map[int]map[string]struct{}, row func([]byte) (uint32, int, string)) {
	if len(b) < 4 {
		return
	}
	want := map[int]bool{}
	for _, p := range ports {
		want[p] = true
	}
	n := int(binary.LittleEndian.Uint32(b))
	for i := 0; i < n; i++ {
		off := 4 + i*rowSize
		if off+rowSize > len(b) {
			return
		}
		state, lport, remote := row(b[off : off+rowSize])
		if state != mibTCPStateEstablished || !want[lport] {
			continue
		}
		if into[lport] == nil {
			into[lport] = map[string]struct{}{}
		}
		into[lport][remote] = struct{}{}
	}
}
