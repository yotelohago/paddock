package platform

import (
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

const procNetDev = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 2776770   11307    0    0    0     0          0         0  2776770   11307    0    0    0     0       0          0
  eth0: 1215261349 1056391    0    0    0     0          0         0 345621987  712345    0    0    0     0       0          0
docker0:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0
`

func TestParseProcNetDev(t *testing.T) {
	got := ParseProcNetDev([]byte(procNetDev))
	if len(got) != 3 || got[1].Name != "eth0" || got[1].RxBytes != 1215261349 || got[1].RxPackets != 1056391 ||
		got[1].TxBytes != 345621987 || got[1].TxPackets != 712345 {
		t.Fatalf("%+v", got)
	}
	sel := SelectInterfaces(got)
	if len(sel) != 2 || sel[0].Name != "docker0" || sel[1].Name != "eth0" {
		t.Fatalf("loopback not dropped: %+v", sel)
	}
}

func TestSelectInterfacesCap(t *testing.T) {
	var list []protocol.InterfaceCounters
	for i := 0; i < 30; i++ {
		list = append(list, protocol.InterfaceCounters{Name: fmt.Sprintf("veth%02d", i), RxBytes: uint64(i)})
	}
	list = append(list, protocol.InterfaceCounters{Name: "eth0", RxBytes: 1}, protocol.InterfaceCounters{Name: "lo0"})
	sel := SelectInterfaces(list)
	if len(sel) != 1 || sel[0].Name != "eth0" {
		t.Fatalf("noisy interfaces should go first: %+v", sel)
	}
	// All real: keep the busiest MaxInterfaces.
	list = nil
	for i := 0; i < 20; i++ {
		list = append(list, protocol.InterfaceCounters{Name: fmt.Sprintf("en%02d", i), TxBytes: uint64(i * 100)})
	}
	sel = SelectInterfaces(list)
	if len(sel) != protocol.MaxInterfaces || sel[0].Name != "en04" || sel[len(sel)-1].Name != "en19" {
		t.Fatalf("%d %+v", len(sel), sel)
	}
}

const procNetSNMP = `Ip: Forwarding DefaultTTL InReceives
Ip: 1 64 123456
Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens AttemptFails EstabResets CurrEstab InSegs OutSegs RetransSegs InErrs OutRsts InCsumErrors
Tcp: 1 200 120000 -1 4512 98765 12 34 7 1234567 1234000 210 0 55 0
`

const procNetNetstat = `TcpExt: SyncookiesSent SyncookiesRecv ListenOverflows ListenDrops TCPHPHits
TcpExt: 0 0 3 17 9999
IpExt: InNoRoutes InTruncatedPkts
IpExt: 0 0
`

func TestParseProcKV(t *testing.T) {
	if v, ok := ParseProcKV([]byte(procNetSNMP), "Tcp", "PassiveOpens"); !ok || v != 98765 {
		t.Fatalf("PassiveOpens %d %v", v, ok)
	}
	if _, ok := ParseProcKV([]byte(procNetSNMP), "Tcp", "MaxConn"); ok {
		t.Fatal("negative value accepted")
	}
	if v, ok := ParseProcKV([]byte(procNetNetstat), "TcpExt", "ListenDrops"); !ok || v != 17 {
		t.Fatalf("ListenDrops %d %v", v, ok)
	}
	if _, ok := ParseProcKV([]byte(procNetNetstat), "TcpExt", "Missing"); ok {
		t.Fatal("missing field found")
	}
}

// Local 0.0.0.0:443 listening (0A), two established on :443 (01BB), one on :22.
const procNetTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0
   1: 0501A8C0:01BB 0401A8C0:D431 01 00000000:00000000 02:000A7D36 00000000     0        0 2 1 0 20 4 30 10 -1
   2: 0501A8C0:01BB 0901A8C0:C35A 01 00000000:00000000 02:000A7D36 00000000     0        0 3 1 0 20 4 30 10 -1
   3: 0501A8C0:0016 0401A8C0:E001 01 00000000:00000000 02:000A7D36 00000000     0        0 4 1 0 20 4 30 10 -1
`

const procNetTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue
   0: 00000000000000000000000001000000:01BB 0000000000000000FFFF00000401A8C0:D999 01 00000000:00000000
`

func TestParseProcNetTCP(t *testing.T) {
	conns := emptyConns([]int{443, 8080})
	ParseProcNetTCP([]byte(procNetTCP), []int{443, 8080}, conns)
	ParseProcNetTCP([]byte(procNetTCP6), []int{443, 8080}, conns)
	if len(conns[443]) != 3 || len(conns[8080]) != 0 || conns[22] != nil {
		t.Fatalf("%v", conns)
	}
}

func TestParseSystemCPU(t *testing.T) {
	stat := "cpu  100 5 50 800 20 3 2 0 7 0\ncpu0 50 2 25 400 10 1 1 0 0 0\n"
	busy, total, ok := ParseSystemCPU([]byte(stat))
	// total = 100+5+50+800+20+3+2+0 = 980 (guest columns excluded); idle = 800+20.
	if !ok || total != 980 || busy != 160 {
		t.Fatalf("busy %d total %d", busy, total)
	}
	if _, _, ok := ParseSystemCPU([]byte("intr 1 2 3\n")); ok {
		t.Fatal("no cpu line")
	}
}

const netstatAn = `Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  192.168.1.5.443        203.0.113.4.51234      ESTABLISHED
tcp4       0      0  192.168.1.5.443        203.0.113.9.51800      ESTABLISHED
tcp6       0      0  fe80::1%en0.443        fe80::2%en0.60000      ESTABLISHED
tcp4       0      0  192.168.1.5.443        203.0.113.10.51801     TIME_WAIT
tcp4       0      0  *.443                  *.*                    LISTEN
tcp4       0      0  192.168.1.5.22         203.0.113.4.51235      ESTABLISHED
`

func TestParseNetstatAn(t *testing.T) {
	conns := emptyConns([]int{443})
	ParseNetstatAn([]byte(netstatAn), []int{443}, conns)
	if len(conns[443]) != 3 {
		t.Fatalf("%v", conns)
	}
}

func TestParseTCPTables(t *testing.T) {
	le := binary.LittleEndian
	// IPv4: two rows, one established on 443, one listening.
	b := make([]byte, 4+2*24)
	le.PutUint32(b, 2)
	row := func(off int, state uint32, lport, rport uint16, raddr [4]byte) {
		le.PutUint32(b[off:], state)
		binary.BigEndian.PutUint16(b[off+8:], lport)
		copy(b[off+12:], raddr[:])
		binary.BigEndian.PutUint16(b[off+16:], rport)
	}
	row(4, 5, 443, 51234, [4]byte{203, 0, 113, 4})
	row(28, 2, 443, 0, [4]byte{})
	conns := emptyConns([]int{443})
	ParseTCPTable4(b, []int{443}, conns)
	if _, ok := conns[443]["203.0.113.4:51234"]; !ok || len(conns[443]) != 1 {
		t.Fatalf("v4 %v", conns)
	}
	// IPv6: one established row.
	b6 := make([]byte, 4+56)
	le.PutUint32(b6, 1)
	binary.BigEndian.PutUint16(b6[4+20:], 443)
	b6[4+24], b6[4+25], b6[4+39] = 0x20, 0x01, 0x42
	binary.BigEndian.PutUint16(b6[4+44:], 60000)
	le.PutUint32(b6[4+48:], 5)
	ParseTCPTable6(b6, []int{443}, conns)
	if len(conns[443]) != 2 {
		t.Fatalf("v6 %v", conns)
	}
	// A truncated buffer is ignored, not a panic.
	ParseTCPTable4(b[:30], []int{443}, conns)
	ParseTCPTable6([]byte{1, 0}, []int{443}, conns)
}

func TestMemUsedFromMeminfo(t *testing.T) {
	m := ParseMeminfo([]byte("MemTotal:       16000000 kB\nMemAvailable:    4000000 kB\n"))
	if v := memUsedFromMeminfo(m); v == nil || *v != 75 {
		t.Fatalf("%v", v)
	}
	if memUsedFromMeminfo(map[string]int64{}) != nil {
		t.Fatal("no total")
	}
}
