package platform

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"
)

// SMBIOS holds the fields Paddock uses from the firmware tables (types 0, 1, 3).
// On Windows they come from GetSystemFirmwareTable('RSMB'); the parser is pure
// so it is tested on every OS.
type SMBIOS struct {
	BiosVendor      string // type 0
	Manufacturer    string // type 1
	Product         string
	Serial          string
	UUID            string // lower-case, "" if absent or a placeholder
	ChassisAssetTag string // type 3
}

// ParseRawSMBIOS parses Windows' RawSMBIOSData (an 8-byte header, then the table).
func ParseRawSMBIOS(raw []byte) (SMBIOS, error) {
	if len(raw) < 8 {
		return SMBIOS{}, fmt.Errorf("smbios: short header")
	}
	major := raw[1]
	n := int(binary.LittleEndian.Uint32(raw[4:8]))
	if n > len(raw)-8 {
		n = len(raw) - 8
	}
	return ParseSMBIOSTable(raw[8:8+n], major), nil
}

// ParseSMBIOSTable walks the structures. Malformed input ends the walk.
func ParseSMBIOSTable(t []byte, major byte) SMBIOS {
	var s SMBIOS
	for i := 0; i+4 <= len(t); {
		typ, length := t[i], int(t[i+1])
		if length < 4 || i+length > len(t) {
			break
		}
		formatted := t[i : i+length]
		// The string set follows the formatted area and ends with two NULs.
		j := i + length
		var strs []string
		for j < len(t) {
			end := j
			for end < len(t) && t[end] != 0 {
				end++
			}
			if end == j { // empty string = end of set
				j++
				break
			}
			strs = append(strs, strings.TrimSpace(string(t[j:end])))
			j = end + 1
		}
		if len(strs) == 0 && j < len(t) && t[j] == 0 {
			j++ // no strings: the set is just two NULs
		}
		str := func(off int) string {
			if off >= len(formatted) {
				return ""
			}
			k := int(formatted[off])
			if k == 0 || k > len(strs) {
				return ""
			}
			return strs[k-1]
		}
		switch typ {
		case 0:
			s.BiosVendor = str(4)
		case 1:
			s.Manufacturer, s.Product, s.Serial = str(4), str(5), str(7)
			if len(formatted) >= 0x18 {
				s.UUID = smbiosUUID(formatted[8:24], major)
			}
		case 3:
			s.ChassisAssetTag = str(8)
		case 127:
			return s
		}
		i = j
	}
	return s
}

// smbiosUUID formats the type-1 UUID. Since SMBIOS 2.6 the first three fields
// are little-endian (as Windows and dmidecode show them).
func smbiosUUID(b []byte, major byte) string {
	allSame := true
	for _, c := range b {
		if c != b[0] {
			allSame = false
		}
	}
	if allSame { // all 0x00 or all 0xFF: "not set"
		return ""
	}
	u := append([]byte(nil), b...)
	if major >= 3 || major == 2 { // 2.x: assume >= 2.6, as every current firmware is
		u[0], u[1], u[2], u[3] = b[3], b[2], b[1], b[0]
		u[4], u[5] = b[5], b[4]
		u[6], u[7] = b[7], b[6]
	}
	v := fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	if JunkFirmwareUUID(v) {
		return ""
	}
	return v
}

// LoadEstimator turns CPU busy time into a load-average-like number for
// systems without one (Windows): an exponentially weighted 1-minute average of
// busy CPUs, so "load per core" alarms mean the same on every OS.
type LoadEstimator struct {
	load      float64
	lastIdle  uint64
	lastTotal uint64
	started   bool
}

// Update takes cumulative idle and total CPU time (any unit, summed over
// CPUs), the number of CPUs and the seconds since the previous call.
func (e *LoadEstimator) Update(idle, total uint64, cpus int, dtSec float64) float64 {
	if !e.started || total <= e.lastTotal || idle < e.lastIdle {
		e.lastIdle, e.lastTotal, e.started = idle, total, true
		return e.load
	}
	busy := 1 - float64(idle-e.lastIdle)/float64(total-e.lastTotal)
	busy = min(max(busy, 0), 1) * float64(cpus)
	e.lastIdle, e.lastTotal = idle, total
	if dtSec <= 0 {
		return e.load
	}
	// Same smoothing as the Unix 1-minute load average.
	alpha := 1 - math.Exp(-dtSec/60)
	e.load += alpha * (busy - e.load)
	return e.load
}

// MemoryPressureFromLoad maps Windows' "memory load" percentage.
func MemoryPressureFromLoad(pct uint32) string {
	switch {
	case pct >= 95:
		return "critical"
	case pct >= 85:
		return "warn"
	}
	return "normal"
}
