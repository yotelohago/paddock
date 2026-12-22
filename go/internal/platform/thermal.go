package platform

import (
	"encoding/binary"
	"io/fs"
	"math"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Temperatures and fans (heartbeat.thermal). The OS-specific readers
// (thermal_darwin.go: SMC; thermal_linux.go: hwmon and thermal zones) feed
// the parsers here, which are unit-tested with fixtures.

// sensorKind groups sensors for cpuTemp/gpuTemp and for ordering.
type sensorKind int

const (
	kindCPU sensorKind = iota
	kindGPU
	kindOther
)

type reading struct {
	kind    sensorKind
	name    string
	celsius float64
}

// plausible drops readings a sensor gives when it isn't there (0, -127,
// 0xFFFF…): nothing in a running computer is below 1 °C or above 150 °C.
func plausible(c float64) bool { return !math.IsNaN(c) && c >= 1 && c <= 150 }

// buildThermal sorts readings (CPU, GPU, then the rest, each by name), caps
// them, and works out the hottest CPU and GPU sensor.
func buildThermal(rs []reading, fans []protocol.Fan) *protocol.Thermal {
	sort.SliceStable(rs, func(i, j int) bool {
		if rs[i].kind != rs[j].kind {
			return rs[i].kind < rs[j].kind
		}
		return naturalLess(rs[i].name, rs[j].name)
	})
	t := &protocol.Thermal{}
	seen := map[string]bool{}
	perKind := map[sensorKind]int{}
	for _, r := range rs {
		if !plausible(r.celsius) || seen[r.name] {
			continue
		}
		seen[r.name] = true
		c := math.Round(r.celsius*10) / 10
		switch r.kind {
		case kindCPU:
			if t.CPUTemp == nil || c > *t.CPUTemp {
				t.CPUTemp = &c
			}
		case kindGPU:
			if t.GPUTemp == nil || c > *t.GPUTemp {
				t.GPUTemp = &c
			}
		}
		// Apple Silicon has dozens of CPU sensors: a cap per kind keeps
		// room for the GPU, SSD, battery and the rest.
		if len(t.Sensors) < protocol.MaxThermalSensors && perKind[r.kind] < kindCap[r.kind] {
			perKind[r.kind]++
			t.Sensors = append(t.Sensors, protocol.ThermalSensor{Name: r.name, Celsius: c})
		}
	}
	for _, f := range fans {
		if len(t.Fans) < protocol.MaxFans && f.RPM >= 0 && f.RPM < 100000 {
			t.Fans = append(t.Fans, f)
		}
	}
	if t.Empty() {
		return nil
	}
	return t
}

// kindCap: at most this many sensors of a kind in one heartbeat.
var kindCap = map[sensorKind]int{kindCPU: 16, kindGPU: 12, kindOther: protocol.MaxThermalSensors}

// naturalLess orders "CPU 2" before "CPU 10".
func naturalLess(a, b string) bool {
	for a != "" && b != "" {
		da, db := digitsPrefix(a), digitsPrefix(b)
		if da != "" && db != "" {
			na, _ := strconv.Atoi(da)
			nb, _ := strconv.Atoi(db)
			if na != nb {
				return na < nb
			}
			a, b = a[len(da):], b[len(db):]
			continue
		}
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		a, b = a[1:], b[1:]
	}
	return len(a) < len(b)
}

func digitsPrefix(s string) string {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return s[:i]
}

// ---- macOS SMC ----

// SMC types are four-character codes; keys too ("Tp09", "F0Ac").
func fourCC(v uint32) string {
	return string([]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// DecodeSMC turns an SMC value into a number: "flt " (little-endian float32,
// Apple Silicon), "sp78" (signed 8.8 fixed point, Intel temperatures),
// "fpe2" (unsigned 14.2, Intel fans), "fp88", "ui8 ", "ui16", "ui32".
func DecodeSMC(typ string, b []byte) (float64, bool) {
	switch typ {
	case "flt ":
		if len(b) < 4 {
			return 0, false
		}
		return float64(math.Float32frombits(binary.LittleEndian.Uint32(b))), true
	case "sp78":
		if len(b) < 2 {
			return 0, false
		}
		return float64(int16(binary.BigEndian.Uint16(b))) / 256, true
	case "fpe2":
		if len(b) < 2 {
			return 0, false
		}
		return float64(binary.BigEndian.Uint16(b)) / 4, true
	case "fp88":
		if len(b) < 2 {
			return 0, false
		}
		return float64(binary.BigEndian.Uint16(b)) / 256, true
	case "ui8 ":
		if len(b) < 1 {
			return 0, false
		}
		return float64(b[0]), true
	case "ui16":
		if len(b) < 2 {
			return 0, false
		}
		return float64(binary.BigEndian.Uint16(b)), true
	case "ui32":
		if len(b) < 4 {
			return 0, false
		}
		return float64(binary.BigEndian.Uint32(b)), true
	}
	return 0, false
}

// smcTempKey says what a temperature key measures. Apple publishes no list;
// these prefixes are the ones SMC tools agree on for Intel and Apple Silicon
// Macs. Unknown T keys are kept as "Sensor <key>".
func smcTempKey(key string) (sensorKind, string) {
	if len(key) != 4 || key[0] != 'T' {
		return kindOther, ""
	}
	p := key[:2]
	switch p {
	case "Tp", "Te", "TC", "Tc":
		return kindCPU, "CPU " + key
	case "Tg", "TG":
		return kindGPU, "GPU " + key
	case "TM", "Tm":
		return kindOther, "Memory " + key
	case "TB":
		return kindOther, "Battery " + key
	case "TA", "Ta":
		return kindOther, "Airflow " + key
	case "TH":
		return kindOther, "SSD " + key
	case "TW":
		return kindOther, "Wi-Fi " + key
	case "Ts":
		return kindOther, "Enclosure " + key
	case "TP", "TV":
		return kindOther, "Power " + key
	}
	return kindOther, "Sensor " + key
}

// smcValue is one key's raw reading.
type smcValue struct {
	Key, Type string
	Bytes     []byte
}

// isSMCTempKey: worth reading every heartbeat (a temperature type).
func isSMCTempKey(key, typ string) bool {
	return len(key) == 4 && key[0] == 'T' && (typ == "flt " || typ == "sp78" || typ == "fp88")
}

// isSMCFanKey: F<n>Ac (actual), F<n>Mn (min), F<n>Mx (max).
func isSMCFanKey(key string) bool {
	return len(key) == 4 && key[0] == 'F' && key[1] >= '0' && key[1] <= '9' &&
		(key[2:] == "Ac" || key[2:] == "Mn" || key[2:] == "Mx")
}

// ThermalFromSMC builds the thermal report from SMC readings.
func ThermalFromSMC(vals []smcValue) *protocol.Thermal {
	var rs []reading
	type fan struct{ ac, mn, mx *float64 }
	fans := map[byte]*fan{}
	for _, v := range vals {
		n, ok := DecodeSMC(v.Type, v.Bytes)
		if !ok {
			continue
		}
		switch {
		case isSMCTempKey(v.Key, v.Type):
			kind, name := smcTempKey(v.Key)
			rs = append(rs, reading{kind, name, n})
		case isSMCFanKey(v.Key):
			f := fans[v.Key[1]]
			if f == nil {
				f = &fan{}
				fans[v.Key[1]] = f
			}
			x := math.Round(n)
			switch v.Key[2:] {
			case "Ac":
				f.ac = &x
			case "Mn":
				f.mn = &x
			case "Mx":
				f.mx = &x
			}
		}
	}
	var out []protocol.Fan
	for i := byte('0'); i <= '9'; i++ {
		f := fans[i]
		if f == nil || f.ac == nil {
			continue
		}
		pf := protocol.Fan{Name: "Fan " + strconv.Itoa(int(i-'0')+1), RPM: *f.ac, MinRPM: f.mn, MaxRPM: f.mx}
		if pf.MinRPM != nil && *pf.MinRPM <= 0 {
			pf.MinRPM = nil
		}
		if pf.MaxRPM != nil && *pf.MaxRPM <= 0 {
			pf.MaxRPM = nil
		}
		out = append(out, pf)
	}
	return buildThermal(rs, out)
}

// ---- Linux hwmon and thermal zones ----

// ThermalFromSysfs reads hwmon (temp*_input in millidegrees, temp*_label,
// fan*_input/min/max in RPM) and the thermal zones that no hwmon device
// already shows. root is /sys/class (an fs.FS so tests use fixtures).
func ThermalFromSysfs(root fs.FS) *protocol.Thermal {
	var rs []reading
	var fans []protocol.Fan
	hwNames := map[string]bool{}
	devs, _ := fs.Glob(root, "hwmon/hwmon*")
	sort.Slice(devs, func(i, j int) bool { return naturalLess(devs[i], devs[j]) })
	for _, d := range devs {
		chip := fsTrim(root, d+"/name")
		if chip == "" {
			chip = path.Base(d)
		}
		hwNames[chip] = true
		inputs, _ := fs.Glob(root, d+"/temp*_input")
		sort.Slice(inputs, func(i, j int) bool { return naturalLess(inputs[i], inputs[j]) })
		for _, in := range inputs {
			v, ok := readMilli(root, in)
			if !ok {
				continue
			}
			base := strings.TrimSuffix(in, "_input")
			label := fsTrim(root, base+"_label")
			rs = append(rs, reading{hwmonKind(chip, label), hwmonName(chip, label, path.Base(base)), v})
		}
		fanIn, _ := fs.Glob(root, d+"/fan*_input")
		sort.Slice(fanIn, func(i, j int) bool { return naturalLess(fanIn[i], fanIn[j]) })
		for _, in := range fanIn {
			rpm, err := strconv.ParseFloat(fsTrim(root, in), 64)
			if err != nil {
				continue
			}
			base := strings.TrimSuffix(in, "_input")
			name := fsTrim(root, base+"_label")
			if name == "" {
				name = "Fan " + strings.TrimPrefix(path.Base(base), "fan")
			}
			f := protocol.Fan{Name: name, RPM: rpm}
			if v, err := strconv.ParseFloat(fsTrim(root, base+"_min"), 64); err == nil && v > 0 {
				f.MinRPM = &v
			}
			if v, err := strconv.ParseFloat(fsTrim(root, base+"_max"), 64); err == nil && v > 0 {
				f.MaxRPM = &v
			}
			fans = append(fans, f)
		}
	}
	zones, _ := fs.Glob(root, "thermal/thermal_zone*")
	sort.Slice(zones, func(i, j int) bool { return naturalLess(zones[i], zones[j]) })
	for _, z := range zones {
		typ := fsTrim(root, z+"/type")
		if typ == "" || hwNames[typ] || hwNames[strings.ReplaceAll(typ, "-", "_")] {
			continue // the same sensor as a hwmon device
		}
		v, ok := readMilli(root, z+"/temp")
		if !ok {
			continue
		}
		rs = append(rs, reading{hwmonKind(typ, ""), typ, v})
	}
	return buildThermal(rs, fans)
}

func fsTrim(root fs.FS, p string) string {
	b, err := fs.ReadFile(root, p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readMilli(root fs.FS, p string) (float64, bool) {
	n, err := strconv.ParseFloat(fsTrim(root, p), 64)
	if err != nil {
		return 0, false
	}
	return n / 1000, true
}

// hwmonKind: CPU package/core and SoC sensors, GPUs, or the rest.
func hwmonKind(chip, label string) sensorKind {
	c, l := strings.ToLower(chip), strings.ToLower(label)
	switch {
	case c == "coretemp" || c == "k10temp" || c == "zenpower" || c == "x86_pkg_temp" ||
		strings.Contains(c, "cpu") || strings.Contains(c, "soc") || strings.HasPrefix(l, "core ") ||
		strings.HasPrefix(l, "package") || l == "tctl" || l == "tdie" || strings.HasPrefix(l, "tccd"):
		return kindCPU
	case c == "amdgpu" || c == "radeon" || c == "nouveau" || strings.Contains(c, "gpu"):
		return kindGPU
	}
	return kindOther
}

// hwmonName: "coretemp Core 0", "nvme Composite", "acpitz temp1".
func hwmonName(chip, label, sensor string) string {
	if label == "" {
		label = sensor
	}
	return chip + " " + label
}
