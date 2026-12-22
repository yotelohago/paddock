package protocol

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Temperatures and fans (heartbeat.thermal), public IP and location
// (inventory.publicNetwork, opt-in) and Wake-on-LAN (the wakeOnLan command).

// Thermal is what the OS exposes without extra permissions: macOS SMC,
// Linux hwmon and thermal zones. Degrees Celsius.
type Thermal struct {
	// CPUTemp, GPUTemp: the hottest CPU / GPU sensor.
	CPUTemp *float64        `json:"cpuTemp,omitempty"`
	GPUTemp *float64        `json:"gpuTemp,omitempty"`
	Sensors []ThermalSensor `json:"sensors,omitempty"`
	Fans    []Fan           `json:"fans,omitempty"`
}

type ThermalSensor struct {
	Name    string  `json:"name"`
	Celsius float64 `json:"celsius"`
}

type Fan struct {
	Name   string   `json:"name"`
	RPM    float64  `json:"rpm"`
	MinRPM *float64 `json:"minRpm,omitempty"`
	MaxRPM *float64 `json:"maxRpm,omitempty"`
}

// Caps on what one heartbeat carries.
const (
	MaxThermalSensors = 48
	MaxFans           = 16
)

// Empty: nothing to report.
func (t *Thermal) Empty() bool {
	return t == nil || (t.CPUTemp == nil && t.GPUTemp == nil && len(t.Sensors) == 0 && len(t.Fans) == 0)
}

// PublicIPSource is the geolocation service agents ask while the hub setting
// PublicIPLookup is on: HTTPS, no account or key, IPv4 and IPv6.
const PublicIPSource = "ipapi.co"

// PublicIPMaxAge: an agent looks up its public IP at most this often.
const PublicIPMaxAge = 6 * time.Hour

// PublicNetwork is the machine's public address and approximate location as
// the geolocation service reported it.
type PublicNetwork struct {
	IPv4        string    `json:"ipv4,omitempty"`
	IPv6        string    `json:"ipv6,omitempty"`
	City        string    `json:"city,omitempty"`
	Region      string    `json:"region,omitempty"`
	Country     string    `json:"country,omitempty"`
	CountryCode string    `json:"countryCode,omitempty"`
	Latitude    *float64  `json:"latitude,omitempty"`
	Longitude   *float64  `json:"longitude,omitempty"`
	ASN         string    `json:"asn,omitempty"`
	Org         string    `json:"org,omitempty"`
	Timezone    string    `json:"timezone,omitempty"`
	CheckedAt   time.Time `json:"checkedAt"`
	Source      string    `json:"source"`
	// Error: the last lookup failed; the rest is the previous answer.
	Error string `json:"error,omitempty"`
}

// KindWakeOnLan: the agent sends a Wake-on-LAN magic packet for another
// machine on its network (args: WakeOnLanArgs).
const KindWakeOnLan = "wakeOnLan"

// WakeOnLanArgs are the args of a signed wakeOnLan command.
type WakeOnLanArgs struct {
	MAC       string `json:"mac"`
	Broadcast string `json:"broadcast"`
	Port      int    `json:"port,omitempty"` // 7 or 9 (default)
}

// WakeRelays answers GET /api/v1/wake-relays.
type WakeRelays struct {
	Targets []WakeTarget `json:"targets"`
	Relays  []WakeRelay  `json:"relays"`
}

// WakeTarget is one MAC address of the machine to wake.
type WakeTarget struct {
	Interface string `json:"interface"`
	MAC       string `json:"mac"`
	IPv4      string `json:"ipv4,omitempty"`
	Primary   bool   `json:"primary,omitempty"`
}

// WakeRelay is an online agent that can send the magic packet.
type WakeRelay struct {
	MachineID  string `json:"machineId"`
	Name       string `json:"name"`
	Interface  string `json:"interface"`
	Address    string `json:"address"` // with prefix: 192.0.2.20/24
	Broadcast  string `json:"broadcast"`
	SameSubnet bool   `json:"sameSubnet"`
}

// ParseMAC accepts a 48-bit MAC address as aa:bb:cc:dd:ee:ff or
// aa-bb-cc-dd-ee-ff. All-zero, broadcast and multicast addresses can't
// belong to a network card and are refused.
func ParseMAC(s string) (net.HardwareAddr, error) {
	s = strings.TrimSpace(s)
	if len(s) != 17 {
		return nil, errors.New("MAC address must look like aa:bb:cc:dd:ee:ff")
	}
	sep := s[2]
	if sep != ':' && sep != '-' {
		return nil, errors.New("MAC address must look like aa:bb:cc:dd:ee:ff")
	}
	out := make(net.HardwareAddr, 6)
	for i := range 6 {
		if i > 0 && s[i*3-1] != sep {
			return nil, errors.New("MAC address must use one separator (: or -)")
		}
		hi, ok1 := hexVal(s[i*3])
		lo, ok2 := hexVal(s[i*3+1])
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("MAC address has a non-hex digit in %q", s[i*3:i*3+2])
		}
		out[i] = hi<<4 | lo
	}
	allZero, allFF := true, true
	for _, b := range out {
		allZero = allZero && b == 0
		allFF = allFF && b == 0xff
	}
	switch {
	case allZero:
		return nil, errors.New("MAC address 00:00:00:00:00:00 is not a network card")
	case allFF:
		return nil, errors.New("ff:ff:ff:ff:ff:ff is the broadcast address, not a network card")
	case out[0]&1 == 1:
		return nil, errors.New("that is a multicast address, not a network card")
	}
	return out, nil
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// MagicPacket is the Wake-on-LAN payload: six 0xFF bytes, then the MAC 16 times.
func MagicPacket(mac net.HardwareAddr) []byte {
	p := make([]byte, 0, 102)
	for range 6 {
		p = append(p, 0xff)
	}
	for range 16 {
		p = append(p, mac...)
	}
	return p
}

// LimitedBroadcast is 255.255.255.255 (this network segment).
const LimitedBroadcast = "255.255.255.255"

// BroadcastOf is the directed broadcast address of an IPv4 prefix
// ("192.0.2.21/24" → 192.0.2.255). /31 and /32 have none.
func BroadcastOf(cidr string) (netip.Addr, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return netip.Addr{}, err
	}
	if !p.Addr().Is4() {
		return netip.Addr{}, errors.New("not an IPv4 prefix")
	}
	if p.Bits() > 30 {
		return netip.Addr{}, errors.New("a /31 or /32 has no broadcast address")
	}
	a := p.Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := (uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), nil
}

// ValidateWakeOnLan checks a wakeOnLan command's args against the relay's own
// IPv4 prefixes: a real MAC, port 7 or 9, and a broadcast address that is
// 255.255.255.255 or the broadcast of one of those prefixes (never a unicast
// address somewhere else). It returns the parsed MAC, destination and port.
func ValidateWakeOnLan(a WakeOnLanArgs, localCIDRs []string) (net.HardwareAddr, netip.Addr, int, error) {
	mac, err := ParseMAC(a.MAC)
	if err != nil {
		return nil, netip.Addr{}, 0, err
	}
	port := a.Port
	if port == 0 {
		port = 9
	}
	if port != 7 && port != 9 {
		return nil, netip.Addr{}, 0, errors.New("port must be 7 or 9")
	}
	b, err := netip.ParseAddr(a.Broadcast)
	if err != nil || !b.Is4() {
		return nil, netip.Addr{}, 0, errors.New("broadcast must be an IPv4 address")
	}
	if b.String() == LimitedBroadcast {
		return mac, b, port, nil
	}
	for _, c := range localCIDRs {
		if bc, err := BroadcastOf(c); err == nil && bc == b {
			return mac, b, port, nil
		}
	}
	return nil, netip.Addr{}, 0, fmt.Errorf("%s is not the broadcast address of any of this machine's networks", a.Broadcast)
}
