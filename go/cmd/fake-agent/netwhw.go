package main

import (
	"fmt"
	"math"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Fake temperatures, public IP and location, and Wake-on-LAN support, so a
// dev hub shows the Network & Location card, the Map and the Temperature card.

// fakePlaces: example locations; addresses are documentation ranges only.
var fakePlaces = []struct {
	city, region, country, cc, tz string
	lat, lon                      float64
}{
	{"Madrid", "Madrid", "Spain", "ES", "Europe/Madrid", 40.4168, -3.7038},
	{"Mexico City", "CDMX", "Mexico", "MX", "America/Mexico_City", 19.4326, -99.1332},
	{"Austin", "Texas", "United States", "US", "America/Chicago", 30.2672, -97.7431},
	{"Frankfurt am Main", "Hesse", "Germany", "DE", "Europe/Berlin", 50.1109, 8.6821},
	{"Tokyo", "Tokyo", "Japan", "JP", "Asia/Tokyo", 35.6762, 139.6503},
}

// addFakeNetwork adds subnet prefixes, the wakeOnLan capability and, while
// the hub's public IP setting is on, a location (machines share a few
// "sites", like real fleets).
func (a *agent) addFakeNetwork(inv *protocol.Inventory) {
	for i := range inv.Interfaces {
		if inv.Interfaces[i].Name == "en0" && len(inv.Interfaces[i].IPv4) > 0 {
			inv.Interfaces[i].IPv4CIDRs = []string{inv.Interfaces[i].IPv4[0] + "/24"}
			inv.Interfaces[i].Primary = true
		}
	}
	if inv.AgentInstall == nil {
		inv.AgentInstall = &protocol.AgentInstall{Kind: protocol.InstallDev, Capabilities: []string{protocol.KindUpdateAgent, protocol.KindWakeOnLan, protocol.KindNoSleep, protocol.KindPowerSettings},
			Reason: "development build (fake agent)"}
	}
	inv.PublicNetwork = nil
	if !a.publicIP {
		return
	}
	site := int(a.hw[len(a.hw)-1]) % len(fakePlaces)
	p := fakePlaces[site]
	lat := p.lat + float64(a.rng.IntN(200)-100)/2000
	lon := p.lon + float64(a.rng.IntN(200)-100)/2000
	inv.PublicNetwork = &protocol.PublicNetwork{
		IPv4: fmt.Sprintf("203.0.113.%d", 10+site), IPv6: fmt.Sprintf("2001:db8:%x::1", site+1),
		City: p.city, Region: p.region, Country: p.country, CountryCode: p.cc, Timezone: p.tz,
		Latitude: &lat, Longitude: &lon, ASN: fmt.Sprintf("AS%d", 64496+site), Org: "Example Networks",
		CheckedAt: time.Now().UTC(), Source: protocol.PublicIPSource,
	}
}

// fakeThermal: a few CPU and GPU sensors following CPU use; every third
// fake machine reports none (like a VM).
func (a *agent) fakeThermal(cpuUsed float64) *protocol.Thermal {
	if int(a.hw[0])%3 == 0 {
		return nil
	}
	base := 38 + cpuUsed*0.5
	r1 := func(v float64) float64 { return math.Round(v*10) / 10 }
	t := &protocol.Thermal{}
	for i := 1; i <= 4; i++ {
		c := r1(base + float64(a.rng.IntN(60))/10)
		t.Sensors = append(t.Sensors, protocol.ThermalSensor{Name: fmt.Sprintf("CPU Tp0%d", i), Celsius: c})
		if t.CPUTemp == nil || c > *t.CPUTemp {
			t.CPUTemp = &c
		}
	}
	g := r1(base - 6 + float64(a.rng.IntN(40))/10)
	t.GPUTemp = &g
	t.Sensors = append(t.Sensors, protocol.ThermalSensor{Name: "GPU Tg05", Celsius: g},
		protocol.ThermalSensor{Name: "SSD TH0x", Celsius: r1(33 + float64(a.rng.IntN(30))/10)})
	if int(a.hw[1])%2 == 0 {
		mn, mx := 1200.0, 4900.0
		t.Fans = []protocol.Fan{{Name: "Fan 1", RPM: math.Round(1200 + cpuUsed*30), MinRPM: &mn, MaxRPM: &mx}}
	}
	return t
}
