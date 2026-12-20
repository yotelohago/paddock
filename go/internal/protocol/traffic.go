package protocol

import (
	"fmt"
	"time"
)

// Live traffic (SPEC §22, M10) and load-test recordings (§23, M11).
//
// Always on: every heartbeat carries cumulative per-interface counters
// (NetCounters); the hub keeps heartbeats as history, so per-minute traffic
// comes from them. Live: while an admin watches a machine, the hub sends it
// TrafficWatch, renewed every 10 s; the agent streams one TrafficSample per
// second until the watch lapses. Samples are relayed to admins, never stored.

const (
	TypeTrafficWatch   = "trafficWatch"    // hub → agent
	TypeTrafficSample  = "trafficSample"   // agent → hub, once a second while watched
	TypeMachineTraffic = "machine.traffic" // hub → admin: a live sample

	// TrafficWatchSeconds: how long a watch lasts unless renewed.
	TrafficWatchSeconds = 30
	MaxTrafficPorts     = 8
	MaxInterfaces       = 16
)

// NetCounters: cumulative counters since boot (they reset on reboot or
// when an interface comes back; consumers skip negative differences).
// Loopback is left out.
type NetCounters struct {
	Interfaces []InterfaceCounters `json:"interfaces"`
}

type InterfaceCounters struct {
	Name      string `json:"name"`
	RxBytes   uint64 `json:"rxBytes"`
	TxBytes   uint64 `json:"txBytes"`
	RxPackets uint64 `json:"rxPackets"`
	TxPackets uint64 `json:"txPackets"`
}

// TrafficWatch (hub → agent): stream TrafficSample for Seconds (0 stops),
// with connection counts for these TCP ports.
type TrafficWatch struct {
	Seconds int   `json:"seconds"`
	Ports   []int `json:"ports"`
}

// TrafficSample (agent → hub): one second of traffic, rates over the last second.
type TrafficSample struct {
	SampledAt time.Time `json:"sampledAt"`
	// Totals over the non-loopback interfaces.
	RxBytesPerSec   float64         `json:"rxBytesPerSec"`
	TxBytesPerSec   float64         `json:"txBytesPerSec"`
	RxPacketsPerSec float64         `json:"rxPacketsPerSec"`
	TxPacketsPerSec float64         `json:"txPacketsPerSec"`
	Interfaces      []InterfaceRate `json:"interfaces,omitempty"`
	// AcceptsPerSec: new inbound TCP connections on the machine (every
	// port; the closest cheap stand-in for requests per second).
	AcceptsPerSec *float64 `json:"acceptsPerSec,omitempty"`
	// ListenDropsPerSec: connections dropped because a listen queue was full.
	ListenDropsPerSec *float64      `json:"listenDropsPerSec,omitempty"`
	Ports             []PortTraffic `json:"ports,omitempty"`
	// For load tests (M11).
	CPUPercent     *float64 `json:"cpuPercent,omitempty"`
	MemUsedPercent *float64 `json:"memUsedPercent,omitempty"`
	Load1          *float64 `json:"load1,omitempty"`
	// Linux connection tracking: entries in use and the table's size (a
	// full table drops new connections).
	ConntrackCount *uint64 `json:"conntrackCount,omitempty"`
	ConntrackMax   *uint64 `json:"conntrackMax,omitempty"`
}

type InterfaceRate struct {
	Name          string  `json:"name"`
	RxBytesPerSec float64 `json:"rxBytesPerSec"`
	TxBytesPerSec float64 `json:"txBytesPerSec"`
}

// PortTraffic: TCP connections on one local port the admin asked about.
type PortTraffic struct {
	Port int `json:"port"`
	// Established: connections open right now.
	Established int `json:"established"`
	// NewPerSec: connections that appeared since the last sample (connections
	// shorter than a second can be missed; AcceptsPerSec counts them all).
	NewPerSec *float64 `json:"newPerSec,omitempty"`
}

// MachineTraffic is the machine.traffic event (hub → admin).
type MachineTraffic struct {
	MachineID string        `json:"machineId"`
	Sample    TrafficSample `json:"sample"`
}

// TrafficWatchRequest is POST /api/v1/traffic/watch: watch these machines
// (and ports) for TrafficWatchSeconds; the app repeats it while its view is
// open. An empty list stops this admin's watch.
type TrafficWatchRequest struct {
	MachineIDs []string `json:"machineIds"`
	Ports      []int    `json:"ports"`
}

// TrafficWatchResponse says which machines will stream (online agents new
// enough to know TrafficWatch) and which won't, and why.
type TrafficWatchResponse struct {
	Watching    []string          `json:"watching"`
	Unavailable map[string]string `json:"unavailable"`
	Seconds     int               `json:"seconds"`
}

func (r TrafficWatchRequest) Validate() error {
	if len(r.MachineIDs) > 50 {
		return fmt.Errorf("at most 50 machines")
	}
	if len(r.Ports) > MaxTrafficPorts {
		return fmt.Errorf("at most %d ports", MaxTrafficPorts)
	}
	for _, p := range r.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("port %d", p)
		}
	}
	return nil
}

// TrafficHistory is GET /api/v1/machines/{id}/traffic?hours=N: per-minute
// throughput from the heartbeats' counters (all non-loopback interfaces).
type TrafficHistory struct {
	MachineID string         `json:"machineId"`
	Since     time.Time      `json:"since"`
	Points    []TrafficPoint `json:"points"`
}

type TrafficPoint struct {
	At            time.Time `json:"at"` // start of the minute
	RxBytesPerSec float64   `json:"rxBytesPerSec"`
	TxBytesPerSec float64   `json:"txBytesPerSec"`
}
