// Package views converts stored rows into admin API objects (protocol.Machine).
package views

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/hub/status"
	"github.com/yotelohago/paddock/go/internal/hub/store"
	"github.com/yotelohago/paddock/go/internal/hub/svcstate"
	"github.com/yotelohago/paddock/go/internal/protocol"
)

type Loader struct {
	Store store.Store
	// Dups, when set, marks machines whose identity two agents share.
	Dups DuplicateSource
	Now  func() time.Time
	// Services, when set, adds the watched services' latest states.
	Services ServiceSource
}

type ServiceSource interface {
	Get(machineID string) svcstate.Snapshot
}

type DuplicateSource interface {
	Since(machineID string, now time.Time) *time.Time
}

// Decorate adds the hub's live, in-memory facts about a machine to its view.
func (l Loader) Decorate(v *protocol.Machine) {
	if l.Dups != nil && l.Now != nil {
		v.DuplicateAgentSince = l.Dups.Since(v.ID, l.Now())
	}
	if l.Services != nil {
		s := l.Services.Get(v.ID)
		v.Services, v.Files, v.Ports = s.Services, s.Files, s.Ports
		v.CPU, v.Memory, v.Net = s.CPU, s.Memory, s.Net
		v.Load5, v.Load15, v.DiskIO = s.Load5, s.Load15, s.DiskIO
		v.Thermal, v.NoSleep = s.Thermal, s.NoSleep
		if len(s.Disks) > 0 {
			v.Disks = s.Disks
		}
	}
}

// Inventory returns the decoded latest inventory, or nil if none.
func (l Loader) Inventory(ctx context.Context, machineID string) (*protocol.Inventory, error) {
	raw, err := l.Store.GetInventory(ctx, machineID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var inv protocol.Inventory
	if err := json.Unmarshal(raw, &inv); err != nil {
		return nil, err
	}
	return &inv, nil
}

// Machine builds the API view, loading inventory for the summary.
func (l Loader) Machine(ctx context.Context, m store.Machine) (protocol.Machine, error) {
	inv, err := l.Inventory(ctx, m.ID)
	if err != nil {
		return protocol.Machine{}, err
	}
	v := Machine(m, inv)
	l.Decorate(&v)
	return v, nil
}

func Machine(m store.Machine, inv *protocol.Inventory) protocol.Machine {
	var idle int64
	if m.IdleSeconds != nil {
		idle = *m.IdleSeconds
	}
	tags := m.Tags
	if tags == nil {
		tags = []string{}
	}
	return protocol.Machine{
		ID:                 m.ID,
		HardwareUUID:       m.HardwareUUID,
		Serial:             m.Serial,
		Hostname:           m.Hostname,
		DisplayName:        m.DisplayName,
		Tags:               tags,
		Notes:              m.Notes,
		ScreenSharingHost:  m.ScreenSharingHost,
		Kind:               m.Kind,
		OS:                 m.OS,
		Status:             m.Status,
		StatusChangedAt:    m.StatusChangedAt,
		Activity:           string(status.ActivityFor(m.LastHeartbeatAt != nil, m.ConsoleUser, idle)),
		ConsoleUser:        m.ConsoleUser,
		IdleSeconds:        m.IdleSeconds,
		OSVersion:          m.OSVersion,
		OSBuild:            m.OSBuild,
		AgentVersion:       m.AgentVersion,
		UptimeSec:          m.UptimeSec,
		Load1:              m.Load1,
		MemoryPressure:     m.MemoryPressure,
		DiskFreeBytes:      m.DiskFreeBytes,
		LastPowerEvent:     m.LastPowerEvent,
		FirstSeenAt:        m.FirstSeenAt,
		LastSeenAt:         m.LastSeenAt,
		LastHeartbeatAt:    m.LastHeartbeatAt,
		ConnectedAt:        m.ConnectedAt,
		DisconnectedAt:     m.DisconnectedAt,
		LastBootAt:         m.LastBootAt,
		LastUserActivityAt: m.LastUserActivityAt,
		LastInventoryAt:    m.LastInventoryAt,
		Summary:            Summary(inv),
	}
}

func Summary(inv *protocol.Inventory) protocol.MachineSummary {
	var s protocol.MachineSummary
	if inv == nil {
		return s
	}
	s.PendingUpdates = len(inv.SoftwareUpdates)
	s.ReadOnly = inv.ReadOnly
	s.AgentInstall = inv.AgentInstall
	s.PublicNetwork = inv.PublicNetwork
	s.ContainerEngines = inv.ContainerEngines
	s.RemoteDesktop = inv.RemoteDesktop
	s.SSHHostKeys = inv.SSHHostKeys
	s.LimaTotal = len(inv.LimaVMs)
	for _, vm := range inv.LimaVMs {
		if strings.EqualFold(vm.Status, "running") {
			s.LimaRunning++
		}
	}
	s.ScreenSharingEnabled = inv.ScreenSharingEnabled
	s.RemoteLoginEnabled = inv.RemoteLoginEnabled
	s.PrimaryInterface, s.PrimaryIPv4 = PrimaryInterface(inv.Interfaces)
	s.TailscaleIPv4 = TailscaleIPv4(inv.Interfaces)
	if inv.Chip != "" {
		s.Chip = &inv.Chip
	}
	if inv.ModelIdentifier != "" {
		s.ModelIdentifier = &inv.ModelIdentifier
	}
	if inv.Arch != "" {
		s.Arch = &inv.Arch
	}
	s.Virtualization = inv.Virtualization
	if d := systemDisk(inv.Disks); d != nil && d.TotalBytes > 0 {
		s.DiskTotalBytes = &d.TotalBytes
	}
	if inv.CPUCores > 0 {
		s.CPUCores = &inv.CPUCores
	}
	return s
}

// systemDisk is the disk the heartbeat's free space refers to: "/" (on macOS
// the APFS container that also holds the Data volume), else the first one.
func systemDisk(ds []protocol.Disk) *protocol.Disk {
	for i := range ds {
		if ds[i].Mount == "/" {
			return &ds[i]
		}
	}
	if len(ds) > 0 {
		return &ds[0]
	}
	return nil
}

// TailscaleIPv4 is the address of the machine's Tailscale interface.
func TailscaleIPv4(ifs []protocol.Interface) *string {
	for _, i := range ifs {
		if i.IsTailscale && len(i.IPv4) > 0 {
			a := i.IPv4[0]
			return &a
		}
	}
	return nil
}

// PrimaryIPv4 is an address of the interface the agent marked primary (the
// default route); for older agents: en* interfaces, then any non-Tailscale,
// then anything.
func PrimaryIPv4(ifs []protocol.Interface) *string {
	_, a := PrimaryInterface(ifs)
	return a
}

// PrimaryInterface is PrimaryIPv4's interface: its name and the address.
func PrimaryInterface(ifs []protocol.Interface) (*string, *string) {
	pick := func(ok func(protocol.Interface) bool) (*string, *string) {
		for _, i := range ifs {
			if ok(i) {
				for _, a := range i.IPv4 {
					if !strings.HasPrefix(a, "127.") && !strings.HasPrefix(a, "169.254.") {
						n := i.Name
						return &n, &a
					}
				}
			}
		}
		return nil, nil
	}
	for _, ok := range []func(protocol.Interface) bool{
		func(i protocol.Interface) bool { return i.Primary },
		func(i protocol.Interface) bool { return strings.HasPrefix(i.Name, "en") && !i.IsTailscale },
		func(i protocol.Interface) bool { return !i.IsTailscale },
		func(protocol.Interface) bool { return true },
	} {
		if n, a := pick(ok); a != nil {
			return n, a
		}
	}
	return nil, nil
}
