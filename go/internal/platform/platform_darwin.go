//go:build darwin

package platform

/*
#cgo LDFLAGS: -framework IOKit -framework CoreFoundation -framework SystemConfiguration
#include <stdlib.h>
#include "darwin.h"
*/
import "C"

import (
	"context"
	"errors"
	"net"
	"os"
	"os/user"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

type darwin struct{}

func newPlatform() Platform { return darwin{} }

func cString(p *C.char) *string {
	if p == nil {
		return nil
	}
	s := C.GoString(p)
	C.free(unsafe.Pointer(p))
	return &s
}

func platformString(key string) string {
	k := C.CString(key)
	defer C.free(unsafe.Pointer(k))
	if s := cString(C.paddock_platform_string(k)); s != nil {
		return *s
	}
	return ""
}

func sysctlI64(name string) int64 {
	n := C.CString(name)
	defer C.free(unsafe.Pointer(n))
	return int64(C.paddock_sysctl_i64(n))
}

func bootTime() time.Time {
	if s := int64(C.paddock_boottime_sec()); s > 0 {
		return time.Unix(s, 0).UTC()
	}
	return time.Time{}
}

func (darwin) Info(ctx context.Context) (Info, error) {
	ver, _ := syscall.Sysctl("kern.osproductversion")
	build, _ := syscall.Sysctl("kern.osversion")
	host, _ := os.Hostname()
	return Info{
		OS: protocol.OSMacOS, OSVersion: ver, OSBuild: build, Hostname: host, BootTime: bootTime(),
		HardwareUUID: platformString("IOPlatformUUID"), Serial: platformString("IOPlatformSerialNumber"),
	}, nil
}

func consoleUser() *string {
	u := cString(C.paddock_console_user())
	if u == nil || *u == "" || *u == "loginwindow" { // loginwindow = nobody logged in
		return nil
	}
	return u
}

func (darwin) Sample(ctx context.Context) (Sample, error) {
	var s Sample
	if bt := bootTime(); !bt.IsZero() {
		s.UptimeSec = int64(time.Since(bt).Seconds())
	}
	if ns := int64(C.paddock_hid_idle_ns()); ns >= 0 {
		s.IdleSeconds = ns / int64(time.Second)
	}
	s.ConsoleUser = consoleUser()
	var l [3]C.double
	if n := C.paddock_loadavg(&l[0], 3); n >= 1 {
		s.Load1 = float64(l[0])
		if n == 3 {
			l5, l15 := float64(l[1]), float64(l[2])
			s.Load5, s.Load15 = &l5, &l15
		}
	}
	s.MemoryPressure = "normal"
	if lvl, err := syscall.SysctlUint32("kern.memorystatus_vm_pressure_level"); err == nil {
		switch lvl {
		case 2:
			s.MemoryPressure = "warn"
		case 4:
			s.MemoryPressure = "critical"
		}
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil {
		s.DiskFreeBytes = int64(st.Bavail) * int64(st.Bsize)
	}
	return s, nil
}

// ---- power ----

var (
	powerMu   sync.Mutex
	powerEmit func(string)
	powerOnce sync.Once
)

//export paddockPowerEvent
func paddockPowerEvent(kind C.int) {
	powerMu.Lock()
	emit := powerEmit
	powerMu.Unlock()
	if emit == nil {
		return
	}
	switch kind {
	case 1:
		emit(protocol.PowerWillSleep)
	case 2:
		emit(protocol.PowerDidWake)
	}
}

// WatchPower uses IORegisterForSystemPower. macOS gives no reliable restart/power-off
// notification to daemons; those are sent by the agent when it initiates them (M3).
func (darwin) WatchPower(ctx context.Context, emit func(string)) error {
	powerMu.Lock()
	powerEmit = emit
	powerMu.Unlock()
	errc := make(chan error, 1)
	powerOnce.Do(func() {
		go func() {
			runtime.LockOSThread() // the CFRunLoop lives on this thread for the process lifetime
			if C.paddock_power_run() != 0 {
				errc <- errors.New("IORegisterForSystemPower failed")
			}
		}()
	})
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		powerMu.Lock()
		powerEmit = nil
		powerMu.Unlock()
		return nil
	}
}

// ---- collectors ----

func (darwin) Collectors(opts Options) []Collector {
	return []Collector{
		collector{"system", defaultTimeout, collectSystemDarwin},
		collector{"disks", defaultTimeout, collectDisksDarwin},
		collector{"interfaces", defaultTimeout, collectInterfaces},
		remoteDesktopCollector(nil),
		sshHostKeysCollector("/etc/ssh"),
		collector{"localUsers", defaultTimeout, collectUsersDarwin},
		collector{"services", defaultTimeout, collectServicesDarwin},
		collector{"networkMounts", defaultTimeout, collectNetworkMountsDarwin},
		collector{"virtualization", defaultTimeout, func(ctx context.Context, inv *protocol.Inventory) error {
			inv.Arch = "x86_64"
			if v, err := syscall.SysctlUint32("hw.optional.arm64"); err == nil && v == 1 {
				inv.Arch = "arm64" // true hardware arch, even if the agent runs under Rosetta
			}
			vmm, _ := syscall.SysctlUint32("kern.hv_vmm_present")
			model, _ := syscall.Sysctl("hw.model")
			v := ClassifyDarwin(vmm == 1, model)
			inv.Virtualization = &v
			return nil
		}},
		NewUpdatesCollector("softwareUpdates", 3*time.Minute, 6*time.Hour, func(ctx context.Context) ([]protocol.SoftwareUpdate, error) {
			out, err := Run(ctx, "", "softwareupdate", "--list", "--all")
			if err != nil {
				return nil, err
			}
			return ParseSoftwareUpdate(out), nil
		}),
		collector{"fileVault", defaultTimeout, func(ctx context.Context, inv *protocol.Inventory) error {
			out, err := Run(ctx, "", "fdesetup", "status")
			if err != nil {
				return err
			}
			on := strings.Contains(string(out), "FileVault is On")
			inv.FileVault = &on
			return nil
		}},
		collector{"sip", defaultTimeout, func(ctx context.Context, inv *protocol.Inventory) error {
			out, err := Run(ctx, "", "csrutil", "status")
			if err != nil {
				return err
			}
			on := strings.Contains(string(out), "enabled")
			inv.SIP = &on
			return nil
		}},
		collector{"sharing", defaultTimeout, func(ctx context.Context, inv *protocol.Inventory) error {
			out, err := Run(ctx, "", "launchctl", "print-disabled", "system")
			if err != nil {
				return err
			}
			m := ParseLaunchctlDisabled(out)
			ss, rl := m["com.apple.screensharing"], m["com.openssh.sshd"]
			inv.ScreenSharingEnabled, inv.RemoteLoginEnabled = &ss, &rl
			return nil
		}},
		collector{"autoLogin", defaultTimeout, func(ctx context.Context, inv *protocol.Inventory) error {
			out, err := Run(ctx, "", "defaults", "read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser")
			var ee *ExitError
			if errors.As(err, &ee) {
				return nil // key not set: no auto-login
			}
			if err != nil {
				return err
			}
			u := strings.TrimSpace(string(out))
			inv.AutoLoginUser = &u
			return nil
		}},
		limaCollector(opts, func() string {
			if u := consoleUser(); u != nil {
				return *u
			}
			return ""
		}),
		brewCollector(opts, "/opt/homebrew"),
		softwareCollector(darwinSoftware(opts, "/opt/homebrew")),
	}
}

func collectSystemDarwin(ctx context.Context, inv *protocol.Inventory) error {
	info, _ := darwin{}.Info(ctx)
	inv.OS, inv.OSVersion, inv.OSBuild = info.OS, info.OSVersion, info.OSBuild
	inv.Hostname, inv.HardwareUUID, inv.Serial = info.Hostname, info.HardwareUUID, info.Serial
	if !info.BootTime.IsZero() {
		bt := info.BootTime
		inv.BootTime = &bt
		inv.UptimeSec = int64(time.Since(bt).Seconds())
	}
	inv.ModelIdentifier, _ = syscall.Sysctl("hw.model")
	inv.Chip, _ = syscall.Sysctl("machdep.cpu.brand_string")
	if n := sysctlI64("hw.memsize"); n > 0 {
		inv.MemoryBytes = n
	}
	inv.CPUCores = runtime.NumCPU()
	if out, err := Run(ctx, "", "scutil", "--get", "ComputerName"); err == nil {
		inv.ComputerName = strings.TrimSpace(string(out))
	}
	if out, err := Run(ctx, "", "scutil", "--get", "LocalHostName"); err == nil {
		inv.LocalHostName = strings.TrimSpace(string(out))
	}
	return nil
}

// mounts lists filesystems without refreshing their statistics (MNT_NOWAIT):
// refreshing (MNT_WAIT) blocks on a hung network mount.
func mounts() ([]syscall.Statfs_t, error) {
	const mntNoWait = 2
	n, err := syscall.Getfsstat(nil, mntNoWait)
	if err != nil {
		return nil, err
	}
	buf := make([]syscall.Statfs_t, n)
	n, err = syscall.Getfsstat(buf, mntNoWait)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func collectDisksDarwin(ctx context.Context, inv *protocol.Inventory) error {
	if _, err := mounts(); err != nil {
		return err
	}
	inv.Disks = append(inv.Disks, DiskList(LocalDisks())...)
	return nil
}

func collectNetworkMountsDarwin(ctx context.Context, inv *protocol.Inventory) error {
	all, err := mounts()
	if err != nil {
		return err
	}
	var ms []protocol.NetworkMount
	for _, st := range all {
		typ := NetFSType(cStr(st.Fstypename[:]))
		if typ == "" {
			continue
		}
		ms = append(ms, protocol.NetworkMount{Type: typ, Source: cStr(st.Mntfromname[:]), Mount: cStr(st.Mntonname[:])})
	}
	ProbeMounts(ms, statfsSize)
	inv.NetworkMounts = ms
	return nil
}

func statfsSize(path string) (int64, int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	return int64(st.Blocks) * int64(st.Bsize), int64(st.Bavail) * int64(st.Bsize), nil
}

func cStr(b []int8) string {
	var sb strings.Builder
	for _, c := range b {
		if c == 0 {
			break
		}
		sb.WriteByte(byte(c))
	}
	return sb.String()
}

// isTailscaleIface: Tailscale on macOS uses utun* with a 100.64.0.0/10 address.
func isTailscaleIface(name string, v4 []net.IP) bool {
	if !strings.HasPrefix(name, "utun") {
		return false
	}
	return hasCGNAT(v4)
}

func ownerOf(path string) string {
	st, err := os.Stat(path)
	if err != nil {
		return ""
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	u, err := user.LookupId(itoa(sys.Uid))
	if err != nil {
		return ""
	}
	return u.Username
}

// AutomountPoints lists autofs mount points (/net, /home, /Network/Servers…):
// looking anything up below one mounts a filesystem (possibly a remote one)
// on demand.
func AutomountPoints() []string {
	all, err := mounts()
	if err != nil {
		return nil
	}
	var out []string
	for _, st := range all {
		if cStr(st.Fstypename[:]) == "autofs" {
			out = append(out, cStr(st.Mntonname[:]))
		}
	}
	return out
}
