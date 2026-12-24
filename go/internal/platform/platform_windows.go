//go:build windows

package platform

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

type win struct{}

func newPlatform() Platform { return win{} }

var (
	kernel32                   = windows.NewLazySystemDLL("kernel32.dll")
	procGetTickCount64         = kernel32.NewProc("GetTickCount64")
	procGlobalMemoryStatusEx   = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetSystemTimes         = kernel32.NewProc("GetSystemTimes")
	procGetSystemFirmwareTable = kernel32.NewProc("GetSystemFirmwareTable")
	mpr                        = windows.NewLazySystemDLL("mpr.dll")
	procWNetGetConnection      = mpr.NewProc("WNetGetConnectionW")
	wtsapi32                   = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInfo    = wtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory          = wtsapi32.NewProc("WTSFreeMemory")
)

func tickCount() time.Duration {
	r, _, _ := procGetTickCount64.Call()
	return time.Duration(r) * time.Millisecond
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func memoryStatus() (memoryStatusEx, bool) {
	m := memoryStatusEx{Length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m)))
	return m, r != 0
}

func systemTimes() (idle, total uint64, ok bool) {
	var i, k, u windows.Filetime
	r, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u)))
	if r == 0 {
		return 0, 0, false
	}
	ft := func(f windows.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }
	return ft(i), ft(k) + ft(u), true // kernel time includes idle time
}

var (
	smbiosOnce sync.Once
	smbiosInfo SMBIOS
)

// firmware reads the SMBIOS tables once ('RSMB' provider).
func firmware() SMBIOS {
	smbiosOnce.Do(func() {
		const rsmb = 'R'<<24 | 'S'<<16 | 'M'<<8 | 'B'
		n, _, _ := procGetSystemFirmwareTable.Call(rsmb, 0, 0, 0)
		if n == 0 || n > 1<<20 {
			return
		}
		buf := make([]byte, n)
		got, _, _ := procGetSystemFirmwareTable.Call(rsmb, 0, uintptr(unsafe.Pointer(&buf[0])), n)
		if got == 0 || got > n {
			return
		}
		smbiosInfo, _ = ParseRawSMBIOS(buf[:got])
	})
	return smbiosInfo
}

func regString(root registry.Key, path, name string) string {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	s, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func regInt(root registry.Key, path, name string) (uint64, bool) {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	return v, err == nil
}

const currentVersion = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`

// osVersion is e.g. "Windows 11 Pro 24H2"; build "26100.2605".
func osVersion() (string, string) {
	v := windows.RtlGetVersion()
	product := regString(registry.LOCAL_MACHINE, currentVersion, "ProductName")
	if product == "" {
		product = "Windows"
	}
	// ProductName still says "Windows 10" on Windows 11 (build 22000+).
	if v.BuildNumber >= 22000 {
		product = strings.Replace(product, "Windows 10", "Windows 11", 1)
	}
	if dv := regString(registry.LOCAL_MACHINE, currentVersion, "DisplayVersion"); dv != "" {
		product += " " + dv
	}
	build := strconv.FormatUint(uint64(v.BuildNumber), 10)
	if ubr, ok := regInt(registry.LOCAL_MACHINE, currentVersion, "UBR"); ok {
		build += "." + strconv.FormatUint(ubr, 10)
	}
	return product, build
}

func machineGUID() string {
	return strings.ToLower(regString(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, "MachineGuid"))
}

func (win) Info(ctx context.Context) (Info, error) {
	host, _ := os.Hostname()
	ver, build := osVersion()
	fw := firmware()
	primary := fw.UUID
	if primary == "" {
		primary = machineGUID()
	}
	return Info{
		OS: protocol.OSWindows, OSVersion: ver, OSBuild: build, Hostname: host,
		BootTime:     time.Now().Add(-tickCount()).UTC().Truncate(time.Second),
		HardwareUUID: primary, FirmwareUUID: fw.UUID, MachineID: machineGUID(), Serial: fw.Serial,
	}, nil
}

// ---- heartbeat sample ----

var (
	loadMu   sync.Mutex
	loadEst  LoadEstimator
	loadLast time.Time
)

// load updates the 1-minute CPU load estimate (Windows has no load average).
func load() float64 {
	loadMu.Lock()
	defer loadMu.Unlock()
	idle, total, ok := systemTimes()
	if !ok {
		return loadEst.Update(0, 0, 0, 0)
	}
	now := time.Now()
	dt := 0.0
	if !loadLast.IsZero() {
		dt = now.Sub(loadLast).Seconds()
	}
	loadLast = now
	return loadEst.Update(idle, total, runtime.NumCPU(), dt)
}

var loadSampler sync.Once

// startLoadSampler samples CPU times every 5 s so the estimate is smooth
// between heartbeats (started by the first Sample, not by every CLI command).
func startLoadSampler() {
	loadSampler.Do(func() {
		go func() {
			for {
				time.Sleep(5 * time.Second)
				load()
			}
		}()
	})
}

const (
	wtsUserName   = 5
	wtsDomainName = 7
)

func wtsString(session uint32, class int) string {
	var buf *uint16
	var n uint32
	r, _, _ := procWTSQuerySessionInfo.Call(0, uintptr(session), uintptr(class), uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n)))
	if r == 0 || buf == nil {
		return ""
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	return windows.UTF16PtrToString(buf)
}

// consoleUser is the user signed in at the physical console, if any.
func consoleUser() *string {
	s := windows.WTSGetActiveConsoleSessionId()
	if s == 0xFFFFFFFF {
		return nil
	}
	name := wtsString(s, wtsUserName)
	if name == "" {
		return nil
	}
	return &name
}

func systemDrive() string {
	d := os.Getenv("SystemDrive")
	if d == "" {
		d = "C:"
	}
	return d + `\`
}

func diskSpace(root string) (total, free int64, ok bool) {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return 0, 0, false
	}
	var avail, tot, totFree uint64
	if windows.GetDiskFreeSpaceEx(p, &avail, &tot, &totFree) != nil {
		return 0, 0, false
	}
	return int64(tot), int64(avail), true
}

func (win) Sample(ctx context.Context) (Sample, error) {
	startLoadSampler()
	s := Sample{UptimeSec: int64(tickCount().Seconds()), Load1: load(), MemoryPressure: "normal"}
	// Idle time of the console user isn't visible from a service (session 0)
	// without a helper in the user's session; reported as 0 for now.
	s.ConsoleUser = consoleUser()
	if m, ok := memoryStatus(); ok {
		s.MemoryPressure = MemoryPressureFromLoad(m.MemoryLoad)
	}
	if _, free, ok := diskSpace(systemDrive()); ok {
		s.DiskFreeBytes = free
	}
	return s, nil
}

// ---- power events ----

// The service control handler (cmd/paddock) receives power and shutdown
// notifications from Windows and forwards them here.
var powerEvents = make(chan string, 8)

// NotifyPower is called by the Windows service handler.
func NotifyPower(event string) {
	select {
	case powerEvents <- event:
	default:
	}
}

// PowerAck, when set by the service handler, is called after emit returns so
// the handler can let Windows continue (pre-shutdown, suspend).
var PowerAck = make(chan struct{}, 8)

func (win) WatchPower(ctx context.Context, emit func(string)) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev := <-powerEvents:
			emit(ev)
			select {
			case PowerAck <- struct{}{}:
			default:
			}
		}
	}
}

// ---- collectors ----

func (win) Collectors(opts Options) []Collector {
	return []Collector{
		collector{"system", defaultTimeout, collectSystemWindows},
		collector{"disks", defaultTimeout, collectDisksWindows},
		collector{"interfaces", defaultTimeout, collectInterfaces},
		remoteDesktopCollector(windowsRDP),
		sshHostKeysCollector(windowsSSHDir()),
		collector{"services", defaultTimeout, collectServicesWindows},
		softwareCollector(windowsSoftware),
		collector{"networkMounts", defaultTimeout, collectNetworkMountsWindows},
		collector{"virtualization", defaultTimeout, func(ctx context.Context, inv *protocol.Inventory) error {
			inv.Arch = NormalizeArch(nativeArch())
			fw := firmware()
			v := ClassifyLinux(VirtFacts{SysVendor: fw.Manufacturer, ProductName: fw.Product, BiosVendor: fw.BiosVendor, ChassisAssetTag: fw.ChassisAssetTag})
			inv.Virtualization = &v
			return nil
		}},
		NewUpdatesCollector("softwareUpdates", 10*time.Minute, 6*time.Hour, windowsUpdates),
		collector{"sharing", defaultTimeout, func(ctx context.Context, inv *protocol.Inventory) error {
			ssh := serviceRunning("sshd")
			inv.RemoteLoginEnabled = &ssh
			return nil
		}},
	}
}

// nativeArch is the machine's architecture, even for an emulated x64 binary on ARM64.
func nativeArch() string {
	if a := regString(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`, "PROCESSOR_ARCHITECTURE"); a != "" {
		return a
	}
	return runtime.GOARCH
}

func collectSystemWindows(ctx context.Context, inv *protocol.Inventory) error {
	info, _ := win{}.Info(ctx)
	inv.OS, inv.OSVersion, inv.OSBuild = info.OS, info.OSVersion, info.OSBuild
	inv.Hostname, inv.ComputerName, inv.HardwareUUID, inv.Serial = info.Hostname, info.Hostname, info.HardwareUUID, info.Serial
	bt := info.BootTime
	inv.BootTime = &bt
	inv.UptimeSec = int64(tickCount().Seconds())
	fw := firmware()
	inv.ModelIdentifier = strings.TrimSpace(fw.Manufacturer + " " + fw.Product)
	inv.Chip = regString(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "ProcessorNameString")
	if m, ok := memoryStatus(); ok {
		inv.MemoryBytes = int64(m.TotalPhys)
	}
	inv.CPUCores = runtime.NumCPU()
	return nil
}

func collectDisksWindows(ctx context.Context, inv *protocol.Inventory) error {
	d, err := localDisks()
	if err != nil {
		return err
	}
	inv.Disks = append(inv.Disks, DiskList(d)...)
	return nil
}

// localDisks lists fixed drives; the system drive first, reported as "/" so
// "disk free" means the same on every OS (views.systemDisk looks for "/").
func localDisks() ([]protocol.DiskUsage, error) {
	buf := make([]uint16, 512)
	n, err := windows.GetLogicalDriveStrings(uint32(len(buf)), &buf[0])
	if err != nil {
		return nil, err
	}
	sys := strings.ToUpper(systemDrive())
	var disks []protocol.DiskUsage
	for _, root := range driveRoots(buf[:n]) {
		if root == "" {
			continue
		}
		p, _ := windows.UTF16PtrFromString(root)
		if windows.GetDriveType(p) != windows.DRIVE_FIXED {
			continue
		}
		total, free, ok := diskSpace(root)
		if !ok {
			continue
		}
		mount := strings.TrimSuffix(root, `\`)
		if strings.EqualFold(root, sys) {
			mount = "/"
		}
		disks = append(disks, protocol.DiskUsage{Mount: mount, TotalBytes: total, FreeBytes: free})
	}
	return SortDisks(disks), nil
}

// collectNetworkMountsWindows lists mapped network drives. The service runs
// as LocalSystem: drives a user mapped in their own session aren't visible.
func collectNetworkMountsWindows(ctx context.Context, inv *protocol.Inventory) error {
	buf := make([]uint16, 512)
	n, err := windows.GetLogicalDriveStrings(uint32(len(buf)), &buf[0])
	if err != nil {
		return err
	}
	var ms []protocol.NetworkMount
	for _, root := range driveRoots(buf[:n]) {
		if root == "" {
			continue
		}
		p, _ := windows.UTF16PtrFromString(root)
		if windows.GetDriveType(p) != windows.DRIVE_REMOTE {
			continue
		}
		drive := strings.TrimSuffix(root, `\`)
		ms = append(ms, protocol.NetworkMount{Type: "smb", Source: uncOf(drive), Mount: drive})
	}
	ProbeMounts(ms, func(path string) (int64, int64, error) {
		t, f, ok := diskSpace(path + `\`)
		if !ok {
			return 0, 0, errors.New("no size")
		}
		return t, f, nil
	})
	inv.NetworkMounts = ms
	return nil
}

// uncOf returns the \\server\share a drive letter is mapped to.
func uncOf(drive string) string {
	local, _ := windows.UTF16PtrFromString(drive)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, _ := procWNetGetConnection.Call(uintptr(unsafe.Pointer(local)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		return ""
	}
	return windows.UTF16ToString(buf)
}

// driveRoots splits GetLogicalDriveStrings' NUL-separated list ("C:\\\x00D:\\\x00\x00").
func driveRoots(buf []uint16) []string {
	return strings.Split(string(utf16.Decode(buf)), "\x00")
}

// serviceRunning reports whether a Windows service is running.
func serviceRunning(name string) bool {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(scm)
	n, _ := windows.UTF16PtrFromString(name)
	h, err := windows.OpenService(scm, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if windows.QueryServiceStatus(h, &st) != nil {
		return false
	}
	return st.CurrentState == windows.SERVICE_RUNNING
}

// windowsUpdatesScript lists pending updates through the Windows Update Agent
// API (read-only). Fixed text: nothing is interpolated into it.
const windowsUpdatesScript = `$ErrorActionPreference = 'Stop'
$s = New-Object -ComObject Microsoft.Update.Session
$r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$out = @(foreach ($u in $r.Updates) {
  [pscustomobject]@{ id = $u.Identity.UpdateID; title = $u.Title; kb = (@($u.KBArticleIDs) -join ','); reboot = [bool]$u.InstallationBehavior.RebootBehavior; recommended = [bool]$u.AutoSelectOnWebSites }
})
ConvertTo-Json -InputObject $out -Compress`

func windowsUpdates(ctx context.Context) ([]protocol.SoftwareUpdate, error) {
	out, err := Run(ctx, "", PowerShellExe(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", windowsUpdatesScript)
	if err != nil {
		return nil, err
	}
	return ParseWindowsUpdates(out)
}

func isTailscaleIface(name string, v4 []net.IP) bool {
	return hasCGNAT(v4) && strings.Contains(strings.ToLower(name), "tailscale")
}

func ownerOf(path string) string { return "" }

// windowsSSHDir: where Windows' OpenSSH server keeps its host keys.
func windowsSSHDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "ssh")
}

// AutomountPoints: Windows has no autofs.
func AutomountPoints() []string { return nil }
