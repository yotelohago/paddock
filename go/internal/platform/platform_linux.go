//go:build linux

package platform

import (
	"context"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

type linux struct{}

func newPlatform() Platform { return linux{} }

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
}

func bootTime() time.Time {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return time.Unix(n, 0).UTC()
			}
		}
	}
	return time.Time{}
}

func uname() (release string) {
	var u syscall.Utsname
	if syscall.Uname(&u) != nil {
		return ""
	}
	var sb strings.Builder
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		sb.WriteByte(byte(c))
	}
	return sb.String()
}

func (linux) Info(ctx context.Context) (Info, error) {
	osr := ParseOSRelease([]byte(readTrim("/etc/os-release")))
	host, _ := os.Hostname()
	ver := osr["ID"] + " " + osr["VERSION_ID"]
	if osr["PRETTY_NAME"] != "" {
		ver = osr["PRETTY_NAME"]
	}
	return Info{
		OS: protocol.OSLinux, OSVersion: strings.TrimSpace(ver), OSBuild: uname(), Hostname: host, BootTime: bootTime(),
		HardwareUUID: linuxPrimaryID(), FirmwareUUID: linuxFirmwareUUID(), MachineID: linuxMachineID(),
		Serial: readTrim("/sys/class/dmi/id/product_serial"),
	}, nil
}

// Linux identity (SPEC §16.1). The firmware UUID survives OS reinstalls, so it is
// the primary identity when available; containers see the host's DMI, so they
// use only their own machine-id. "" everywhere → the agent generates an id.
func linuxPrimaryID() string {
	if fw := linuxFirmwareUUID(); fw != "" {
		return fw
	}
	if id := linuxMachineID(); id != "" {
		return id
	}
	return strings.ToLower(readTrim("/proc/device-tree/serial-number")) // Raspberry Pi
}

func linuxMachineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if v := readTrim(p); v != "" {
			return strings.ToLower(v)
		}
	}
	return ""
}

func linuxFirmwareUUID() string {
	if inContainer() {
		return ""
	}
	v := strings.ToLower(readTrim("/sys/class/dmi/id/product_uuid"))
	if JunkFirmwareUUID(v) {
		return ""
	}
	return v
}

func inContainer() bool {
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	cg := readTrim("/proc/1/cgroup")
	return strings.Contains(cg, "/docker") || strings.Contains(cg, "kubepods") || strings.Contains(cg, "/lxc") || os.Getenv("container") != ""
}

// ---- logind (D-Bus) ----

const (
	login1      = "org.freedesktop.login1"
	login1Path  = dbus.ObjectPath("/org/freedesktop/login1")
	login1Mgr   = "org.freedesktop.login1.Manager"
	login1Sess  = "org.freedesktop.login1.Session"
	graphicalRE = "x11 wayland mir"
)

// consoleSession returns the active local graphical session's user and idle time.
func consoleSession() (*string, int64) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, 0
	}
	defer conn.Close()
	var sessions []struct {
		ID   string
		UID  uint32
		User string
		Seat string
		Path dbus.ObjectPath
	}
	if err := conn.Object(login1, login1Path).Call(login1Mgr+".ListSessions", 0).Store(&sessions); err != nil {
		return nil, 0
	}
	for _, s := range sessions {
		obj := conn.Object(login1, s.Path)
		prop := func(name string) dbus.Variant {
			v, _ := obj.GetProperty(login1Sess + "." + name)
			return v
		}
		typ, _ := prop("Type").Value().(string)
		active, _ := prop("Active").Value().(bool)
		remote, _ := prop("Remote").Value().(bool)
		class, _ := prop("Class").Value().(string)
		if !active || remote || class != "user" || !strings.Contains(graphicalRE, typ) || typ == "" {
			continue
		}
		name := s.User
		var idle int64
		if hint, _ := prop("IdleHint").Value().(bool); hint {
			if since, ok := prop("IdleSinceHint").Value().(uint64); ok && since > 0 {
				idle = int64(time.Since(time.UnixMicro(int64(since))).Seconds())
			}
		}
		return &name, max(idle, 0)
	}
	return nil, 0
}

func (linux) Sample(ctx context.Context) (Sample, error) {
	var s Sample
	if f := strings.Fields(readTrim("/proc/uptime")); len(f) > 0 {
		if v, err := strconv.ParseFloat(f[0], 64); err == nil {
			s.UptimeSec = int64(v)
		}
	}
	s.ConsoleUser, s.IdleSeconds = consoleSession()
	if f := strings.Fields(readTrim("/proc/loadavg")); len(f) > 0 {
		s.Load1, _ = strconv.ParseFloat(f[0], 64)
	}
	if v, ok := ParsePSISomeAvg10([]byte(readTrim("/proc/pressure/memory"))); ok {
		s.MemoryPressure = memoryPressureFromPSI(v)
	} else {
		s.MemoryPressure = MemoryPressureFromMeminfo(ParseMeminfo([]byte(readTrim("/proc/meminfo"))))
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil {
		s.DiskFreeBytes = int64(st.Bavail) * int64(st.Bsize)
	}
	return s, nil
}

// WatchPower subscribes to logind PrepareForSleep/PrepareForShutdown and holds a
// "delay" inhibitor lock so the event can be sent before the system suspends.
func (linux) WatchPower(ctx context.Context, emit func(string)) error {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer conn.Close()
	mgr := conn.Object(login1, login1Path)
	var lock *os.File
	takeLock := func() {
		var fd dbus.UnixFD
		if err := mgr.Call(login1Mgr+".Inhibit", 0, "sleep:shutdown", "Paddock", "Report sleep and shutdown to the hub", "delay").Store(&fd); err == nil {
			lock = os.NewFile(uintptr(fd), "inhibit")
		}
	}
	release := func() {
		if lock != nil {
			lock.Close()
			lock = nil
		}
	}
	defer release()
	for _, member := range []string{"PrepareForSleep", "PrepareForShutdown"} {
		// Only logind may tell us the system is sleeping/shutting down.
		if err := conn.AddMatchSignal(dbus.WithMatchSender(login1), dbus.WithMatchInterface(login1Mgr), dbus.WithMatchMember(member)); err != nil {
			return err
		}
	}
	sig := make(chan *dbus.Signal, 8)
	conn.Signal(sig)
	takeLock()
	for {
		select {
		case <-ctx.Done():
			return nil
		case s, ok := <-sig:
			if !ok {
				return errors.New("dbus connection closed")
			}
			if len(s.Body) != 1 || s.Path != login1Path || !fromLogind(conn, s.Sender) {
				continue
			}
			start, _ := s.Body[0].(bool)
			switch {
			case strings.HasSuffix(s.Name, ".PrepareForSleep") && start:
				emit(protocol.PowerWillSleep)
				release()
			case strings.HasSuffix(s.Name, ".PrepareForSleep") && !start:
				emit(protocol.PowerDidWake)
				takeLock()
			case strings.HasSuffix(s.Name, ".PrepareForShutdown") && start:
				emit(protocol.PowerWillPowerOff)
				release()
			}
		}
	}
}

// fromLogind checks that a signal's unique sender owns org.freedesktop.login1.
func fromLogind(conn *dbus.Conn, sender string) bool {
	var owner string
	if err := conn.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, login1).Store(&owner); err != nil {
		return false
	}
	return owner == sender
}

// ---- collectors ----

func (linux) Collectors(opts Options) []Collector {
	return []Collector{
		collector{"system", defaultTimeout, collectSystemLinux},
		collector{"disks", defaultTimeout, collectDisksLinux},
		collector{"interfaces", defaultTimeout, collectInterfaces},
		remoteDesktopCollector(nil),
		collector{"localUsers", defaultTimeout, collectUsersLinux},
		softwareCollector(linuxSoftware),
		collector{"services", defaultTimeout, collectServicesLinux},
		collector{"networkMounts", defaultTimeout, func(ctx context.Context, inv *protocol.Inventory) error {
			ms := ParseProcMountsNetwork([]byte(readTrim("/proc/mounts")))
			ProbeMounts(ms, statfsSize)
			inv.NetworkMounts = ms
			return nil
		}},
		collector{"virtualization", defaultTimeout, collectVirtLinux},
		NewUpdatesCollector("softwareUpdates", 3*time.Minute, 6*time.Hour, linuxUpdates),
		collector{"diskEncryption", defaultTimeout, func(ctx context.Context, inv *protocol.Inventory) error {
			if _, err := LookPath("lsblk"); err != nil {
				return nil // minimal systems (busybox, containers): unknown, not an error
			}
			out, err := Run(ctx, "", "lsblk", "-rno", "TYPE")
			if err != nil {
				return err
			}
			enc := strings.Contains(string(out), "crypt")
			inv.FileVault = &enc
			return nil
		}},
		collector{"sharing", defaultTimeout, func(ctx context.Context, inv *protocol.Inventory) error {
			on := false
			if _, err := LookPath("systemctl"); err == nil {
				for _, unit := range []string{"ssh", "sshd"} {
					if _, err := Run(ctx, "", "systemctl", "is-active", "--quiet", unit); err == nil {
						on = true
					}
				}
			} else {
				on = processRunning("sshd", "dropbear") // OpenRC, containers: look for the process
			}
			inv.RemoteLoginEnabled = &on
			return nil
		}},
		limaCollector(opts, func() string {
			if u, _ := consoleSession(); u != nil {
				return *u
			}
			return ""
		}),
		brewCollector(opts, "/home/linuxbrew/.linuxbrew"),
	}
}

// processRunning reports whether a daemon with one of these names runs (/proc/*/comm).
func processRunning(names ...string) bool {
	matches, _ := filepath.Glob("/proc/[0-9]*/comm")
	for _, m := range matches {
		if b, err := os.ReadFile(m); err == nil && daemonMatches(strings.TrimSpace(string(b)), names) {
			return true
		}
	}
	return false
}

func collectVirtLinux(ctx context.Context, inv *protocol.Inventory) error {
	inv.Arch = NormalizeArch(unameMachine())
	f := VirtFacts{
		SysVendor: readTrim("/sys/class/dmi/id/sys_vendor"), BoardAssetTag: readTrim("/sys/class/dmi/id/board_asset_tag"), ProductName: readTrim("/sys/class/dmi/id/product_name"),
		BiosVendor: readTrim("/sys/class/dmi/id/bios_vendor"), ChassisAssetTag: readTrim("/sys/class/dmi/id/chassis_asset_tag"),
		HypervisorUUID: readTrim("/sys/hypervisor/uuid"), Cgroup: readTrim("/proc/1/cgroup"),
	}
	_, err := os.Stat("/.dockerenv")
	f.DockerEnv = err == nil
	_, err = os.Stat("/run/.containerenv")
	f.ContainerEnv = err == nil
	if _, err := LookPath("systemd-detect-virt"); err == nil {
		// Exit status 1 means "none"; the output says so too.
		out, _ := Run(ctx, "", "systemd-detect-virt", "--container")
		f.DetectContainer = firstLine(out)
		out, _ = Run(ctx, "", "systemd-detect-virt", "--vm")
		f.DetectVM = firstLine(out)
	}
	v := ClassifyLinux(f)
	inv.Virtualization = &v
	return nil
}

func unameMachine() string {
	var u syscall.Utsname
	if syscall.Uname(&u) != nil {
		return runtime.GOARCH
	}
	var sb strings.Builder
	for _, c := range u.Machine {
		if c == 0 {
			break
		}
		sb.WriteByte(byte(c))
	}
	return sb.String()
}

func linuxUpdates(ctx context.Context) ([]protocol.SoftwareUpdate, error) {
	if _, err := LookPath("apt"); err == nil {
		out, err := Run(ctx, "", "apt", "list", "--upgradable")
		if err != nil {
			return nil, err
		}
		return ParseAptUpgradable(out), nil
	}
	if _, err := LookPath("dnf"); err == nil {
		out, err := Run(ctx, "", "dnf", "check-update", "-q")
		var ee *ExitError
		if err != nil && !(errors.As(err, &ee) && ee.Code == 100) { // 100 = updates available
			return nil, err
		}
		return ParseDnfCheckUpdate(out), nil
	}
	if _, err := LookPath("apk"); err == nil {
		out, err := Run(ctx, "", "apk", "list", "-u")
		if err != nil {
			return nil, err
		}
		return ParseApkUpgradable(out), nil
	}
	if _, err := LookPath("pacman"); err == nil {
		out, err := Run(ctx, "", "pacman", "-Qu")
		var ee *ExitError
		if err != nil && !(errors.As(err, &ee) && ee.Code == 1 && len(out) == 0) { // 1 = nothing to upgrade
			return nil, err
		}
		return ParsePacmanQu(out), nil
	}
	if _, err := LookPath("zypper"); err == nil {
		out, err := Run(ctx, "", "zypper", "--non-interactive", "--quiet", "list-updates")
		if err != nil {
			return nil, err
		}
		return ParseZypperListUpdates(out), nil
	}
	return nil, errors.New("no supported package manager (apt, dnf, apk, pacman, zypper)")
}

func collectSystemLinux(ctx context.Context, inv *protocol.Inventory) error {
	info, _ := linux{}.Info(ctx)
	inv.OS, inv.OSVersion, inv.OSBuild = info.OS, info.OSVersion, info.OSBuild
	inv.Hostname, inv.LocalHostName, inv.HardwareUUID, inv.Serial = info.Hostname, info.Hostname, info.HardwareUUID, info.Serial
	if !info.BootTime.IsZero() {
		bt := info.BootTime
		inv.BootTime = &bt
		inv.UptimeSec = int64(time.Since(bt).Seconds())
	}
	inv.ModelIdentifier = readTrim("/sys/class/dmi/id/product_name")
	if inv.ModelIdentifier == "" {
		inv.ModelIdentifier = readTrim("/proc/device-tree/model") // Raspberry Pi and other ARM boards
	}
	for _, line := range strings.Split(readTrim("/proc/cpuinfo"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && (strings.TrimSpace(k) == "model name" || strings.TrimSpace(k) == "Model") {
			inv.Chip = strings.TrimSpace(v)
			break
		}
	}
	if inv.Chip == "" {
		inv.Chip = runtime.GOARCH
	}
	inv.MemoryBytes = ParseMeminfo([]byte(readTrim("/proc/meminfo")))["MemTotal"]
	inv.CPUCores = runtime.NumCPU()
	return nil
}

var realFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "vfat": true, "exfat": true, "ntfs": true, "f2fs": true}

func collectDisksLinux(ctx context.Context, inv *protocol.Inventory) error {
	seen := map[string]bool{}
	for _, line := range strings.Split(readTrim("/proc/mounts"), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || !realFS[f[2]] || seen[f[0]] || strings.HasPrefix(f[1], "/boot") || strings.HasPrefix(f[1], "/snap") {
			continue
		}
		seen[f[0]] = true
		var st syscall.Statfs_t
		if syscall.Statfs(f[1], &st) != nil {
			continue
		}
		inv.Disks = append(inv.Disks, protocol.Disk{Mount: f[1], TotalBytes: int64(st.Blocks) * int64(st.Bsize), FreeBytes: int64(st.Bavail) * int64(st.Bsize)})
	}
	return nil
}

func statfsSize(path string) (int64, int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	return int64(st.Blocks) * int64(st.Bsize), int64(st.Bavail) * int64(st.Bsize), nil
}

func isTailscaleIface(name string, v4 []net.IP) bool {
	return name == "tailscale0" || hasCGNAT(v4) && strings.HasPrefix(name, "tailscale")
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
