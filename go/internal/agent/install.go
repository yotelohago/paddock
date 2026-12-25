package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// How this agent is installed decides whether and how updateAgent replaces
// it (reported in the inventory as agentInstall).

// installFacts are what classifyInstall decides from; gathered per OS.
type installFacts struct {
	GOOS, GOARCH string
	Version      string
	ReadOnly     bool
	Exe          string // the running binary, symlinks resolved
	// Container: inside Docker, Podman, LXC… It doesn't decide whether the
	// agent can update (how it was installed does); the app adds a note.
	Container bool
	// BinaryReadOnly: the binary's folder can't be written (a read-only
	// container, or a binary mounted from the host).
	BinaryReadOnly bool
	// Linux: the package manager that owns Exe (deb, rpm, apk), and the
	// one whose Paddock package repository is configured (apt, dnf, yum,
	// zypper), if any.
	PackageOwner string
	RepoManager  string
	// Windows: installed by the Paddock MSI.
	MSI bool
}

// macOSServiceBin is where `paddock agent service install` (install.sh, the
// app) puts the LaunchDaemon's binary.
const macOSServiceBin = "/Library/Application Support/Paddock/bin/paddock"

// linuxPackageBin is where the deb, rpm and apk packages put the binary.
const linuxPackageBin = "/usr/bin/paddock"

var (
	installOnce sync.Once
	installInfo protocol.AgentInstall
)

// agentInstall is computed once: it doesn't change while the agent runs.
func agentInstall() protocol.AgentInstall {
	installOnce.Do(func() {
		f := installFacts{GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Version: Version, ReadOnly: ReadOnly}
		if exe, err := os.Executable(); err == nil {
			if r, err := filepath.EvalSymlinks(exe); err == nil {
				exe = r
			}
			f.Exe = exe
		}
		if !f.ReadOnly && protocol.IsReleaseVersion(f.Version) {
			gatherInstallFacts(&f)
		}
		installInfo = classifyInstall(f)
	})
	return installInfo
}

// classifyInstall: read-only and development builds first, then containers,
// then the OS's install methods.
func classifyInstall(f installFacts) protocol.AgentInstall {
	in := protocol.AgentInstall{Kind: protocol.InstallUnknown, ArtifactArch: artifactArch(f.GOOS, f.GOARCH), Capabilities: []string{}}
	if !f.ReadOnly {
		in.Capabilities = append(in.Capabilities, protocol.KindUpdateAgent, protocol.KindWakeOnLan, protocol.KindNoSleep, protocol.KindPowerSettings)
	}
	// Every agent from this version on enforces roles (SPEC §34.2) and
	// per-feature access (SPEC §34.4).
	in.Capabilities = append(in.Capabilities, protocol.CapabilityRoles, protocol.CapabilityAccess)
	in.Container = f.Container
	no := func(kind, reason string) protocol.AgentInstall {
		in.Kind, in.Reason = kind, reason
		return in
	}
	switch {
	case f.ReadOnly:
		return no(protocol.InstallReadOnly, "read-only agent: it can't change the machine, so it can't update itself; reinstall it with the newer release")
	case !protocol.IsReleaseVersion(f.Version):
		return no(protocol.InstallDev, "development build ("+f.Version+"): update it from source")
	}
	switch f.GOOS {
	case "darwin":
		if f.Exe == macOSServiceBin {
			in.Kind = protocol.InstallMacOSService
		} else {
			return no(protocol.InstallUnknown, "not the LaunchDaemon install ("+macOSServiceBin+"): reinstall with install.sh to update remotely")
		}
	case "linux":
		switch {
		case f.PackageOwner != "" && f.RepoManager != "":
			in.PackageManager = f.RepoManager
			return no(protocol.InstallPackageRepo, "installed from the Paddock package repository: update it with "+f.RepoManager)
		case f.PackageOwner != "":
			in.Kind = f.PackageOwner
		case f.Exe != "" && f.Exe != linuxPackageBin:
			in.Kind = protocol.InstallTarball
		default:
			return no(protocol.InstallUnknown, linuxPackageBin+" belongs to no package: reinstall with install.sh to update remotely")
		}
	case "windows":
		if f.MSI {
			in.Kind = protocol.InstallMSI
		} else {
			return no(protocol.InstallUnknown, "not installed with the MSI: reinstall with the MSI to update remotely")
		}
	default:
		return no(protocol.InstallUnknown, "no update method on "+f.GOOS)
	}
	if _, _, ok := protocol.AgentArtifact("v0.0.0", osName(f.GOOS), in.Kind, in.ArtifactArch); !ok {
		return no(in.Kind, "no release file for this architecture ("+f.GOARCH+")")
	}
	if f.BinaryReadOnly {
		where := "here"
		if f.Container {
			where = "in this container (read-only, or mounted from the host): update the image or the host"
		}
		return no(in.Kind, "the agent's binary is on a read-only filesystem "+where)
	}
	in.Updatable = true
	return in
}

// artifactArch: the architecture in release file names.
func artifactArch(goos, goarch string) string {
	switch {
	case goos == "darwin":
		return "universal"
	case goarch == "amd64" || goarch == "arm64":
		return goarch
	case goarch == "arm":
		return "armv7" // releases build GOARM=7 only
	}
	return ""
}

func osName(goos string) string {
	switch goos {
	case "darwin":
		return protocol.OSMacOS
	case "windows":
		return protocol.OSWindows
	}
	return protocol.OSLinux
}

// ---- staging ----

// updateDir holds a downloaded update until it is installed (root-only, in
// the state directory).
func updateDir(p Paths) string { return filepath.Join(p.StateDir, "update") }

// cleanupUpdates removes what an earlier update left (the package once
// installed, a half-written binary); installer logs stay for diagnosis.
func cleanupUpdates(p Paths) {
	dir := updateDir(p)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".log") {
			os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
	if exe, err := os.Executable(); err == nil {
		os.Remove(filepath.Join(filepath.Dir(exe), newBinaryName))
	}
}

// newBinaryName: the replacement binary, next to the running one until it's
// renamed over it.
const newBinaryName = ".paddock.new"

// packGUID turns a GUID into Windows Installer's packed form (the registry
// key name under Installer\UpgradeCodes): the first three groups reversed,
// the remaining bytes with their two hex digits swapped.
func packGUID(guid string) string {
	g := strings.ToUpper(strings.Trim(strings.ReplaceAll(guid, "-", ""), "{}"))
	if len(g) != 32 {
		return ""
	}
	rev := func(s string) string {
		b := []byte(s)
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		return string(b)
	}
	out := rev(g[0:8]) + rev(g[8:12]) + rev(g[12:16])
	for i := 16; i < 32; i += 2 {
		out += string(g[i+1]) + string(g[i])
	}
	return out
}
