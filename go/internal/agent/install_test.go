package agent

import (
	"testing"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

func TestClassifyInstall(t *testing.T) {
	base := func(goos, goarch string) installFacts {
		return installFacts{GOOS: goos, GOARCH: goarch, Version: "0.4.0"}
	}
	with := func(f installFacts, mod func(*installFacts)) installFacts { mod(&f); return f }
	cases := []struct {
		name      string
		f         installFacts
		kind      string
		arch      string
		updatable bool
		pm        string
	}{
		{"macOS service", with(base("darwin", "arm64"), func(f *installFacts) { f.Exe = macOSServiceBin }), protocol.InstallMacOSService, "universal", true, ""},
		{"macOS elsewhere", with(base("darwin", "arm64"), func(f *installFacts) { f.Exe = "/Applications/Paddock.app/Contents/MacOS/paddock" }), protocol.InstallUnknown, "universal", false, ""},
		{"read-only", with(base("linux", "amd64"), func(f *installFacts) { f.ReadOnly = true; f.PackageOwner = "deb" }), protocol.InstallReadOnly, "amd64", false, ""},
		{"dev build", with(base("darwin", "arm64"), func(f *installFacts) { f.Version = "0.2.0-dev"; f.Exe = macOSServiceBin }), protocol.InstallDev, "universal", false, ""},
		{"app debug build", with(base("darwin", "arm64"), func(f *installFacts) { f.Version = "app-0.4.0"; f.Exe = macOSServiceBin }), protocol.InstallDev, "universal", false, ""},
		{"snapshot", with(base("linux", "amd64"), func(f *installFacts) { f.Version = "0.4.1-dev+abc1234" }), protocol.InstallDev, "amd64", false, ""},
		{"container", with(base("linux", "arm64"), func(f *installFacts) { f.Container = true; f.Exe = "/usr/bin/paddock" }), protocol.InstallContainer, "arm64", false, ""},
		{"deb", with(base("linux", "arm64"), func(f *installFacts) { f.Exe = linuxPackageBin; f.PackageOwner = "deb" }), protocol.InstallDeb, "arm64", true, ""},
		{"rpm", with(base("linux", "amd64"), func(f *installFacts) { f.Exe = linuxPackageBin; f.PackageOwner = "rpm" }), protocol.InstallRPM, "amd64", true, ""},
		{"apk armv7", with(base("linux", "arm"), func(f *installFacts) { f.Exe = linuxPackageBin; f.PackageOwner = "apk" }), protocol.InstallAPK, "armv7", true, ""},
		{"apt repo", with(base("linux", "amd64"), func(f *installFacts) { f.Exe = linuxPackageBin; f.PackageOwner = "deb"; f.RepoManager = "apt" }), protocol.InstallPackageRepo, "amd64", false, "apt"},
		{"dnf repo", with(base("linux", "amd64"), func(f *installFacts) { f.Exe = linuxPackageBin; f.PackageOwner = "rpm"; f.RepoManager = "dnf" }), protocol.InstallPackageRepo, "amd64", false, "dnf"},
		{"tarball", with(base("linux", "amd64"), func(f *installFacts) { f.Exe = "/usr/local/bin/paddock" }), protocol.InstallTarball, "amd64", true, ""},
		{"unowned /usr/bin", with(base("linux", "amd64"), func(f *installFacts) { f.Exe = linuxPackageBin }), protocol.InstallUnknown, "amd64", false, ""},
		{"no release for 386", with(base("linux", "386"), func(f *installFacts) { f.Exe = "/usr/local/bin/paddock" }), protocol.InstallTarball, "", false, ""},
		{"msi", with(base("windows", "amd64"), func(f *installFacts) { f.MSI = true }), protocol.InstallMSI, "amd64", true, ""},
		{"windows zip", base("windows", "arm64"), protocol.InstallUnknown, "arm64", false, ""},
	}
	for _, c := range cases {
		got := classifyInstall(c.f)
		if got.Kind != c.kind || got.ArtifactArch != c.arch || got.Updatable != c.updatable || got.PackageManager != c.pm {
			t.Errorf("%s: %+v", c.name, got)
		}
		if !got.Updatable && got.Reason == "" {
			t.Errorf("%s: no reason", c.name)
		}
		wantCaps := 3
		if c.f.ReadOnly {
			wantCaps = 0
		}
		if len(got.Capabilities) != wantCaps || (wantCaps == 3 && (got.Capabilities[0] != protocol.KindUpdateAgent ||
			got.Capabilities[1] != protocol.KindWakeOnLan || got.Capabilities[2] != protocol.KindNoSleep)) {
			t.Errorf("%s: capabilities %v", c.name, got.Capabilities)
		}
	}
}

func TestPackGUID(t *testing.T) {
	if got := packGUID("6c1f4a2e-6a4f-4c0b-9a8f-0f2d6d1c7a51"); got != "E2A4F1C6F4A6B0C4A9F8F0D2D6C1A715" {
		t.Fatal(got)
	}
	if got := packGUID("{12345678-ABCD-EF01-2345-6789ABCDEF01}"); got != "87654321DCBA10FE32547698BADCFE10" {
		t.Fatal(got)
	}
}
