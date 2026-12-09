package platform

import "testing"

func TestParseSoftwareUpdate(t *testing.T) {
	out := []byte(`Software Update Tool

Finding available software
Software Update found the following new or updated software:
* Label: macOS Tahoe 26.1.1-25B90
	Title: macOS Tahoe 26.1.1, Version: 26.1.1, Size: 1234567KiB, Recommended: YES, Action: restart,
* Label: Safari26.2-26.2
	Title: Safari, Version: 26.2, Size: 123456K, Recommended: YES,
* Label: Command Line Tools for Xcode, 16.4-16.4
	Title: Command Line Tools for Xcode, 16.4, Version: 16.4, Size: 900000K, Recommended: NO,
`)
	ups := ParseSoftwareUpdate(out)
	if len(ups) != 3 {
		t.Fatalf("got %d updates: %+v", len(ups), ups)
	}
	if ups[0].Label != "macOS Tahoe 26.1.1-25B90" || ups[0].Title != "macOS Tahoe 26.1.1" || *ups[0].Version != "26.1.1" || !ups[0].RestartRequired || !ups[0].Recommended {
		t.Fatalf("update 0: %+v", ups[0])
	}
	if ups[1].RestartRequired {
		t.Fatalf("safari should not need restart")
	}
	if ups[2].Title != "Command Line Tools for Xcode, 16.4" || ups[2].Recommended {
		t.Fatalf("comma title: %+v", ups[2])
	}
	if len(ParseSoftwareUpdate([]byte("Software Update Tool\n\nFinding available software\nNo new software available.\n"))) != 0 {
		t.Fatal("expected none")
	}
}

func TestParseLaunchctlDisabled(t *testing.T) {
	out := []byte(`disabled services = {
		"com.apple.screensharing" => enabled
		"com.openssh.sshd" => disabled
		"com.example.old" => false
	}`)
	m := ParseLaunchctlDisabled(out)
	if !m["com.apple.screensharing"] || m["com.openssh.sshd"] || !m["com.example.old"] {
		t.Fatalf("%v", m)
	}
}

func TestParseLimactlList(t *testing.T) {
	out := []byte(`{"name":"default","status":"Running","cpus":4,"memory":4294967296,"disk":107374182400,"arch":"aarch64","dir":"/x"}
{"name":"k3s","status":"Stopped","cpus":2,"memory":2147483648,"disk":107374182400,"arch":"aarch64"}
`)
	vms := ParseLimactlList(out)
	if len(vms) != 2 || vms[0].Name != "default" || vms[0].CPUs != 4 || vms[1].Status != "Stopped" {
		t.Fatalf("%+v", vms)
	}
	if len(ParseLimactlList(nil)) != 0 {
		t.Fatal("empty")
	}
}

func TestParseBrewOutdated(t *testing.T) {
	n, err := ParseBrewOutdated([]byte(`{"formulae":[{"name":"go"},{"name":"git"}],"casks":[{"name":"firefox"}]}`))
	if err != nil || n != 3 {
		t.Fatalf("%d %v", n, err)
	}
}

func TestParseApt(t *testing.T) {
	out := []byte(`Listing...
openssl/noble-updates 3.0.13-0ubuntu3.5 arm64 [upgradable from: 3.0.13-0ubuntu3.4]
linux-image-generic/noble-updates 6.8.0.50.50 arm64 [upgradable from: 6.8.0.49.49]
`)
	ups := ParseAptUpgradable(out)
	if len(ups) != 2 || ups[0].Label != "openssl" || *ups[0].Version != "3.0.13-0ubuntu3.5" || ups[0].RestartRequired || !ups[1].RestartRequired {
		t.Fatalf("%+v", ups)
	}
}

func TestParseDnf(t *testing.T) {
	out := []byte(`
kernel.aarch64                     6.11.4-301.fc41                    updates
vim-minimal.aarch64                2:9.1.785-1.fc41                   updates
Obsoleting Packages
`)
	ups := ParseDnfCheckUpdate(out)
	if len(ups) != 2 || ups[0].Label != "kernel" || !ups[0].RestartRequired || ups[1].Label != "vim-minimal" {
		t.Fatalf("%+v", ups)
	}
}

func TestParseOSReleaseMeminfoPSI(t *testing.T) {
	osr := ParseOSRelease([]byte("NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\n"))
	if osr["ID"] != "ubuntu" || osr["VERSION_ID"] != "24.04" {
		t.Fatalf("%v", osr)
	}
	mi := ParseMeminfo([]byte("MemTotal:        1000 kB\nMemAvailable:      40 kB\n"))
	if mi["MemTotal"] != 1024000 || MemoryPressureFromMeminfo(mi) != "critical" {
		t.Fatalf("%v", mi)
	}
	v, ok := ParsePSISomeAvg10([]byte("some avg10=12.50 avg60=1.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"))
	if !ok || v != 12.5 || memoryPressureFromPSI(v) != "warn" {
		t.Fatalf("%v %v", v, ok)
	}
}

func TestParseApkPacmanZypper(t *testing.T) {
	apk := ParseApkUpgradable([]byte(`musl-1.2.5-r9 aarch64 {musl} (MIT) [upgradable from: musl-1.2.5-r8]
ca-certificates-bundle-20241121-r1 aarch64 {ca-certificates} (MPL-2.0 AND MIT) [upgradable from: ca-certificates-bundle-20240705-r0]
`))
	if len(apk) != 2 || apk[0].Label != "musl" || *apk[0].Version != "1.2.5-r9" || !apk[0].RestartRequired || apk[1].Label != "ca-certificates-bundle" {
		t.Fatalf("apk %+v", apk)
	}
	pac := ParsePacmanQu([]byte("linux 6.12.1.arch1-1 -> 6.12.2.arch1-1\nvim 9.1.0-1 -> 9.1.1-1\n"))
	if len(pac) != 2 || pac[0].Label != "linux" || !pac[0].RestartRequired || *pac[1].Version != "9.1.1-1" {
		t.Fatalf("pacman %+v", pac)
	}
	zy := ParseZypperListUpdates([]byte(`S | Repository | Name | Current Version | Available Version | Arch
--+------------+------+-----------------+-------------------+-------
v | repo-update | openssl-3 | 3.1.4-1.1 | 3.1.4-1.2 | aarch64
v | repo-update | kernel-default | 6.4.0-1 | 6.4.0-2 | aarch64
`))
	if len(zy) != 2 || zy[0].Label != "openssl-3" || *zy[0].Version != "3.1.4-1.2" || !zy[1].RestartRequired {
		t.Fatalf("zypper %+v", zy)
	}
}
