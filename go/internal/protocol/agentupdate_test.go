package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

const testHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func goodArgs() UpdateAgentArgs {
	return UpdateAgentArgs{Version: "v0.4.0", Artifact: "paddock_0.4.0_arm64.deb", SHA256: testHash,
		URL: ReleaseDownloadPrefix + "v0.4.0/paddock_0.4.0_arm64.deb"}
}

func TestUpdateAgentArgsValidate(t *testing.T) {
	if err := goodArgs().Validate(ReleaseDownloadPrefix); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*UpdateAgentArgs){
		"other host": func(a *UpdateAgentArgs) {
			a.URL = "https://example.com/yotelohago/paddock/releases/download/v0.4.0/paddock_0.4.0_arm64.deb"
		},
		"lookalike host": func(a *UpdateAgentArgs) {
			a.URL = "https://github.com.example.com/yotelohago/paddock/releases/download/v0.4.0/paddock_0.4.0_arm64.deb"
		},
		"userinfo": func(a *UpdateAgentArgs) {
			a.URL = "https://github.com@example.com/yotelohago/paddock/releases/download/v0.4.0/paddock_0.4.0_arm64.deb"
		},
		"http":                  func(a *UpdateAgentArgs) { a.URL = strings.Replace(a.URL, "https:", "http:", 1) },
		"other repo":            func(a *UpdateAgentArgs) { a.URL = strings.Replace(a.URL, "yotelohago/paddock", "someone/paddock", 1) },
		"path traversal":        func(a *UpdateAgentArgs) { a.URL = ReleaseDownloadPrefix + "v0.4.0/../v0.3.0/paddock_0.4.0_arm64.deb" },
		"query":                 func(a *UpdateAgentArgs) { a.URL += "?x=1" },
		"url for other version": func(a *UpdateAgentArgs) { a.URL = ReleaseDownloadPrefix + "v0.3.0/paddock_0.4.0_arm64.deb" },
		"artifact mismatch":     func(a *UpdateAgentArgs) { a.Artifact = "paddock_0.4.0_amd64.deb" },
		"artifact other version": func(a *UpdateAgentArgs) {
			a.Artifact = "paddock_0.3.0_arm64.deb"
			a.URL = ReleaseDownloadPrefix + "v0.4.0/paddock_0.3.0_arm64.deb"
		},
		"read-only artifact": func(a *UpdateAgentArgs) {
			a.Artifact = "paddock-readonly_0.4.0_arm64.deb"
			a.URL = ReleaseDownloadPrefix + "v0.4.0/paddock-readonly_0.4.0_arm64.deb"
		},
		"sbom":           func(a *UpdateAgentArgs) { a.Artifact += ".sbom.json"; a.URL += ".sbom.json" },
		"short hash":     func(a *UpdateAgentArgs) { a.SHA256 = a.SHA256[:63] },
		"uppercase hash": func(a *UpdateAgentArgs) { a.SHA256 = strings.ToUpper(a.SHA256) },
		"no v":           func(a *UpdateAgentArgs) { a.Version = "0.4.0" },
		"build metadata": func(a *UpdateAgentArgs) { a.Version = "v0.4.0+abc" },
		"not semver":     func(a *UpdateAgentArgs) { a.Version = "latest" },
	}
	for name, mod := range cases {
		a := goodArgs()
		mod(&a)
		if err := a.Validate(ReleaseDownloadPrefix); err == nil {
			t.Errorf("%s: accepted %+v", name, a)
		}
	}
	if err := goodArgs().Validate(""); err == nil {
		t.Error("empty prefix accepted")
	}
}

func TestParseUpdateAgentArgsUnknownField(t *testing.T) {
	b, _ := json.Marshal(goodArgs())
	if _, err := ParseUpdateAgentArgs(b, ReleaseDownloadPrefix); err != nil {
		t.Fatal(err)
	}
	extra := strings.Replace(string(b), "{", `{"force":true,`, 1)
	if _, err := ParseUpdateAgentArgs(json.RawMessage(extra), ReleaseDownloadPrefix); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestCompareVersions(t *testing.T) {
	// Each is older than the next (semver.org §11 plus ours).
	order := []string{"0.3.0", "0.4.0-alpha", "0.4.0-alpha.1", "0.4.0-alpha.beta", "0.4.0-beta", "0.4.0-beta.2",
		"0.4.0-beta.11", "0.4.0-rc.1", "v0.4.0", "0.4.1", "0.10.0", "1.0.0"}
	for i := 0; i+1 < len(order); i++ {
		if c, err := CompareVersions(order[i], order[i+1]); err != nil || c != -1 {
			t.Errorf("%s vs %s = %d %v", order[i], order[i+1], c, err)
		}
		if c, _ := CompareVersions(order[i+1], order[i]); c != 1 {
			t.Errorf("%s vs %s = %d", order[i+1], order[i], c)
		}
	}
	if c, _ := CompareVersions("v1.2.3", "1.2.3+build"); c != 0 {
		t.Errorf("build metadata must not count: %d", c)
	}
	if _, err := CompareVersions("app-0.4.0", "0.4.0"); err == nil {
		t.Error("app-0.4.0 parsed")
	}
}

func TestIsReleaseVersion(t *testing.T) {
	for v, want := range map[string]bool{"0.4.0": true, "0.4.0-beta.1": true, "1.0.0-rc.2": true,
		"0.2.0-dev": false, "0.4.1-dev+abc1234": false, "app-0.4.0": false, "": false, "0.4.0+x": false} {
		if got := IsReleaseVersion(v); got != want {
			t.Errorf("IsReleaseVersion(%q) = %v", v, got)
		}
	}
}

func TestAgentArtifact(t *testing.T) {
	cases := []struct{ os, kind, arch, want, sums string }{
		{OSMacOS, InstallMacOSService, "universal", "paddock_0.4.0_darwin_universal.tar.gz", "checksums.txt"},
		{OSLinux, InstallDeb, "arm64", "paddock_0.4.0_arm64.deb", "checksums.txt"},
		{OSLinux, InstallRPM, "amd64", "paddock_0.4.0_amd64.rpm", "checksums.txt"},
		{OSLinux, InstallAPK, "armv7", "paddock_0.4.0_armv7.apk", "checksums.txt"},
		{OSLinux, InstallTarball, "amd64", "paddock_0.4.0_linux_amd64.tar.gz", "checksums.txt"},
		{OSWindows, InstallMSI, "arm64", "paddock_0.4.0_windows_arm64.msi", "checksums-msi.txt"},
	}
	for _, c := range cases {
		got, sums, ok := AgentArtifact("v0.4.0", c.os, c.kind, c.arch)
		if !ok || got != c.want || sums != c.sums {
			t.Errorf("%s/%s/%s = %s %s %v", c.os, c.kind, c.arch, got, sums, ok)
		}
		// The artifact must pass the args check for that version.
		a := UpdateAgentArgs{Version: "v0.4.0", Artifact: got, SHA256: testHash, URL: ReleaseDownloadPrefix + "v0.4.0/" + got}
		if err := a.Validate(ReleaseDownloadPrefix); err != nil {
			t.Errorf("%s: %v", got, err)
		}
	}
	for _, k := range []string{InstallPackageRepo, InstallContainer, InstallReadOnly, InstallDev, InstallUnknown} {
		if _, _, ok := AgentArtifact("v0.4.0", OSLinux, k, "amd64"); ok {
			t.Errorf("%s has an artifact", k)
		}
	}
}
