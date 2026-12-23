package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// KindUpdateAgent replaces the agent with a release artifact the admin signed:
// args are UpdateAgentArgs (updateAgentArgs.schema.json).
const KindUpdateAgent = "updateAgent"

// ReleaseDownloadPrefix is the only place an agent downloads updates from.
const ReleaseDownloadPrefix = "https://github.com/yotelohago/paddock/releases/download/"

// updateDownloadPrefix is ReleaseDownloadPrefix, except in lab builds made
// with -tags updatetest (update_testhook.go), which may point at a test server.
var updateDownloadPrefix = ReleaseDownloadPrefix

// UpdateDownloadPrefix is where updateAgent URLs must point: the project's
// GitHub releases in every release build.
func UpdateDownloadPrefix() string { return updateDownloadPrefix }

// UpdateAgentArgs: the exact release artifact, pinned by its SHA-256. The
// admin signs all four values; the agent checks every one of them.
type UpdateAgentArgs struct {
	Version  string `json:"version"`  // release tag: v0.4.0, v0.4.0-beta.2
	URL      string `json:"url"`      // ReleaseDownloadPrefix + version + "/" + artifact
	SHA256   string `json:"sha256"`   // lowercase hex
	Artifact string `json:"artifact"` // paddock_0.4.0_arm64.deb, …
}

var (
	sha256Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	artifactRe = regexp.MustCompile(`^paddock_[0-9A-Za-z._-]+\.(tar\.gz|deb|rpm|apk|msi)$`)
)

// ParseUpdateAgentArgs decodes and checks updateAgent args against prefix
// (ReleaseDownloadPrefix outside tests): known fields only, a release
// version, a hash, an artifact for that version, and the URL built from them.
func ParseUpdateAgentArgs(raw json.RawMessage, prefix string) (UpdateAgentArgs, error) {
	var a UpdateAgentArgs
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, fmt.Errorf("args: %v", err)
	}
	return a, a.Validate(prefix)
}

// Validate checks the args (see ParseUpdateAgentArgs).
func (a UpdateAgentArgs) Validate(prefix string) error {
	v, err := ParseVersion(a.Version)
	if err != nil || !strings.HasPrefix(a.Version, "v") || v.Build != "" {
		return errors.New("args.version must be a release tag like v1.2.3 or v1.2.3-beta.1")
	}
	if !sha256Re.MatchString(a.SHA256) {
		return errors.New("args.sha256 must be 64 lowercase hex characters")
	}
	if !artifactRe.MatchString(a.Artifact) || !strings.HasPrefix(a.Artifact, "paddock_"+strings.TrimPrefix(a.Version, "v")+"_") {
		return fmt.Errorf("args.artifact must be a paddock_%s_… release file", strings.TrimPrefix(a.Version, "v"))
	}
	if prefix == "" || !strings.HasPrefix(prefix, "https://") || !strings.HasSuffix(prefix, "/") {
		return errors.New("no update download location configured")
	}
	if want := prefix + a.Version + "/" + a.Artifact; a.URL != want {
		return fmt.Errorf("args.url must be %s", want)
	}
	return nil
}

// ---- versions ----

// SemVer is a parsed semantic version (a leading "v" is allowed).
type SemVer struct {
	Major, Minor, Patch int
	Pre                 []string // pre-release identifiers ("beta", "1")
	Build               string   // build metadata (ignored when comparing)
}

var semverRe = regexp.MustCompile(`^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$`)

// ParseVersion parses "1.2.3", "v1.2.3-beta.1", "1.2.3-dev+abc".
func ParseVersion(s string) (SemVer, error) {
	m := semverRe.FindStringSubmatch(s)
	if m == nil {
		return SemVer{}, fmt.Errorf("%q is not a semantic version", s)
	}
	var v SemVer
	var err error
	for i, p := range []*int{&v.Major, &v.Minor, &v.Patch} {
		if *p, err = strconv.Atoi(m[i+1]); err != nil {
			return SemVer{}, fmt.Errorf("%q: %v", s, err)
		}
	}
	if m[4] != "" {
		v.Pre = strings.Split(m[4], ".")
	}
	v.Build = m[5]
	return v, nil
}

// Compare orders versions by semver precedence: -1, 0 or 1.
func (v SemVer) Compare(w SemVer) int {
	for _, d := range [][2]int{{v.Major, w.Major}, {v.Minor, w.Minor}, {v.Patch, w.Patch}} {
		if d[0] != d[1] {
			return sign(d[0] - d[1])
		}
	}
	switch {
	case len(v.Pre) == 0 && len(w.Pre) == 0:
		return 0
	case len(v.Pre) == 0:
		return 1 // a release is newer than its pre-releases
	case len(w.Pre) == 0:
		return -1
	}
	for i := 0; i < len(v.Pre) && i < len(w.Pre); i++ {
		a, b := v.Pre[i], w.Pre[i]
		na, ea := strconv.Atoi(a)
		nb, eb := strconv.Atoi(b)
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				return sign(na - nb)
			}
		case ea == nil:
			return -1 // numeric identifiers sort before alphanumeric ones
		case eb == nil:
			return 1
		case a != b:
			return strings.Compare(a, b)
		}
	}
	return sign(len(v.Pre) - len(w.Pre))
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// CompareVersions compares two version strings (see SemVer.Compare).
func CompareVersions(a, b string) (int, error) {
	va, err := ParseVersion(a)
	if err != nil {
		return 0, err
	}
	vb, err := ParseVersion(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}

// IsReleaseVersion: a version a release build carries ("0.4.0",
// "0.4.0-beta.1"), not a development one ("0.2.0-dev", snapshot
// "0.4.1-dev+abc123", the app's debug "app-0.4.0").
func IsReleaseVersion(s string) bool {
	v, err := ParseVersion(s)
	if err != nil || v.Build != "" {
		return false
	}
	for _, p := range v.Pre {
		if strings.EqualFold(p, "dev") || strings.EqualFold(p, "snapshot") {
			return false
		}
	}
	return true
}

// ---- how the agent is installed ----

// Install kinds (agentInstall.schema.json).
const (
	InstallMacOSService = "macosService"
	InstallDeb          = "deb"
	InstallRPM          = "rpm"
	InstallAPK          = "apk"
	InstallTarball      = "tarball"
	InstallMSI          = "msi"
	InstallPackageRepo  = "packageRepo"
	InstallContainer    = "container"
	InstallReadOnly     = "readonly"
	InstallDev          = "dev"
	InstallUnknown      = "unknown"
)

// AgentInstall says how the agent is installed and whether it can update
// itself (inventory and machine summary; absent for older agents).
type AgentInstall struct {
	Kind         string `json:"kind"`
	ArtifactArch string `json:"artifactArch,omitempty"` // universal | amd64 | arm64 | armv7
	// PackageManager: for packageRepo, what updates the agent (apt, dnf, yum, zypper, apk).
	PackageManager string   `json:"packageManager,omitempty"`
	Capabilities   []string `json:"capabilities"`
	Updatable      bool     `json:"updatable"`
	Reason         string   `json:"reason,omitempty"`
	// Container: runs inside a container. Updating works as for Kind, but
	// recreating the container from its image brings back the image's version.
	Container bool `json:"container,omitempty"`
}

// AgentArtifact is the release file an agent installed as kind on os/arch
// updates from, and the checksum file that lists it. ok is false when such an
// agent can't update from a release file.
func AgentArtifact(version, os, kind, arch string) (artifact, checksums string, ok bool) {
	v := strings.TrimPrefix(version, "v")
	switch {
	case kind == InstallMacOSService && os == OSMacOS:
		return "paddock_" + v + "_darwin_universal.tar.gz", "checksums.txt", true
	case (kind == InstallDeb || kind == InstallRPM || kind == InstallAPK) && os == OSLinux && linuxArch(arch):
		return "paddock_" + v + "_" + arch + "." + kind, "checksums.txt", true
	case kind == InstallTarball && os == OSLinux && linuxArch(arch):
		return "paddock_" + v + "_linux_" + arch + ".tar.gz", "checksums.txt", true
	case kind == InstallMSI && os == OSWindows && (arch == "amd64" || arch == "arm64"):
		return "paddock_" + v + "_windows_" + arch + ".msi", "checksums-msi.txt", true
	}
	return "", "", false
}

func linuxArch(a string) bool { return a == "amd64" || a == "arm64" || a == "armv7" }
