package platform

import (
	"bufio"
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// ParseSoftwareUpdate parses `softwareupdate --list --all` output.
func ParseSoftwareUpdate(out []byte) []protocol.SoftwareUpdate {
	var ups []protocol.SoftwareUpdate
	sc := bufio.NewScanner(bytes.NewReader(out))
	var cur *protocol.SoftwareUpdate
	for sc.Scan() {
		line := sc.Text()
		if label, ok := strings.CutPrefix(strings.TrimSpace(line), "* Label: "); ok {
			ups = append(ups, protocol.SoftwareUpdate{Label: strings.TrimSpace(label)})
			cur = &ups[len(ups)-1]
			continue
		}
		if cur == nil || !strings.HasPrefix(strings.TrimSpace(line), "Title: ") {
			continue
		}
		for k, v := range splitKV(strings.TrimSpace(line)) {
			switch k {
			case "Title":
				cur.Title = v
			case "Version":
				vv := v
				cur.Version = &vv
			case "Recommended":
				cur.Recommended = strings.EqualFold(v, "YES")
			case "Action":
				cur.RestartRequired = strings.Contains(strings.ToLower(v), "restart")
			}
		}
		cur = nil
	}
	return ups
}

var kvKey = regexp.MustCompile(`(?:^|, )([A-Z][A-Za-z ]*): `)

// splitKV splits "Title: A, B, Version: 1, Size: 2K," into keys and values,
// tolerating commas inside values (only ", Key: " starts a new pair).
func splitKV(s string) map[string]string {
	out := map[string]string{}
	idx := kvKey.FindAllStringSubmatchIndex(s, -1)
	for i, m := range idx {
		key := s[m[2]:m[3]]
		end := len(s)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		out[key] = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s[m[1]:end]), ","))
	}
	return out
}

// ParseLaunchctlDisabled returns service -> enabled from `launchctl print-disabled system`.
func ParseLaunchctlDisabled(out []byte) map[string]bool {
	res := map[string]bool{}
	re := regexp.MustCompile(`"([^"]+)"\s*=>\s*(\w+)`)
	for _, m := range re.FindAllSubmatch(out, -1) {
		v := strings.ToLower(string(m[2]))
		// Older macOS prints true/false meaning "disabled".
		res[string(m[1])] = v == "enabled" || v == "false"
	}
	return res
}

// ParseLimactlList parses `limactl list --json` (one JSON object per line).
func ParseLimactlList(out []byte) []protocol.LimaVM {
	vms := []protocol.LimaVM{}
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var v struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			CPUs   int    `json:"cpus"`
			Memory int64  `json:"memory"`
			Disk   int64  `json:"disk"`
			Arch   string `json:"arch"`
		}
		if err := dec.Decode(&v); err != nil {
			break
		}
		if v.Name != "" {
			vms = append(vms, protocol.LimaVM{Name: v.Name, Status: v.Status, CPUs: v.CPUs, Memory: v.Memory, Disk: v.Disk, Arch: v.Arch})
		}
	}
	return vms
}

// ParseBrewOutdated counts entries in `brew outdated --json=v2`.
func ParseBrewOutdated(out []byte) (int, error) {
	var v struct {
		Formulae []json.RawMessage `json:"formulae"`
		Casks    []json.RawMessage `json:"casks"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return 0, err
	}
	return len(v.Formulae) + len(v.Casks), nil
}

// ParseAptUpgradable parses `apt list --upgradable`.
// Line: "openssl/noble-updates 3.0.13-0ubuntu3.5 arm64 [upgradable from: 3.0.13-0ubuntu3.4]"
func ParseAptUpgradable(out []byte) []protocol.SoftwareUpdate {
	var ups []protocol.SoftwareUpdate
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || !strings.Contains(f[0], "/") {
			continue // "Listing..." and warnings
		}
		name := f[0][:strings.Index(f[0], "/")]
		ver := f[1]
		ups = append(ups, protocol.SoftwareUpdate{Label: name, Title: name, Version: &ver, Recommended: true,
			RestartRequired: strings.HasPrefix(name, "linux-image") || name == "systemd" || strings.HasPrefix(name, "libc6")})
	}
	return ups
}

// ParseDnfCheckUpdate parses `dnf check-update -q` (exit 100 when updates exist).
// Line: "kernel.aarch64    6.11.4-301.fc41    updates"
func ParseDnfCheckUpdate(out []byte) []protocol.SoftwareUpdate {
	var ups []protocol.SoftwareUpdate
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 || !strings.Contains(f[0], ".") || strings.HasPrefix(f[0], "Obsoleting") {
			continue
		}
		name := f[0][:strings.LastIndex(f[0], ".")]
		ver := f[1]
		ups = append(ups, protocol.SoftwareUpdate{Label: name, Title: name, Version: &ver, Recommended: true,
			RestartRequired: strings.HasPrefix(name, "kernel") || name == "systemd" || name == "glibc"})
	}
	return ups
}

// ParseOSRelease parses /etc/os-release.
func ParseOSRelease(out []byte) map[string]string {
	res := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		if uq, err := strconv.Unquote(v); err == nil {
			v = uq
		} else {
			v = strings.Trim(v, `"'`)
		}
		res[k] = v
	}
	return res
}

// ParseMeminfo returns /proc/meminfo values in bytes.
func ParseMeminfo(out []byte) map[string]int64 {
	res := map[string]int64{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		n, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil {
			continue
		}
		if len(f) > 1 && f[1] == "kB" {
			n *= 1024
		}
		res[k] = n
	}
	return res
}

// ParsePSISomeAvg10 extracts "some avg10=" from /proc/pressure/memory.
func ParsePSISomeAvg10(out []byte) (float64, bool) {
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "some ") {
			continue
		}
		for _, f := range strings.Fields(line) {
			if v, ok := strings.CutPrefix(f, "avg10="); ok {
				n, err := strconv.ParseFloat(v, 64)
				return n, err == nil
			}
		}
	}
	return 0, false
}

// MemoryPressureFromMeminfo is the fallback when PSI is unavailable.
func MemoryPressureFromMeminfo(m map[string]int64) string {
	total, avail := m["MemTotal"], m["MemAvailable"]
	if total <= 0 {
		return "normal"
	}
	switch r := float64(avail) / float64(total); {
	case r < 0.05:
		return "critical"
	case r < 0.15:
		return "warn"
	}
	return "normal"
}

var apkPkg = regexp.MustCompile(`^(.+)-([^-]+-r\d+)$`)

// ParseApkUpgradable parses `apk list -u` (Alpine).
// Line: "musl-1.2.5-r9 aarch64 {musl} (MIT) [upgradable from: musl-1.2.5-r8]"
func ParseApkUpgradable(out []byte) []protocol.SoftwareUpdate {
	var ups []protocol.SoftwareUpdate
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || !strings.Contains(sc.Text(), "upgradable from") {
			continue
		}
		m := apkPkg.FindStringSubmatch(f[0])
		if m == nil {
			continue
		}
		name, ver := m[1], m[2]
		ups = append(ups, protocol.SoftwareUpdate{Label: name, Title: name, Version: &ver, Recommended: true,
			RestartRequired: strings.HasPrefix(name, "linux-") || name == "musl"})
	}
	return ups
}

// ParsePacmanQu parses `pacman -Qu` (Arch). Line: "linux 6.12.1.arch1-1 -> 6.12.2.arch1-1"
func ParsePacmanQu(out []byte) []protocol.SoftwareUpdate {
	var ups []protocol.SoftwareUpdate
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[2] != "->" {
			continue
		}
		ver := f[3]
		ups = append(ups, protocol.SoftwareUpdate{Label: f[0], Title: f[0], Version: &ver, Recommended: true,
			RestartRequired: strings.HasPrefix(f[0], "linux") || f[0] == "systemd" || f[0] == "glibc"})
	}
	return ups
}

// ParseZypperListUpdates parses `zypper --non-interactive --quiet list-updates` (openSUSE).
// Line: "v | repo-update | openssl-3 | 3.1.4-1.1 | 3.1.4-1.2 | aarch64"
func ParseZypperListUpdates(out []byte) []protocol.SoftwareUpdate {
	var ups []protocol.SoftwareUpdate
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		cols := strings.Split(sc.Text(), "|")
		if len(cols) < 5 || strings.TrimSpace(cols[0]) != "v" {
			continue
		}
		name, ver := strings.TrimSpace(cols[2]), strings.TrimSpace(cols[4])
		ups = append(ups, protocol.SoftwareUpdate{Label: name, Title: name, Version: &ver, Recommended: true,
			RestartRequired: strings.HasPrefix(name, "kernel") || name == "systemd" || name == "glibc"})
	}
	return ups
}

// ParseWindowsUpdates reads the JSON printed by the Windows Update query
// script: an array (or, from older PowerShell, a single object) of
// {id, title, kb, reboot, recommended}.
func ParseWindowsUpdates(b []byte) ([]protocol.SoftwareUpdate, error) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return []protocol.SoftwareUpdate{}, nil
	}
	type wu struct {
		ID          string `json:"id"`
		Title       string `json:"title"`
		KB          string `json:"kb"`
		Reboot      bool   `json:"reboot"`
		Recommended bool   `json:"recommended"`
	}
	var list []wu
	if b[0] == '{' {
		var one wu
		if err := json.Unmarshal(b, &one); err != nil {
			return nil, err
		}
		list = []wu{one}
	} else if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	out := make([]protocol.SoftwareUpdate, 0, len(list))
	for _, u := range list {
		if u.ID == "" || u.Title == "" {
			continue
		}
		su := protocol.SoftwareUpdate{Label: u.ID, Title: u.Title, RestartRequired: u.Reboot, Recommended: u.Recommended}
		if u.KB != "" {
			kb := "KB" + strings.ReplaceAll(u.KB, ",", ", KB")
			su.Version = &kb
		}
		out = append(out, su)
	}
	return out, nil
}
