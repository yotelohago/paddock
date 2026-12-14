package platform

import (
	"bufio"
	"bytes"
	"context"
	"sort"
	"strings"
	"time"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// Installed software (inventory): name, version and where it came from
// (deb, rpm, apk, app, brew, cask, windows). Names and versions only.

const maxSoftware = 10000

func softwareCollector(fn func(ctx context.Context) ([]protocol.Software, error)) Collector {
	return collector{"software", 2 * time.Minute, func(ctx context.Context, inv *protocol.Inventory) error {
		list, err := fn(ctx)
		if len(list) > 0 {
			sort.Slice(list, func(i, j int) bool {
				if a, b := strings.ToLower(list[i].Name), strings.ToLower(list[j].Name); a != b {
					return a < b
				}
				return list[i].Source < list[j].Source
			})
			if len(list) > maxSoftware {
				list = list[:maxSoftware]
			}
			inv.Software = list
		}
		return err
	}}
}

// ParseTabbed parses "name\tversion\tarch" lines (dpkg-query, rpm --qf).
func ParseTabbed(out []byte, source string) []protocol.Software {
	var list []protocol.Software
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 2 || f[0] == "" || (len(f) > 3 && f[3] != "" && !strings.HasPrefix(f[3], "install ok installed")) {
			continue
		}
		s := protocol.Software{Name: f[0], Version: f[1], Source: source}
		if len(f) > 2 && f[2] != "" && f[2] != "(none)" {
			s.Arch = f[2]
		}
		list = append(list, s)
	}
	return list
}

// ParseApkInstalled parses `apk list --installed`:
// "busybox-1.36.1-r29 aarch64 {busybox} (GPL-2.0-only) [installed]".
func ParseApkInstalled(out []byte) []protocol.Software {
	var list []protocol.Software
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || !strings.Contains(sc.Text(), "[installed") {
			continue
		}
		// name-version-rN: the version starts at the second-to-last dash.
		nv := f[0]
		i := strings.LastIndex(nv, "-")
		if i <= 0 {
			continue
		}
		j := strings.LastIndex(nv[:i], "-")
		if j <= 0 {
			continue
		}
		list = append(list, protocol.Software{Name: nv[:j], Version: nv[j+1:], Arch: f[1], Source: "apk"})
	}
	return list
}

// ParseBrewVersions parses `brew list --versions` ("name 1.2 1.3": the last
// version is the current one).
func ParseBrewVersions(out []byte, source string) []protocol.Software {
	var list []protocol.Software
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		list = append(list, protocol.Software{Name: f[0], Version: f[len(f)-1], Source: source})
	}
	return list
}
