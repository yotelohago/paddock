package platform

import (
	"context"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// windowsSoftware reads Programs and Features: the Uninstall keys (64- and
// 32-bit), skipping system components and updates.
func windowsSoftware(context.Context) ([]protocol.Software, error) {
	seen := map[string]bool{}
	var list []protocol.Software
	for _, path := range []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
	} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		for _, n := range names {
			sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			name, _, _ := sk.GetStringValue("DisplayName")
			ver, _, _ := sk.GetStringValue("DisplayVersion")
			pub, _, _ := sk.GetStringValue("Publisher")
			sys, _, _ := sk.GetIntegerValue("SystemComponent")
			parent, _, _ := sk.GetStringValue("ParentKeyName")
			sk.Close()
			name = strings.TrimSpace(name)
			if name == "" || sys == 1 || parent != "" || seen[name+"\x00"+ver] {
				continue
			}
			seen[name+"\x00"+ver] = true
			list = append(list, protocol.Software{Name: name, Version: ver, Publisher: pub, Source: "windows"})
		}
		k.Close()
	}
	return list, nil
}
