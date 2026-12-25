//go:build windows

package discovery

import "os"

// LANName is the name the hub's mDNS registration gives this PC
// ("<computer name>.local", as newDNSSDRegistration builds it).
func LANName() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	if n := mdnsHostName(h); n != "" {
		return n + ".local"
	}
	return ""
}
