//go:build !darwin && !linux && !windows

package discovery

// LANName: no mDNS name known on this OS.
func LANName() string { return "" }
