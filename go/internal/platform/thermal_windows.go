//go:build windows

package platform

import "github.com/yotelohago/paddock/go/internal/protocol"

// ReadThermal: not on Windows. Its only built-in source (WMI
// MSAcpi_ThermalZoneTemperature) needs extra rights and is missing or
// static on most hardware, so the agent reports none rather than a guess.
func ReadThermal() *protocol.Thermal { return nil }
