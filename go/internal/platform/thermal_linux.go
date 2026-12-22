//go:build linux

package platform

import (
	"os"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// ReadThermal reads hwmon and the thermal zones under /sys/class; nil where
// none exist (most VMs and containers).
func ReadThermal() *protocol.Thermal { return ThermalFromSysfs(os.DirFS("/sys/class")) }
