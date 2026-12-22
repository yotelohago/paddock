//go:build darwin

package platform

/*
#include "smc_darwin.h"
*/
import "C"

import (
	"sync"
	"unsafe"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// The SMC keys worth reading (temperatures and fans), found once by walking
// every key: Apple Silicon and Intel Macs name their sensors differently, and
// enumerating avoids hard-coding either list.
var smcKeys struct {
	once sync.Once
	mu   sync.Mutex
	keys []C.uint32_t
	ok   bool
}

const maxSMCKeys = 8192

func smcDiscover() {
	if C.paddock_smc_open() != 0 {
		return
	}
	n := uint32(C.paddock_smc_key_count())
	if n == 0 || n > maxSMCKeys {
		return
	}
	var buf [32]C.uint8_t
	for i := uint32(0); i < n; i++ {
		var key, typ C.uint32_t
		if C.paddock_smc_key_at(C.uint32_t(i), &key) != 0 {
			continue
		}
		k := fourCC(uint32(key))
		if !isSMCFanKey(k) && (len(k) != 4 || k[0] != 'T') {
			continue
		}
		if C.paddock_smc_read(key, &typ, &buf[0]) < 0 {
			continue
		}
		if isSMCFanKey(k) || isSMCTempKey(k, fourCC(uint32(typ))) {
			smcKeys.keys = append(smcKeys.keys, key)
		}
	}
	smcKeys.ok = len(smcKeys.keys) > 0
}

// ReadThermal reads the SMC's temperatures and fans; nil when there's no
// SMC (a VM) or nothing readable.
func ReadThermal() *protocol.Thermal {
	smcKeys.once.Do(smcDiscover)
	if !smcKeys.ok {
		return nil
	}
	smcKeys.mu.Lock()
	defer smcKeys.mu.Unlock()
	vals := make([]smcValue, 0, len(smcKeys.keys))
	var buf [32]C.uint8_t
	for _, key := range smcKeys.keys {
		var typ C.uint32_t
		n := C.paddock_smc_read(key, &typ, &buf[0])
		if n < 0 {
			continue
		}
		vals = append(vals, smcValue{Key: fourCC(uint32(key)), Type: fourCC(uint32(typ)),
			Bytes: C.GoBytes(unsafe.Pointer(&buf[0]), C.int(n))})
	}
	return ThermalFromSMC(vals)
}
