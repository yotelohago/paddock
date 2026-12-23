//go:build windows

package platform

import (
	"context"
	"fmt"
	"sync"
	"syscall"
	"unsafe"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

var (
	procPowerCreate = kernel32.NewProc("PowerCreateRequest")
	procPowerSet    = kernel32.NewProc("PowerSetRequest")
	procPowerClear  = kernel32.NewProc("PowerClearRequest")
)

// POWER_REQUEST_TYPE values.
const (
	powerRequestDisplayRequired = 0
	powerRequestSystemRequired  = 1
)

// REASON_CONTEXT with a simple string.
type reasonContext struct {
	Version uint32
	Flags   uint32
	Reason  *uint16
}

func NoSleepSupport() (ok bool, reason string, options []string) {
	return true, "", []string{protocol.NoSleepOptionDisplay}
}

// SleepSettings: not read on Windows (power plans need powercfg parsing per plan).
func SleepSettings(context.Context) (*int, string, bool) { return nil, "", false }

func SetLidAwake(context.Context, bool) error { return nil }

type windowsHold struct {
	once  sync.Once
	h     uintptr
	types []uintptr
}

func (w *windowsHold) Release() {
	w.once.Do(func() {
		for _, t := range w.types {
			procPowerClear.Call(w.h, t)
		}
		syscall.CloseHandle(syscall.Handle(w.h))
	})
}

// HoldAwake makes a power request ("Paddock No Sleep" in powercfg /requests):
// system required, and display required with display.
func HoldAwake(display, _ bool) (AwakeHold, error) {
	msg, _ := syscall.UTF16PtrFromString("Paddock No Sleep (set from Paddock)")
	rc := reasonContext{Version: 0, Flags: 1 /* POWER_REQUEST_CONTEXT_SIMPLE_STRING */, Reason: msg}
	h, _, err := procPowerCreate.Call(uintptr(unsafe.Pointer(&rc)))
	if h == 0 || h == uintptr(syscall.InvalidHandle) {
		return nil, fmt.Errorf("PowerCreateRequest: %v", err)
	}
	w := &windowsHold{h: h}
	set := func(t uintptr) error {
		if r, _, err := procPowerSet.Call(h, t); r == 0 {
			return err
		}
		w.types = append(w.types, t)
		return nil
	}
	if err := set(powerRequestSystemRequired); err != nil {
		w.Release()
		return nil, fmt.Errorf("PowerSetRequest(system): %v", err)
	}
	if display {
		if err := set(powerRequestDisplayRequired); err != nil {
			return w, fmt.Errorf("PowerSetRequest(display): %v", err)
		}
	}
	return w, nil
}

// InContainer: not detected on Windows.
func InContainer() bool { return false }
