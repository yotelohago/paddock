//go:build darwin

package platform

/*
#include <stdlib.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/pwr_mgt/IOPMLib.h>

static int paddock_assert(int display, const char *reason, IOPMAssertionID *id) {
	CFStringRef r = CFStringCreateWithCString(kCFAllocatorDefault, reason, kCFStringEncodingUTF8);
	CFStringRef type = display ? kIOPMAssertPreventUserIdleDisplaySleep : kIOPMAssertPreventUserIdleSystemSleep;
	IOReturn rc = IOPMAssertionCreateWithName(type, kIOPMAssertionLevelOn, r, id);
	CFRelease(r);
	return rc == kIOReturnSuccess ? 0 : (int)rc;
}

static void paddock_release(IOPMAssertionID id) { IOPMAssertionRelease(id); }
*/
import "C"

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/yotelohago/paddock/go/internal/protocol"
)

// NoSleepSupport: what No Sleep can do here (lid: macOS's disablesleep).
func NoSleepSupport() (ok bool, reason string, options []string) {
	return true, "", []string{protocol.NoSleepOptionDisplay, protocol.NoSleepOptionLid}
}

// SleepSettings reports the idle-sleep timer and whether sleep is disabled outright.
func SleepSettings(ctx context.Context) (sleepAfterMin *int, idleAction string, lidAwake bool) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := Run(ctx, "", "pmset", "-g")
	if err != nil {
		return nil, "", false
	}
	m, disabled := ParsePmsetSleep(string(out))
	return m, "", disabled
}

// SetLidAwake turns pmset disablesleep on or off (root; a system setting
// that persists, so the agent records and restores it).
func SetLidAwake(ctx context.Context, on bool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	v := "0"
	if on {
		v = "1"
	}
	if _, err := Run(ctx, "", "pmset", "-a", "disablesleep", v); err != nil {
		return fmt.Errorf("pmset disablesleep %s: %v", v, err)
	}
	return nil
}

type darwinHold struct {
	once sync.Once
	ids  []C.IOPMAssertionID
}

func (h *darwinHold) Release() {
	h.once.Do(func() {
		for _, id := range h.ids {
			C.paddock_release(id)
		}
	})
}

// HoldAwake takes IOKit power assertions: no idle system sleep, and no idle
// display sleep with display (what caffeinate -i / -d do). The lid is
// SetLidAwake's job.
func HoldAwake(display, _ bool) (AwakeHold, error) {
	h := &darwinHold{}
	take := func(disp int, what string) error {
		var id C.IOPMAssertionID
		reason := C.CString("Paddock No Sleep (" + what + ")")
		defer C.free(unsafe.Pointer(reason))
		if rc := C.paddock_assert(C.int(disp), reason, &id); rc != 0 {
			return fmt.Errorf("IOPMAssertionCreateWithName(%s): 0x%x", what, uint32(rc))
		}
		h.ids = append(h.ids, id)
		return nil
	}
	if err := take(0, "system"); err != nil {
		return nil, err
	}
	var errs []string
	if display {
		if err := take(1, "display"); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return h, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return h, nil
}

// InContainer: never on macOS.
func InContainer() bool { return false }
