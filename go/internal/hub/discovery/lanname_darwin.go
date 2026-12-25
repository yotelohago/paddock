//go:build darwin

package discovery

/*
#cgo LDFLAGS: -framework CoreFoundation -framework SystemConfiguration
#include <stdlib.h>
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>

// The Bonjour host name ("Alexs-Mac-mini"), what mDNSResponder answers for
// as <name>.local; NULL when unset.
static char *paddock_local_host_name(void) {
    CFStringRef name = SCDynamicStoreCopyLocalHostName(NULL);
    if (name == NULL) return NULL;
    char buf[256];
    Boolean ok = CFStringGetCString(name, buf, sizeof buf, kCFStringEncodingUTF8);
    CFRelease(name);
    return ok ? strdup(buf) : NULL;
}
*/
import "C"

import "unsafe"

// LANName is this Mac's Bonjour name, "<LocalHostName>.local" ("" if unset).
// mDNSResponder answers for it whether or not the hub is announced.
func LANName() string {
	p := C.paddock_local_host_name()
	if p == nil {
		return ""
	}
	defer C.free(unsafe.Pointer(p))
	if n := C.GoString(p); n != "" {
		return n + ".local"
	}
	return ""
}
