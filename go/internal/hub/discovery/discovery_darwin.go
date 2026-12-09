//go:build darwin

package discovery

/*
#include <dns_sd.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <net/if.h>

static DNSServiceErrorType paddock_register(DNSServiceRef *ref, int localOnly, const char *name, const char *type,
                                            int port, const void *txt, int txtLen) {
    // A loopback-only hub is announced on lo0: visible to apps on this Mac (NWBrowser
    // does not list kDNSServiceInterfaceIndexLocalOnly registrations), never on the LAN.
    uint32_t iface = localOnly ? if_nametoindex("lo0") : kDNSServiceInterfaceIndexAny;
    // NULL callback: no reply processing needed; the registration lives until the ref is deallocated.
    return DNSServiceRegister(ref, 0, iface, name, type, NULL, NULL, htons((uint16_t)port), (uint16_t)txtLen, txt, NULL, NULL);
}
*/
import "C"

import (
	"context"
	"fmt"
	"unsafe"
)

func announce(ctx context.Context, s Service) error {
	name, typ := C.CString(s.Name), C.CString(ServiceType)
	defer C.free(unsafe.Pointer(name))
	defer C.free(unsafe.Pointer(typ))
	txt := EncodeTXT(s.TXT())
	ctxt := C.CBytes(txt)
	defer C.free(ctxt)
	local := 0
	if s.LocalOnly {
		local = 1
	}
	var ref C.DNSServiceRef
	if rc := C.paddock_register(&ref, C.int(local), name, typ, C.int(s.Port), ctxt, C.int(len(txt))); rc != 0 {
		return fmt.Errorf("DNSServiceRegister failed: %d", int(rc))
	}
	announced(s)
	<-ctx.Done()
	C.DNSServiceRefDeallocate(ref) // withdraws the announcement
	return nil
}
