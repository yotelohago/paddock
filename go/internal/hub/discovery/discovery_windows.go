//go:build windows

package discovery

// Windows announces through the OS's own DNS-SD API in dnsapi.dll (Windows 10
// and later), called without cgo so the CGO_ENABLED=0 builds keep it.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	dnsapi                          = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsServiceConstructInstance = dnsapi.NewProc("DnsServiceConstructInstance")
	procDnsServiceRegister          = dnsapi.NewProc("DnsServiceRegister")
	procDnsServiceDeRegister        = dnsapi.NewProc("DnsServiceDeRegister")
	procDnsServiceFreeInstance      = dnsapi.NewProc("DnsServiceFreeInstance")

	// windows.NewCallback slots are never released, so one callback serves
	// every registration; the request's QueryContext (an id) selects the waiter.
	callbackOnce sync.Once
	callbackPtr  uintptr
	waiters      sync.Map // uintptr id -> chan uint32
	nextID       atomic.Uintptr
)

// callbackTimeout bounds the wait for the OS's completion callbacks. If one
// never comes the request and instance are leaked rather than freed under the OS.
const callbackTimeout = 10 * time.Second

// registerComplete is the DNS_SERVICE_REGISTER_COMPLETE callback, used for
// both registration and deregistration. It runs on an OS thread-pool thread.
func registerComplete(status, queryContext, instance uintptr) uintptr {
	if instance != 0 {
		procDnsServiceFreeInstance.Call(instance) // the callee owns this copy
	}
	if ch, ok := waiters.Load(queryContext); ok {
		select {
		case ch.(chan uint32) <- uint32(status):
		default:
		}
	}
	return 0
}

func announce(ctx context.Context, s Service) error {
	if s.LocalOnly {
		return errors.New("hub listens on loopback only; not announcing on the LAN")
	}
	for _, p := range []*windows.LazyProc{procDnsServiceConstructInstance, procDnsServiceRegister,
		procDnsServiceDeRegister, procDnsServiceFreeInstance} {
		if err := p.Find(); err != nil {
			return fmt.Errorf("Windows DNS-SD API unavailable (needs Windows 10 or later): %w", err)
		}
	}
	hostname, err := os.Hostname()
	if err != nil {
		return err
	}
	reg, err := newDNSSDRegistration(s, hostname)
	if err != nil {
		return err
	}
	inst, err := constructInstance(reg)
	if err != nil {
		return err
	}
	callbackOnce.Do(func() { callbackPtr = windows.NewCallback(registerComplete) })
	id := nextID.Add(1)
	done := make(chan uint32, 2)
	waiters.Store(id, done)
	defer waiters.Delete(id)

	// The OS keeps pRequest until deregistration completes: pin it (it holds no Go pointers).
	req := &dnsServiceRegisterRequest{
		Version:         dnsQueryRequestVersion1,
		InterfaceIndex:  0, // all interfaces
		ServiceInstance: inst,
		Callback:        callbackPtr,
		QueryContext:    id,
		UnicastEnabled:  0, // mDNS
	}
	var pin runtime.Pinner
	pin.Pin(req)
	release := func() {
		pin.Unpin()
		procDnsServiceFreeInstance.Call(inst)
	}

	if rc, _, _ := procDnsServiceRegister.Call(uintptr(unsafe.Pointer(req)), 0); rc != dnsRequestPending {
		release()
		return fmt.Errorf("DnsServiceRegister failed: %w", windows.Errno(rc))
	}
	var status uint32
	select {
	case status = <-done:
	case <-ctx.Done():
		// Let the registration's own callback arrive first so it is not taken
		// for the deregistration's.
		select {
		case status = <-done:
		case <-time.After(callbackTimeout):
			return nil // leak req and inst: the OS may still use them
		}
	}
	if status != 0 {
		release()
		return fmt.Errorf("DnsServiceRegister failed: %w", windows.Errno(status))
	}
	if ctx.Err() == nil {
		announced(s)
		<-ctx.Done()
	}
	if rc, _, _ := procDnsServiceDeRegister.Call(uintptr(unsafe.Pointer(req)), 0); rc != dnsRequestPending {
		return nil // still registered until the process exits; leak rather than free under the OS
	}
	select {
	case <-done:
		release()
	case <-time.After(callbackTimeout):
	}
	return nil
}

// constructInstance returns a DNS_SERVICE_INSTANCE allocated by dnsapi.dll,
// to be freed with DnsServiceFreeInstance. The strings are copied by the call.
func constructInstance(r dnssdRegistration) (uintptr, error) {
	name, err := utf16z(r.Instance)
	if err != nil {
		return 0, err
	}
	host, err := utf16z(r.Host)
	if err != nil {
		return 0, err
	}
	keys := make([]*uint16, len(r.Keys))
	values := make([]*uint16, len(r.Values))
	for i := range r.Keys {
		k, err := utf16z(r.Keys[i])
		if err != nil {
			return 0, err
		}
		v, err := utf16z(r.Values[i])
		if err != nil {
			return 0, err
		}
		keys[i], values[i] = &k[0], &v[0]
	}
	var pk, pv unsafe.Pointer
	if len(keys) > 0 {
		pk, pv = unsafe.Pointer(&keys[0]), unsafe.Pointer(&values[0])
	}
	inst, _, callErr := procDnsServiceConstructInstance.Call(
		uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&host[0])),
		0, 0, // no fixed IPv4/IPv6 address: the OS answers with the host's
		uintptr(r.Port), 0, 0, // port, priority, weight
		uintptr(len(keys)), uintptr(pk), uintptr(pv))
	runtime.KeepAlive(name)
	runtime.KeepAlive(host)
	runtime.KeepAlive(keys)
	runtime.KeepAlive(values)
	if inst == 0 {
		return 0, fmt.Errorf("DnsServiceConstructInstance failed: %v", callErr)
	}
	return inst, nil
}
