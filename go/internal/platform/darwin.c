//go:build darwin

#include "darwin.h"
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/time.h>

// HID idle time in nanoseconds (no TCC permission needed).
int64_t paddock_hid_idle_ns(void) {
    io_iterator_t iter = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOHIDSystem"), &iter) != KERN_SUCCESS) return -1;
    io_registry_entry_t entry = IOIteratorNext(iter);
    IOObjectRelease(iter);
    if (!entry) return -1;
    int64_t ns = -1;
    CFTypeRef v = IORegistryEntryCreateCFProperty(entry, CFSTR("HIDIdleTime"), kCFAllocatorDefault, 0);
    if (v) {
        if (CFGetTypeID(v) == CFNumberGetTypeID()) {
            CFNumberGetValue((CFNumberRef)v, kCFNumberSInt64Type, &ns);
        } else if (CFGetTypeID(v) == CFDataGetTypeID() && CFDataGetLength((CFDataRef)v) >= (CFIndex)sizeof(ns)) {
            CFDataGetBytes((CFDataRef)v, CFRangeMake(0, sizeof(ns)), (UInt8 *)&ns);
        }
        CFRelease(v);
    }
    IOObjectRelease(entry);
    return ns;
}

static char *cfstring_dup(CFStringRef s) {
    if (!s) return NULL;
    char buf[512];
    if (!CFStringGetCString(s, buf, sizeof buf, kCFStringEncodingUTF8)) return NULL;
    return strdup(buf);
}

char *paddock_console_user(void) {
    uid_t uid;
    gid_t gid;
    CFStringRef name = SCDynamicStoreCopyConsoleUser(NULL, &uid, &gid);
    if (!name) return NULL;
    char *out = cfstring_dup(name);
    CFRelease(name);
    return out;
}

char *paddock_platform_string(const char *key) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"));
    if (!svc) return NULL;
    CFStringRef k = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
    CFTypeRef v = IORegistryEntryCreateCFProperty(svc, k, kCFAllocatorDefault, 0);
    CFRelease(k);
    IOObjectRelease(svc);
    char *out = NULL;
    if (v) {
        if (CFGetTypeID(v) == CFStringGetTypeID()) out = cfstring_dup((CFStringRef)v);
        CFRelease(v);
    }
    return out;
}

int64_t paddock_sysctl_i64(const char *name) {
    int64_t v = 0;
    size_t len = sizeof(v);
    if (sysctlbyname(name, &v, &len, NULL, 0) != 0) return -1;
    if (len == sizeof(int32_t)) return (int64_t)(*(int32_t *)&v);
    return v;
}

int64_t paddock_boottime_sec(void) {
    struct timeval tv;
    size_t len = sizeof(tv);
    if (sysctlbyname("kern.boottime", &tv, &len, NULL, 0) != 0) return -1;
    return (int64_t)tv.tv_sec;
}

int paddock_loadavg(double *out, int n) {
    return getloadavg(out, n);
}

static uint64_t dict_u64(CFDictionaryRef d, CFStringRef key) {
    CFNumberRef n = CFDictionaryGetValue(d, key);
    int64_t v = 0;
    if (n && CFGetTypeID(n) == CFNumberGetTypeID()) CFNumberGetValue(n, kCFNumberSInt64Type, &v);
    return v < 0 ? 0 : (uint64_t)v;
}

// Disk I/O counters from every IOBlockStorageDriver, as iostat reads them.
// Disk images ("Virtual Interface") are skipped: their I/O also lands on the
// disk holding the image file, so counting both would count it twice.
int paddock_disk_io(paddock_diskio *out, int max) {
    io_iterator_t iter = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOBlockStorageDriver"), &iter) != KERN_SUCCESS) return -1;
    int n = 0;
    io_registry_entry_t drv;
    while ((drv = IOIteratorNext(iter)) && n < max) {
        CFDictionaryRef proto = IORegistryEntrySearchCFProperty(drv, kIOServicePlane, CFSTR("Protocol Characteristics"), kCFAllocatorDefault,
                                                                kIORegistryIterateRecursively | kIORegistryIterateParents);
        int virt = 0;
        if (proto) {
            if (CFGetTypeID(proto) == CFDictionaryGetTypeID()) {
                CFStringRef ic = CFDictionaryGetValue(proto, CFSTR("Physical Interconnect"));
                virt = ic && CFGetTypeID(ic) == CFStringGetTypeID() && CFStringCompare(ic, CFSTR("Virtual Interface"), 0) == kCFCompareEqualTo;
            }
            CFRelease(proto);
        }
        CFDictionaryRef stats = virt ? NULL : IORegistryEntryCreateCFProperty(drv, CFSTR("Statistics"), kCFAllocatorDefault, 0);
        if (stats) {
            if (CFGetTypeID(stats) == CFDictionaryGetTypeID()) {
                uint64_t id = 0;
                IORegistryEntryGetRegistryEntryID(drv, &id);
                out[n].id = id;
                out[n].read_bytes = dict_u64(stats, CFSTR("Bytes (Read)"));
                out[n].write_bytes = dict_u64(stats, CFSTR("Bytes (Write)"));
                out[n].read_ops = dict_u64(stats, CFSTR("Operations (Read)"));
                out[n].write_ops = dict_u64(stats, CFSTR("Operations (Write)"));
                n++;
            }
            CFRelease(stats);
        }
        IOObjectRelease(drv);
    }
    IOObjectRelease(iter);
    return n;
}

// ---- power notifications ----

extern void paddockPowerEvent(int kind); // implemented in Go; 1 = willSleep, 2 = didWake

static io_connect_t root_port;

static void power_cb(void *refcon, io_service_t service, natural_t type, void *arg) {
    switch (type) {
    case kIOMessageCanSystemSleep:
        IOAllowPowerChange(root_port, (long)arg);
        break;
    case kIOMessageSystemWillSleep:
        paddockPowerEvent(1); // returns after a short best-effort send
        IOAllowPowerChange(root_port, (long)arg);
        break;
    case kIOMessageSystemHasPoweredOn:
        paddockPowerEvent(2);
        break;
    default:
        break;
    }
}

int paddock_power_run(void) {
    IONotificationPortRef port = NULL;
    io_object_t notifier;
    root_port = IORegisterForSystemPower(NULL, &port, power_cb, &notifier);
    if (!root_port) return -1;
    CFRunLoopAddSource(CFRunLoopGetCurrent(), IONotificationPortGetRunLoopSource(port), kCFRunLoopCommonModes);
    CFRunLoopRun();
    return 0;
}
