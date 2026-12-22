//go:build darwin

#include "smc_darwin.h"
#include <IOKit/IOKitLib.h>
#include <string.h>

// The AppleSMC user client's struct (80 bytes), as every SMC tool uses it.
typedef struct { char major, minor, build, reserved; uint16_t release; } smc_vers;
typedef struct { uint16_t version, length; uint32_t cpu, gpu, mem; } smc_plimit;
typedef struct { uint32_t size; uint32_t type; char attributes; } smc_keyinfo;
typedef struct {
    uint32_t key;
    smc_vers vers;
    smc_plimit plimit;
    smc_keyinfo info;
    char result, status, data8;
    uint32_t data32;
    uint8_t bytes[32];
} smc_param;

enum { kSMCHandleYPCEvent = 2, kSMCReadBytes = 5, kSMCReadIndex = 8, kSMCReadKeyInfo = 9 };

static io_connect_t smc_conn = 0;

int paddock_smc_open(void) {
    if (smc_conn) return 0;
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("AppleSMC"));
    if (!svc) return -1;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &smc_conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) { smc_conn = 0; return -1; }
    return 0;
}

static int smc_call(smc_param *in, smc_param *out) {
    size_t outSize = sizeof(smc_param);
    memset(out, 0, sizeof(*out));
    kern_return_t kr = IOConnectCallStructMethod(smc_conn, kSMCHandleYPCEvent, in, sizeof(smc_param), out, &outSize);
    return (kr == KERN_SUCCESS && out->result == 0) ? 0 : -1;
}

int paddock_smc_read(uint32_t key, uint32_t *type, uint8_t *bytes) {
    if (!smc_conn) return -1;
    smc_param in, out;
    memset(&in, 0, sizeof in);
    in.key = key;
    in.data8 = kSMCReadKeyInfo;
    if (smc_call(&in, &out) != 0) return -1;
    uint32_t size = out.info.size;
    if (size > 32) size = 32;
    *type = out.info.type;
    in.info.size = size;
    in.data8 = kSMCReadBytes;
    if (smc_call(&in, &out) != 0) return -1;
    memcpy(bytes, out.bytes, size);
    return (int)size;
}

uint32_t paddock_smc_key_count(void) {
    uint32_t type = 0;
    uint8_t b[32];
    int n = paddock_smc_read(((uint32_t)'#' << 24) | ((uint32_t)'K' << 16) | ((uint32_t)'E' << 8) | 'Y', &type, b);
    if (n < 4) return 0;
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
}

int paddock_smc_key_at(uint32_t index, uint32_t *key) {
    if (!smc_conn) return -1;
    smc_param in, out;
    memset(&in, 0, sizeof in);
    in.data8 = kSMCReadIndex;
    in.data32 = index;
    if (smc_call(&in, &out) != 0) return -1;
    *key = out.key;
    return 0;
}
