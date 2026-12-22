// C helpers for the macOS platform (see darwin.c). Declarations only, so the
// Go file with //export can include this header.
#ifndef PADDOCK_DARWIN_H
#define PADDOCK_DARWIN_H
#include <stdint.h>

int64_t paddock_hid_idle_ns(void);              // -1 on failure
char *paddock_console_user(void);               // malloc'd; NULL if none
char *paddock_platform_string(const char *key); // malloc'd IOPlatformExpertDevice property
int64_t paddock_sysctl_i64(const char *name);   // -1 on failure
int64_t paddock_boottime_sec(void);             // -1 on failure
int paddock_loadavg(double *out, int n);        // load averages read (getloadavg), -1 on failure

// Cumulative I/O of one physical disk (IOBlockStorageDriver statistics).
typedef struct {
    uint64_t id; // registry entry ID: stable while the disk is attached
    uint64_t read_bytes, write_bytes, read_ops, write_ops;
} paddock_diskio;
int paddock_disk_io(paddock_diskio *out, int max); // count, -1 on failure; disk images skipped
int paddock_power_run(void);                    // blocks running a CFRunLoop; -1 on failure

#endif
