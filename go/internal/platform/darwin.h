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
double paddock_load1(void);                     // -1 on failure
int paddock_power_run(void);                    // blocks running a CFRunLoop; -1 on failure

#endif
