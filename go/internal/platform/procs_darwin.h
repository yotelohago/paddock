// C helpers for the process list on macOS (see procs_darwin.c).
#ifndef PADDOCK_PROCS_DARWIN_H
#define PADDOCK_PROCS_DARWIN_H
#include <stdint.h>

typedef struct {
    int pid, ppid, uid, status, threads;
    int64_t start_sec;
    uint64_t cpu_ns, rss;
    char name[64];
} paddock_proc;

int paddock_procs(paddock_proc *out, int max);           // count, -1 on failure
int paddock_proc_args(int pid, char *buf, int len);      // bytes written (NUL-separated argv), -1 on failure

#endif
