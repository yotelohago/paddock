// C helpers for live traffic on macOS (see traffic_darwin.c).
#ifndef PADDOCK_TRAFFIC_DARWIN_H
#define PADDOCK_TRAFFIC_DARWIN_H
#include <stdint.h>

typedef struct {
    char name[24];
    uint64_t ibytes, obytes, ipackets, opackets;
} paddock_ifc;

int paddock_if_counters(paddock_ifc *out, int max);              // count, -1 on failure; loopback skipped
int paddock_tcp_stats(uint64_t *accepts, uint64_t *listendrops); // 0 ok
int paddock_cpu_ticks(uint64_t *busy, uint64_t *total);         // 0 ok
double paddock_mem_used_percent(void);                          // -1 on failure
// Heartbeat metrics (SPEC §29).
int paddock_cpu_states(uint64_t *user, uint64_t *sys, uint64_t *nice, uint64_t *idle); // 0 ok
int paddock_memory(uint64_t *total, uint64_t *used, uint64_t *cached, uint64_t *free_,
                   uint64_t *swap_total, uint64_t *swap_used);                         // 0 ok; swap -1 when unknown

#endif
