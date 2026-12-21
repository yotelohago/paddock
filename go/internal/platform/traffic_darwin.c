//go:build darwin

#include "traffic_darwin.h"
#include <mach/mach.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/tcp_var.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>

// 64-bit interface counters from the routing socket (NET_RT_IFLIST2);
// getifaddrs' if_data counters are 32-bit and wrap.
int paddock_if_counters(paddock_ifc *out, int max) {
    int mib[6] = {CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0};
    size_t len = 0;
    if (sysctl(mib, 6, NULL, &len, NULL, 0) != 0 || len == 0) return -1;
    char *buf = malloc(len);
    if (!buf) return -1;
    if (sysctl(mib, 6, buf, &len, NULL, 0) != 0) { free(buf); return -1; }
    int n = 0;
    for (char *next = buf; next < buf + len && n < max;) {
        struct if_msghdr *ifm = (struct if_msghdr *)next;
        if (ifm->ifm_msglen == 0) break;
        if (ifm->ifm_type == RTM_IFINFO2) {
            struct if_msghdr2 *if2 = (struct if_msghdr2 *)ifm;
            if (!(if2->ifm_flags & IFF_LOOPBACK)) {
                char name[IF_NAMESIZE] = {0};
                if (if_indextoname(if2->ifm_index, name)) {
                    strncpy(out[n].name, name, sizeof(out[n].name) - 1);
                    out[n].name[sizeof(out[n].name) - 1] = 0;
                    out[n].ibytes = if2->ifm_data.ifi_ibytes;
                    out[n].obytes = if2->ifm_data.ifi_obytes;
                    out[n].ipackets = if2->ifm_data.ifi_ipackets;
                    out[n].opackets = if2->ifm_data.ifi_opackets;
                    n++;
                }
            }
        }
        next += ifm->ifm_msglen;
    }
    free(buf);
    return n;
}

int paddock_tcp_stats(uint64_t *accepts, uint64_t *listendrops) {
    struct tcpstat st;
    size_t len = sizeof(st);
    if (sysctlbyname("net.inet.tcp.stats", &st, &len, NULL, 0) != 0 || len < sizeof(st)) return -1;
    // Without root, macOS returns an all-zero struct: that's "unknown", not "no traffic".
    if (st.tcps_sndtotal == 0 && st.tcps_rcvtotal == 0 && st.tcps_connattempt == 0 && st.tcps_accepts == 0) return -1;
    *accepts = st.tcps_accepts;
    *listendrops = st.tcps_listendrop;
    return 0;
}

int paddock_cpu_ticks(uint64_t *busy, uint64_t *total) {
    host_cpu_load_info_data_t info;
    mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
    mach_port_t host = mach_host_self();
    kern_return_t kr = host_statistics(host, HOST_CPU_LOAD_INFO, (host_info_t)&info, &count);
    mach_port_deallocate(mach_task_self(), host);
    if (kr != KERN_SUCCESS) return -1;
    uint64_t user = info.cpu_ticks[CPU_STATE_USER], sys = info.cpu_ticks[CPU_STATE_SYSTEM];
    uint64_t nice = info.cpu_ticks[CPU_STATE_NICE], idle = info.cpu_ticks[CPU_STATE_IDLE];
    *busy = user + sys + nice;
    *total = user + sys + nice + idle;
    return 0;
}

// "Memory Used" as Activity Monitor counts it: app memory + wired + compressed.
double paddock_mem_used_percent(void) {
    uint64_t memsize = 0;
    size_t len = sizeof(memsize);
    if (sysctlbyname("hw.memsize", &memsize, &len, NULL, 0) != 0 || memsize == 0) return -1;
    vm_statistics64_data_t vm;
    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    mach_port_t host = mach_host_self();
    kern_return_t kr = host_statistics64(host, HOST_VM_INFO64, (host_info64_t)&vm, &count);
    mach_port_deallocate(mach_task_self(), host);
    if (kr != KERN_SUCCESS) return -1;
    uint64_t page = vm_kernel_page_size;
    uint64_t app = vm.internal_page_count > vm.purgeable_count ? vm.internal_page_count - vm.purgeable_count : 0;
    double used = (double)(app + vm.wire_count + vm.compressor_page_count) * (double)page;
    double pct = used * 100.0 / (double)memsize;
    if (pct < 0) pct = 0;
    if (pct > 100) pct = 100;
    return pct;
}

int paddock_cpu_states(uint64_t *user, uint64_t *sys, uint64_t *nice, uint64_t *idle) {
    host_cpu_load_info_data_t info;
    mach_msg_type_number_t count = HOST_CPU_LOAD_INFO_COUNT;
    mach_port_t host = mach_host_self();
    kern_return_t kr = host_statistics(host, HOST_CPU_LOAD_INFO, (host_info_t)&info, &count);
    mach_port_deallocate(mach_task_self(), host);
    if (kr != KERN_SUCCESS) return -1;
    *user = info.cpu_ticks[CPU_STATE_USER];
    *sys = info.cpu_ticks[CPU_STATE_SYSTEM];
    *nice = info.cpu_ticks[CPU_STATE_NICE];
    *idle = info.cpu_ticks[CPU_STATE_IDLE];
    return 0;
}

// As Activity Monitor counts it: used = app + wired + compressed; cached =
// file-backed + purgeable pages; free = free pages.
int paddock_memory(uint64_t *total, uint64_t *used, uint64_t *cached, uint64_t *free_,
                   uint64_t *swap_total, uint64_t *swap_used) {
    uint64_t memsize = 0;
    size_t len = sizeof(memsize);
    if (sysctlbyname("hw.memsize", &memsize, &len, NULL, 0) != 0 || memsize == 0) return -1;
    vm_statistics64_data_t vm;
    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    mach_port_t host = mach_host_self();
    kern_return_t kr = host_statistics64(host, HOST_VM_INFO64, (host_info64_t)&vm, &count);
    mach_port_deallocate(mach_task_self(), host);
    if (kr != KERN_SUCCESS) return -1;
    uint64_t page = vm_kernel_page_size;
    uint64_t app = vm.internal_page_count > vm.purgeable_count ? vm.internal_page_count - vm.purgeable_count : 0;
    uint64_t u = (app + vm.wire_count + vm.compressor_page_count) * page;
    *total = memsize;
    *used = u > memsize ? memsize : u;
    *cached = ((uint64_t)vm.external_page_count + vm.purgeable_count) * page;
    *free_ = (uint64_t)vm.free_count * page;
    struct xsw_usage sw;
    len = sizeof(sw);
    if (sysctlbyname("vm.swapusage", &sw, &len, NULL, 0) == 0) {
        *swap_total = sw.xsu_total;
        *swap_used = sw.xsu_used;
    } else {
        *swap_total = (uint64_t)-1;
        *swap_used = (uint64_t)-1;
    }
    return 0;
}
