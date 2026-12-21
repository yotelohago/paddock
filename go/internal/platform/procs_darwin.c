//go:build darwin

#include "procs_darwin.h"
#include <libproc.h>
#include <mach/mach_time.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>

int paddock_procs(paddock_proc *out, int max) {
    int n = proc_listallpids(NULL, 0);
    if (n <= 0) return -1;
    int cap = n + 64;
    pid_t *pids = calloc((size_t)cap, sizeof(pid_t));
    if (!pids) return -1;
    n = proc_listallpids(pids, cap * (int)sizeof(pid_t));
    if (n <= 0) { free(pids); return -1; }
    mach_timebase_info_data_t tb;
    mach_timebase_info(&tb);
    int k = 0;
    for (int i = 0; i < n && k < max; i++) {
        if (pids[i] <= 0) continue;
        paddock_proc *p = &out[k];
        memset(p, 0, sizeof(*p));
        p->pid = pids[i];
        struct proc_taskallinfo ti;
        if (proc_pidinfo(pids[i], PROC_PIDTASKALLINFO, 0, &ti, sizeof(ti)) == sizeof(ti)) {
            p->ppid = (int)ti.pbsd.pbi_ppid;
            p->uid = (int)ti.pbsd.pbi_uid;
            p->status = (int)ti.pbsd.pbi_status;
            p->start_sec = (int64_t)ti.pbsd.pbi_start_tvsec;
            strlcpy(p->name, ti.pbsd.pbi_name[0] ? ti.pbsd.pbi_name : ti.pbsd.pbi_comm, sizeof(p->name));
            uint64_t t = ti.ptinfo.pti_total_user + ti.ptinfo.pti_total_system;
            p->cpu_ns = t * tb.numer / tb.denom;
            p->rss = ti.ptinfo.pti_resident_size;
            p->threads = ti.ptinfo.pti_threadnum;
        } else {
            struct proc_bsdinfo bi; // zombies and processes without a task
            if (proc_pidinfo(pids[i], PROC_PIDTBSDINFO, 0, &bi, sizeof(bi)) != sizeof(bi)) continue;
            p->ppid = (int)bi.pbi_ppid;
            p->uid = (int)bi.pbi_uid;
            p->status = (int)bi.pbi_status;
            p->start_sec = (int64_t)bi.pbi_start_tvsec;
            strlcpy(p->name, bi.pbi_name[0] ? bi.pbi_name : bi.pbi_comm, sizeof(p->name));
        }
        k++;
    }
    free(pids);
    return k;
}

// KERN_PROCARGS2: argc, the executable path, padding NULs, then argv[0..argc).
int paddock_proc_args(int pid, char *buf, int len) {
    int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
    int argmax = 0;
    size_t sz = sizeof(argmax);
    int mib2[2] = {CTL_KERN, KERN_ARGMAX};
    if (sysctl(mib2, 2, &argmax, &sz, NULL, 0) != 0 || argmax <= 0) return -1;
    char *raw = malloc((size_t)argmax);
    if (!raw) return -1;
    sz = (size_t)argmax;
    if (sysctl(mib, 3, raw, &sz, NULL, 0) != 0 || sz < sizeof(int)) { free(raw); return -1; }
    int argc;
    memcpy(&argc, raw, sizeof(argc));
    char *p = raw + sizeof(argc), *end = raw + sz;
    while (p < end && *p) p++;   // executable path
    while (p < end && !*p) p++;  // padding
    int w = 0;
    for (int a = 0; a < argc && p < end && w < len - 1; a++) {
        size_t l = strnlen(p, (size_t)(end - p));
        if (w + (int)l + 1 > len) l = (size_t)(len - w - 1);
        memcpy(buf + w, p, l);
        w += (int)l;
        buf[w++] = 0;
        p += strnlen(p, (size_t)(end - p)) + 1;
    }
    free(raw);
    return w;
}
