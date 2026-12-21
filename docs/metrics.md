# Machine metrics

Every heartbeat carries the machine's CPU, memory and local disk usage, so the
admin apps can show them without logging into the machine and without extra
tools on it (no vnstat, no sysstat).

| Field | What it is | macOS | Linux | Windows |
|---|---|---|---|---|
| `cpu` | Share of all CPU time since the previous heartbeat, in percent: `usedPercent` plus the states the OS reports | user, system, nice, idle | user, system, nice, iowait, irq (incl. softirq), steal, idle | user, system, idle |
| `memory` | `totalBytes`, `usedBytes` (as the OS's own monitor counts it), `cachedBytes`, `freeBytes`, swap | app + wired + compressed; cached files | total − MemAvailable; Cached + Buffers + SReclaimable | in use; page file as swap |
| `disks` | Local filesystems, the system disk first as `/` (never network mounts) | `/` and `/Volumes/*` | real filesystems from /proc/mounts | fixed drives |

The first heartbeat after the agent starts has no `cpu` (there's no previous
reading to compare with). Older agents send none of these fields.

## History

The hub keeps, per machine and minute, the averages of CPU (with user, system,
I/O wait and steal), memory, cache and system-disk usage, for 30 days like the
other samples.

`GET /api/v1/machines/{id}/metrics?hours=N` (admin token; `hours` 1–720,
default 6) returns them averaged into steps (`stepSec`): 1 minute up to 6 hours,
5 minutes up to a day, 15 minutes up to 3 days, 30 minutes up to a week, then
2 hours. Minutes with no heartbeat are missing (a gap), not zero. Schema:
`protocol/schema/metricsHistory.schema.json`.
