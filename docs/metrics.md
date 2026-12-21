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
I/O wait and steal), memory, cache and system-disk usage, and the bytes moved,
for 30 days like the other samples. Every 5 minutes it rolls them up per hour;
the hourly rows are kept for a year.

`GET /api/v1/machines/{id}/metrics?hours=N` (admin token; `hours` 1–8760,
default 6) returns them averaged into steps (`stepSec`): 1 minute up to 6 hours,
5 minutes up to a day, 15 minutes up to 3 days, 30 minutes up to a week (all
from the minutes), then 2 hours up to 30 days and a day beyond (from the hourly
rows). Steps with no heartbeat are missing (a gap), not zero. Schema:
`protocol/schema/metricsHistory.schema.json`.

`GET /api/v1/machines/{id}/traffic?hours=N` (1–8760) returns download/upload
per minute up to a week, per hour up to 30 days, and per day beyond.

## Processes

`GET /api/v1/machines/{id}/processes` (admin token) asks the machine's agent
for its processes right now and returns them; the hub doesn't store them. An
app calls it every few seconds while a process list is on screen.

- Per process: PID, parent, name, command line (up to 512 bytes; Windows: the
  executable path), user, state, CPU (percent of one core since the agent's
  previous list, or over half a second), resident memory, threads, start time.
- Totals: count, running, sleeping, stopped, zombie, users, CPU and memory of
  the whole machine. At most 3,000 processes, the busiest first.
- macOS reports no reliable run state: a process that used CPU since the
  previous list counts as running. Windows reports every process as running.
- `409` when the machine isn't connected; `504` when the agent doesn't answer
  (agents older than this feature ignore the request).

Ending a process is a signed command (`killProcess`, Touch ID / Face ID like
every command): `{pid, startedAt, signal}` where `signal` is `term` (ask it to
quit; the agent waits up to 5 s and says whether it exited) or `kill` (end it
now). The agent refuses PID 1, itself, and a PID that now belongs to a process
that started at another time than the one you saw. On Windows both end the
process. Read-only agents have no command runner, so they can't end processes.

Command lines can contain secrets passed as arguments; the list is only
available with the admin token, never through MCP.
