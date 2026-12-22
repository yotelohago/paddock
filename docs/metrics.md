# Machine metrics

Every heartbeat carries the machine's CPU, memory and local disk usage, so the
admin apps can show them without logging into the machine and without extra
tools on it (no vnstat, no sysstat).

| Field | What it is | macOS | Linux | Windows |
|---|---|---|---|---|
| `cpu` | Share of all CPU time since the previous heartbeat, in percent: `usedPercent` plus the states the OS reports | user, system, nice, idle | user, system, nice, iowait, irq (incl. softirq), steal, idle | user, system, idle |
| `memory` | `totalBytes`, `usedBytes` (as the OS's own monitor counts it), `cachedBytes`, `freeBytes`, swap | app + wired + compressed; cached files | total − MemAvailable; Cached + Buffers + SReclaimable | in use; page file as swap |
| `disks` | Local filesystems, the system disk first as `/` (never network mounts) | `/` and `/Volumes/*` | real filesystems from /proc/mounts | fixed drives |
| `load1`, `load5`, `load15` | Load averages over 1, 5 and 15 minutes | getloadavg | /proc/loadavg | `load1` only: an estimate from CPU busy time; no `load5`/`load15` |
| `diskIO` | Disk I/O since the previous heartbeat: `readBytesPerSec`, `writeBytesPerSec`, `readOpsPerSec`, `writeOpsPerSec`, summed over whole physical disks | IOKit block storage drivers (what iostat reads; disk images skipped) | /proc/diskstats, whole disks only (no partitions, loop, RAM, zram, device-mapper or md devices, which would count I/O twice) | not reported yet |

The first heartbeat after the agent starts has no `cpu` and no `diskIO`
(they're rates since the previous reading). Older agents send none of these
fields (and only `load1`).

## Live mode

While an app shows a machine's detail it asks for live mode:
`POST /api/v1/live/watch` with `{"machineIds": [...], "intervalSec": 2}`
(admin token; `intervalSec` 2–5, default 2), repeated every 20 seconds while
the detail is open; an empty list stops. The hub keeps one lease per admin for
30 seconds and tells each watched agent (`liveHeartbeat`, renewed every
10 seconds) to send heartbeats at the shortest interval any viewer asked for;
when the last lease lapses or is dropped, the agent goes back to its configured
interval. The agent also falls back by itself 30 seconds after the hub's last
renewal, so a lost connection can't leave it fast.

Live heartbeats are ordinary heartbeats: history averages them into the same
minute, status only gets fresher, and alarms are evaluated on their own
schedule. Agents older than this feature ignore the request and keep their
interval; the response lists the machines that were asked (`watching`) and why
others weren't (`unavailable`: offline, no such machine, no Paddock agent).

## History

The hub keeps, per machine and minute, the averages of CPU (with user, system,
I/O wait and steal), memory, cache and system-disk usage, disk I/O (bytes and
operations per second), and the bytes moved,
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
