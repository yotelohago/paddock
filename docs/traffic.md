# Live traffic

See how much traffic machines handle, live, and compare them on one chart:
a canary rollout moving traffic from old to new machines, or a machine
under a load test. In the app: select machines → **Watch Traffic** (⌥⌘T or
the context menu). Each machine's **Health → Traffic** shows its history.

## What's measured

The agent reads counters the operating system already keeps; there's no
packet capture and nothing about the content of the traffic.

| | Linux | macOS | Windows |
|---|---|---|---|
| Bytes and packets in/out per interface (heartbeats and live) | `/proc/net/dev` | interface counters (64-bit) | `GetIfTable2Ex`, up interfaces |
| New inbound TCP connections per second (every port) | `/proc/net/snmp` | yes (the agent runs as root) | `GetTcpStatistics` (IPv4 and IPv6) |
| Listen-queue drops per second | `/proc/net/netstat` | yes (as root) | — |
| Open connections on chosen ports, and new ones per second | `/proc/net/tcp`, `tcp6` | `netstat`, once a second, only while ports are watched | `GetExtendedTcpTable` |
| CPU and memory use | yes | yes | yes |
| Load average | yes | yes | — |

A value the agent can't read is left out, never shown as zero.

New connections per second is the stand-in for requests per second: real
request rates, status codes and latency would need packet inspection or web
server logs. Per-port "new" counts connections that appeared between two
one-second samples, so very short connections can be missed; the
machine-wide count includes them.

## Live

While a Watch Traffic window is open, the app asks the hub every 10 seconds
to keep watching those machines; the hub tells each agent to send one
sample a second, for 30 seconds at a time. Close the window (or let the Mac
sleep) and the agents stop within 30 seconds. Several admins can watch the
same machine; each agent then reports the union of the ports they chose.
Live samples are relayed to the admins watching and **never stored**
(except by a [load-test recording](load-tests.md), which keeps its own).

`POST /api/v1/traffic/watch` with `{"machineIds": [...], "ports": [443]}`
(an empty list stops); samples arrive on the admin event stream as
`machine.traffic`.

## History

Every heartbeat (every 15 seconds) already carries each interface's byte
counters. The hub adds up the bytes moved per machine per minute and keeps
one row per minute for as long as other history (30 days). Intervals around
a reboot (counters back to zero) or longer than 5 minutes (asleep, offline)
aren't counted rather than guessed. Counters an agent buffered while the hub
was unreachable are counted when it reconnects.

`GET /api/v1/machines/{id}/traffic?hours=24` returns per-minute bytes per
second in and out.

Agents older than this release report no counters: their history stays
empty, and they don't answer a live watch.
