# Load-test reports

How much traffic can a machine take? Run a load test with your usual tool
(k6, wrk, vegeta, hey…) and let Paddock record what happens on the target
machines. **Paddock only observes; it never sends traffic.** Load sent from
your Mac or the hub would measure their network instead of the target, and
a "send traffic to any address" feature would be an attack tool.

## Recording

1. Select the target machines (up to 20) → **View → Record Load Test…**.
2. Choose the port the service listens on (e.g. 443), a name, and when the
   recording stops by itself (default 60 minutes, at most 120).
3. Run your load tool against the targets.
4. **Stop** in the Load Tests window (⌥⌘L).

While it runs, the hub keeps a [live traffic](traffic.md) watch on the
targets and stores one sample per machine per second: new connections per
second on the port, open connections, new inbound connections on the whole
machine, listen-queue drops, CPU, memory, load, and bytes in and out. The
recording lives on the hub: it continues while your Mac sleeps, every admin
sees it, and if the hub restarts it resumes (until its time limit). At most
three recordings run at once.

## The report

Per machine:

- **Peak**: the highest one-second rate of new connections, and CPU,
  memory and network at that moment.
- **Sustained**: the best average over 30 seconds.
- **Saturation point**: the first 5 seconds during which a limit held every
  second: CPU ≥ 90%, memory ≥ 95%, the kernel's connection-tracking table
  ≥ 95% full (Linux with a firewall: new connections are dropped; each
  closed connection stays in the table for a couple of minutes, so a test
  with many short connections fills it fast), or connections dropped on a
  full listen queue. It names the likely bottleneck ("CPU reached 92% at ~1,790 new
  connections/s → CPU-bound"). When nothing reached a limit, the limit is
  elsewhere: the load generator, the network, or a service behind the target.
- Maximum open connections and total listen-queue drops; charts over time.

New connections per second come from the kernel's count of accepted
connections, which sees every one, on any port; on a load-test target the
tested service is nearly all of them. The port's own count (connections seen
between 1-second snapshots) misses connections shorter than a second, which
is most of a load test's, so it's used only where the kernel's count isn't
available, and the report says so. New connections per second stands in for
requests per second: keep-alive connections carry many requests, so test
with keep-alive off when you want the two to match.

The app exports a report as PDF or CSV (one row per machine per second) and
compares two recordings, e.g. before and after a resize.

## API

| | |
|---|---|
| `POST /api/v1/loadtests` | `{"name", "machineIds", "port", "maxMinutes"?, "note"?}` → the recording (409 when three already run) |
| `GET /api/v1/loadtests` | every recording, newest first |
| `GET /api/v1/loadtests/{id}` | the report |
| `GET /api/v1/loadtests/{id}/samples` | every stored second, per machine |
| `POST /api/v1/loadtests/{id}/stop` | stop it |
| `DELETE /api/v1/loadtests/{id}` | delete it and its samples |

Changes arrive on the admin event stream as `loadtest.changed`. Starting,
stopping and deleting are audited. Recordings and their samples are kept
until deleted; a recording outlives the removal of its machines (it keeps
their names).
