# Temperatures, location and Wake-on-LAN

## Temperatures and fans

Heartbeats carry an optional `thermal` object: `cpuTemp` and `gpuTemp` (the
hottest CPU and GPU sensor, degrees Celsius), `sensors` (`name`, `celsius`;
at most 48, CPU first) and `fans` (`name`, `rpm`, `minRpm`, `maxRpm`).

| | Source | Notes |
|---|---|---|
| macOS | SMC through the AppleSMC IOKit user client | No root and no privacy (TCC) permission needed. The agent lists every `T…` temperature key and `F<n>Ac/Mn/Mx` fan key once and reads only those afterwards. Apple publishes no sensor names: keys are grouped by prefix (`Tp`/`Te`/`TC` CPU, `Tg` GPU, `TB` battery, `TH` SSD …) and shown with their key, e.g. `CPU Tp09`. At most 16 CPU sensors are listed (Apple Silicon has dozens); `cpuTemp` is the hottest of all of them. Fanless Macs report no fans. |
| Linux | `/sys/class/hwmon` (`temp*_input`, `temp*_label`, `fan*_input/min/max`) and `/sys/class/thermal/thermal_zone*` | Thermal zones that a hwmon device already shows are skipped. VMs and containers usually expose nothing; `thermal` is then omitted. |
| Windows | — | Not reported: the only built-in source (WMI `MSAcpi_ThermalZoneTemperature`) needs extra rights and is missing or static on most hardware. |

Readings outside 1–150 °C (absent sensors read 0 or −127) are dropped. The hub
keeps the latest `thermal` in memory (no history) and adds it to machine views.
Alarm rules can use the `temperature` metric: `cpuTemp`, `>` or `>=`, 30–130 °C.

## Public IP and location (opt-in, off by default)

The hub setting **Look up public IP and location** (`publicIPLookup`) is off by
default. While it is off, agents contact nothing but the hub.

When an admin turns it on, the hub tells every agent (`watch.publicIP`), and
each agent asks **ipapi.co** (`https://ipapi.co/json/`, HTTPS, no account or
API key) for its public address and approximate location — once over IPv4 and
once over IPv6, never through a proxy, at most every 6 hours (after a failure,
again after an hour). ipapi.co therefore sees each machine's public IP address
and the agent's version in the User-Agent; nothing else is sent. The answer
goes into the inventory as `publicNetwork`: `ipv4`, `ipv6`, `city`, `region`,
`country`, `countryCode`, `latitude`, `longitude`, `asn`, `org`, `timezone`,
`checkedAt`, `source` and, after a failed lookup, `error`. Locations from IP
addresses are approximate (often the provider's city). Turning the setting off
makes agents drop it and send a fresh inventory.

The admin apps show it in a machine's Network & Location card and on the Map.
Map tiles come from Apple Maps (MapKit) only when the app's own **Show maps**
setting is on; otherwise the apps show the city and country as text.

## Wake-on-LAN

Agents report each interface's IPv4 addresses with their prefix length
(`ipv4Cidrs`) next to its MAC address. To wake a machine, the app asks the hub
for relays — `GET /api/v1/wake-relays?machineId=<id>` (or `?ip=<IPv4>` for a
system without an agent, whose MAC the admin types in) — and gets the
machine's MAC addresses and the online agents that can send the packet: not
read-only, new enough (`wakeOnLan` in `agentInstall.capabilities`), those with
an address in the target's subnet first, each with its subnet's broadcast
address.

The app then signs a `wakeOnLan` command (Touch ID / Face ID, like every
command) for the relay: `{"mac": "aa:bb:cc:dd:ee:ff", "broadcast":
"192.0.2.255", "port": 9}`. The relay sends the magic packet (6 × `0xFF`, then
the MAC 16 times; UDP) three times, 100 ms apart. It refuses an invalid MAC
(all zeros, broadcast, multicast), a port other than 7 or 9, and any
destination other than `255.255.255.255` or the broadcast address of one of
its own subnets, so the command can't send packets anywhere else. Read-only
agents refuse it like every command. The machine must have Wake-on-LAN enabled
in its firmware / OS (macOS: Wake for network access) and be on the relay's
network segment.
