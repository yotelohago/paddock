# Data inventory

Exactly what Paddock reads on a machine, what it sends, and where it's kept.
The authoritative definition is the protocol schema in
[`protocol/schema`](../../protocol/schema); this page explains it.

**Never collected:** file contents, documents, email, browser data,
keystrokes, screen contents, clipboard, passwords or credentials of the
machine's users, process lists beyond the services you choose to watch,
network traffic. There is no telemetry: nothing is sent anywhere except to
your own hub.

## What the agent sends

### At enrollment (once)

| Field | Purpose |
|---|---|
| Hardware UUID, firmware UUID, OS machine-id, serial number | A stable identity, so a reinstalled or renamed machine keeps its record |
| Hostname, OS | Display |
| The enrollment token | Proves the admin allowed this machine to join (single use, expires) |

### On every connection

Agent version, hostname, OS name/version/build, boot time.

### Every heartbeat (default every 15 seconds)

| Field | Notes |
|---|---|
| Uptime | |
| Console user name, idle seconds | The user logged in at the screen (if any) and seconds since their last input; no keystrokes or content |
| 1-minute load average, memory pressure level, free space on the system disk | |
| Watched services | Only services named in an alarm rule: state, main process ID, last restart time, seconds without CPU use (if asked) |
| Watched files and folders | Only paths named in an alarm rule: exists or not, seconds since last modification. **Never contents** |
| Watched ports | Only ports named in an alarm rule, on the machine itself: answering or not, connect time |
| Network interface counters | Per interface (loopback excluded): name, bytes and packets sent and received since boot. No addresses, no traffic contents |

**Live traffic** (only while an admin watches the machine, one sample a
second): bytes and packets per second per interface, new inbound TCP
connections and listen-queue drops per second, and for ports the admin
chose, how many connections are open; CPU, memory and load; on Linux, how
full the firewall's connection-tracking table is (two numbers, no
connection details). Relayed to the
watching admins, never stored ([Live traffic](../traffic.md)), except
during a load-test recording an admin started, which stores them on the hub
([Load-test reports](../load-tests.md)).

Power events (going to sleep, waking, shutting down) are sent when they happen.

### Inventory (on connect, then every few hours, and on request)

| Area | Fields |
|---|---|
| Hardware | Model identifier, chip, memory size, CPU cores, architecture, serial, hardware UUID, virtualization type (physical, VM, container, cloud) |
| OS | Name, version, build, boot time, uptime, computer name, local host name |
| Disks | Mount point, total and free bytes per local volume |
| Network mounts | Type (NFS, SMB, …), source (server and share), mount point, size, whether it answers |
| Network interfaces | Name, IPv4 and IPv6 addresses (not link-local), MAC address, whether it's Tailscale or carries the default route |
| Software updates | Pending OS updates: label, title, version, restart required |
| Security settings | Disk encryption (FileVault/LUKS on), SIP (macOS), whether Screen Sharing / Remote Login (SSH) are enabled, auto-login user name (macOS) |
| Installed software | Package and application names, versions, architecture and source (deb, rpm, apk, macOS apps in /Applications, Homebrew, Windows Programs and Features); publisher on Windows. Never files or settings of those programs |
| Local users | Login accounts only (root and regular users; not system or service accounts): name, uid, full name, home folder, shell, whether in an admin group. Used to choose who an SSH key is installed for |
| SSH host keys | The SSH server's host key types and SHA-256 fingerprints, read from the public `ssh_host_*_key.pub` files (never the private keys). The admin apps use them to recognize the machine when connecting over SSH |
| Services | Every service's name, display name and state (systemd, OpenRC, launchd, Windows services), to choose which to watch |
| Development tools (macOS) | Lima VMs (name, status, size), Homebrew (installed, number of outdated packages) |
| Agent | Version, configuration (intervals, buffer size), read-only or not; how it is installed (LaunchDaemon, deb/rpm/apk package, tarball, MSI, package repository, container, development build), the architecture of its release file, and whether it can update itself |
| Cloud instance | On EC2: the instance ID, read from the machine's board asset tag (no network call) |
| Machine secrets | The agent's two public keys for secrets, and per assigned secret: name, version, file path, when applied, any error. **Never the value** |

### Commands (only when an admin runs one)

Accepted/rejected, exit code, duration, and the command's standard output
and error, **up to 1 MB per stream**. A command's output is whatever the
admin's script prints; Paddock doesn't add anything.

Read-only agents never run commands; they only report "rejected: read-only".

## What the agent stores on the machine

| Where (macOS / Linux / Windows) | What | Protection |
|---|---|---|
| `/Library/Application Support/Paddock` / `/etc/paddock`, `/var/lib/paddock` / `%ProgramData%\Paddock` | Configuration, the agent's token, the trusted admin keys, the hub's addresses and the one that last connected (`hub-addresses.json`), a buffer of heartbeats not yet delivered (default: 24 h or 10 MB), recently run command IDs (replay protection) | Owned by root / LocalSystem; directories 0700, files 0600; on Windows a protected ACL (SYSTEM and Administrators only) |
| Same folders | Two private keys for machine secrets; the latest encrypted bundle per assigned secret (so values come back after a reboot without the hub) | As above |
| `/var/run/paddock/secrets` / `/run/paddock/secrets` / `%ProgramData%\Paddock\secrets` | Machine secrets you assigned, decrypted, one file each | Folder 0711 (root); each file 0400 owned by the user you chose; on Windows SYSTEM, Administrators and that user. Linux `/run` is RAM only and macOS clears `/var/run` at boot |
| `<state dir>/update` (root / SYSTEM only) | During an agent update: the downloaded release file, until it is installed (removed on the next start); the installer's log (apk, MSI) | As above |
| System log locations | The agent's own log | Never contains tokens or secret values |

## What the hub stores

One SQLite database plus its key, in its data directory (0700).

| Data | Kept |
|---|---|
| Machine records: the latest heartbeat values, latest inventory, display name, tags, notes | Until the machine is removed |
| Status history (online, offline, asleep…) and heartbeat samples | 30 days |
| Traffic history: bytes in and out per machine per minute, from heartbeat interface counters ([Live traffic](../traffic.md)) | 30 days, like other history. Live one-second samples are relayed to admins watching and never stored |
| Load-test recordings: name, port, target machines and names, who started it, and the one-second samples taken while it ran ([Load-test reports](../load-tests.md)) | Until an admin deletes the recording |
| Alarm rules, current alarms | Until changed |
| Alarm history (fired, resolved, acknowledged) | 90 days |
| Commands: who, what, when, result, output (≤ 1 MB per stream) | Until the machine is removed, or as long as **Keep command history** says (hub Settings; `commandRetentionDays`) |
| Audit log (pairing, approvals, rule changes, removals…) | Forever, or as long as **Keep audit log** says (`auditRetentionDays`) |
| Admin Macs: public key, device name, approval state | Until removed |
| Tokens (agent, admin, enrollment, MCP) | **Only as SHA-256 hashes**; the hub can't recover a token. MCP tokens also keep a name, scopes, expiry and last use; commands they propose are kept with their reason and decision ([LLM access](../mcp.md)) |
| Watched services/files/ports states | In memory only |
| Machine secrets: per machine and name, the admin-signed bundle and that machine's ciphertext | Until removed or the machine is deleted. **The hub can't decrypt them** |
| Alarm notification channels (only if set up): name, type, server/topic, SMTP server, addresses; the secrets they need (ntfy token, Pushover keys, webhook URL, SMTP password) in `notify.json` (0600), never sent back to admins or logged | Until changed or removed in the app. The hub sends alarm messages (machine name, what fired, when) only to these channels ([Alarm notifications](../notifications.md)) |
| AWS connection (only if turned on): regions, role ARN, external ID (`aws.json`); the latest list of EC2 instances in memory; an access key an admin gave it (`aws-credentials.json`, 0600) or a pushed session (memory only) | Until changed or removed in the app. Otherwise credentials come from the hub's environment or instance role ([AWS](../aws.md)) |

Encrypted backups (`paddock hub backup`, or Export Backup in the app) use
scrypt and AES-256-GCM with a passphrase the hub never stores. The app's
export needs an owner's device and a request signed with its own key
(Touch ID), never just an admin token ([roles](../roles.md#hub-backups)).

## What the admin app stores (on the admin's Mac)

The hub addresses and their pinned key fingerprints (preferences), the admin
token per hub (Keychain), and the admin signing key (Secure Enclave; it never
leaves the chip and can't be exported). The app shows what hubs send; it
keeps no copy of machine data beyond what's on screen.
