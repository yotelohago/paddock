# Installing Paddock

Paddock has two parts: the **hub** (one per fleet, on an always-on machine)
and the **agent** (on every machine you want to see). Both are the same
`paddock` binary. Releases: https://github.com/yotelohago/paddock/releases

Every release has `checksums.txt` (SHA-256 of every file) and SBOMs.

## The admin app (macOS)

`Paddock-X.Y.Z.dmg` on each release: universal, macOS 14.4 or later,
Developer ID signed and notarized. Or with Homebrew:

```sh
brew install --cask yotelohago/tap/paddock
```

On first launch it starts a hub on your Mac ("This Mac") and offers to monitor
the Mac itself, so you can try Paddock without a server. It checks GitHub for
a newer release once a day (Settings → This Mac → Updates; can be turned off);
nothing about your Mac or fleet is sent.

## Agent

The admin app's **Add Machine** shows the exact command for the machine,
with a one-time enrollment token, the hub's key fingerprint (agents pin it)
and the admin keys allowed to run commands. The commands below are what it
generates.

### Linux and macOS: one line

```sh
curl -fsSL https://github.com/yotelohago/paddock/releases/latest/download/install.sh |
  sudo sh -s -- --hub https://hub.example:8080 --token et_… \
    --hub-fingerprint 0ffdb443… --admin-keys 42e85a6e…
```

`install.sh` picks the package for the machine (deb, rpm or apk; a plain
binary elsewhere; a LaunchDaemon on macOS), checks its SHA-256 against
`checksums.txt`, enrolls and starts the agent. Read it first if you like:
it is short. Options: `--version vX.Y.Z`, `--file PATH` (offline install),
`--values-file PATH` (below); `--help` lists the rest.

#### Enrollment values from a file

`--values-file PATH` reads the enrollment values from a file instead of
the command line, so the one-time token never shows in the installer's
arguments, which other local users can see (`ps`) while it runs. Use it
when a program runs `install.sh` as root for the user, through `pkexec` or
`sudo`. The file uses the `/etc/paddock/enroll.env` keys, one `KEY=VALUE`
per line (blank lines and `#` comments are allowed):

```sh
HUB_URL=https://hub.example:8080
ENROLL_TOKEN=et_…
HUB_FINGERPRINT=0ffdb443…
ADMIN_KEYS=42e85a6e…
```

`HUB_CA` and `PROXY` are accepted too. The installer refuses the file
unless it is a regular file (not a symbolic link), has mode `0600` and is
owned by root or the user who ran `sudo`/`pkexec`. Values are taken
literally (no quotes, no shell expansion) and checked like the flags';
unknown or repeated keys, and a value given both as a flag and in the file,
are errors. It combines with the other options, `--file` included. The
installer does not delete the file: the program that wrote it removes it
when the installer exits, whatever the outcome.

```sh
sudo sh install.sh --file paddock_X.Y.Z_amd64.deb --values-file /run/user/1000/paddock-enroll.env
```

#### Keeping the token out of the process list

A command's arguments are visible to every local user (`ps`,
`/proc/*/cmdline`); its environment is readable only by its owner and root.
So `paddock agent enroll` and `paddock agent service install` (macOS) take
the token three ways, and refuse more than one at a time:

- `PADDOCK_ENROLL_TOKEN` in the environment. `install.sh` and the deb, rpm
  and apk packages (enrolling from `/etc/paddock/enroll.env`) pass it this
  way. paddock removes it from its own environment once read, so programs
  it starts don't inherit it.
- `--token-file PATH`, a file holding only the token, for enrolling by hand.
  Like `--values-file`, it must be a regular file (not a symbolic link),
  mode `0600`, owned by root or the user who ran `sudo`/`pkexec`. On
  Windows, where the ACL says who can read a file, it must be owned by
  SYSTEM, Administrators or an administrator, and readable by no one else
  (not a link or junction). paddock doesn't delete it: remove it afterwards.
- `--token T`, as before. Still works, but the token is visible while
  enrollment runs.

```sh
sudo paddock agent enroll --hub https://hub.example:8080 --token-file ./enroll-token \
  --hub-fingerprint 0ffdb443… --admin-keys 42e85a6e…
```

`install.sh` asks the binary it installs whether it knows
`PADDOCK_ENROLL_TOKEN` (`paddock agent enroll --help`), and passes `--token`
to older releases (`--version` with a release before this option). The
one-line install above still has the token in `sh`'s own arguments; use
`--values-file` when that matters. `sudo PADDOCK_ENROLL_TOKEN=… paddock …`
puts it in `sudo`'s arguments, so use `--token-file` there.

GitHub's `releases/latest` link skips pre-releases, so while only betas are
published it returns 404. Use the release's own link instead, for example
`https://github.com/yotelohago/paddock/releases/download/v0.3.0-beta.1/install.sh`
with `--version v0.3.0-beta.1`. Add Machine already writes it that way.

#### Enrolling a machine again

The hub matches a machine on its hardware UUID, firmware UUID and OS
machine-id, so a renamed or reinstalled machine keeps its record. Those
identifiers aren't secret, so a plain enrollment token takes over an
existing record only with proof:

- **The same installation** (`paddock agent enroll` again, `install.sh
  --replace`, a package reinstall that kept `/var/lib/paddock`): the agent
  sends its current agent token, and only to the same hub: the hub URL it
  was enrolled with, or (with a pinned key, the same one) another of the
  addresses that hub announced (below). It keeps its record.
- **A record whose agent never connected** (enrolling failed on the
  machine, e.g. a wrong `--admin-keys`): a retry takes it over.
- **Anything else** (an OS reinstall, a cloned disk, state deleted, an older
  agent): the hub answers `409 this machine is already enrolled with this
  hub`, and the enrolled agent keeps working. Enroll with a **replacement
  token** for that machine (its page in the admin app), or remove the
  machine there first.

#### When the hub's address stops working

An agent is enrolled with one address, say `https://mini-01.local:8080`.
If that stops resolving (the hub is a laptop that left home), the agent
still reaches the hub over its other addresses. Once it connects, the hub
sends every address where it presents its own key, and sends them again
when they change:

- **public**: the public-mode domain (`PADDOCK_PUBLIC_DOMAIN`), whose
  certificate is for the hub's own key. Not a `PADDOCK_PUBLIC_URL` of your
  own proxy;
- **tailnet**: the hub's own Tailscale node, and the addresses of the
  host's Tailscale (the system app or `tailscaled`) when the hub listens on
  them;
- **lan**: its `.local` name (only when the hub listens on every
  interface) and its private LAN addresses. Never loopback (unless the hub
  listens only there), link-local or container and VM bridge addresses.

At most 8, in that order. When an attempt doesn't reach the hub
(the name doesn't resolve, the connection is refused or times out, the
network is unreachable, or the server there presents **a key that isn't the
pinned one**, which is refused before any request is sent), the next
attempt, after the usual backoff, uses the next address. The address that
last connected is tried first, also after a restart. A 401 or 403 is the
hub talking and keeps the agent on that address. Every address gets the
same check, the pinned key: a server with another key is never accepted.

This needs a pinned key (`--hub-fingerprint`, what Add Machine writes).
An agent that trusts a certificate authority (`--hub-ca`, or the system
roots) checks the hub's *name*, so it connects only to the address it was
enrolled with; the hub's list is kept and shown, not used.

`paddock agent status` shows them (`hubAddresses`): the candidates, the
enrolled address first; the one in use, which is tried first; what the
hub last sent; and why fallback is off when it is. The list lives in `<state dir>/hub-addresses.json`
(0600); `agent.json` keeps the enrolled address. Add Machine offers the
same addresses, defaulting to the hub's first tailnet address, then the
public one.

### Read-only agents

Every release also ships a **read-only agent** (`paddock-readonly_…`
archives, `paddock-readonly` deb/rpm/apk packages, `paddock-readonly_…msi`).
It is built with `-tags readonly`: the command runner (scripts, updates,
restart/shut down, config changes) is not in the binary at all, so neither
the hub nor an admin can change the machine through it. It still reports
status, inventory and watched services, and refuses every command with
`readOnly`; the app hides Actions for it. `paddock version` says
"(read-only agent)". Install it the same ways:

```sh
curl -fsSL …/install.sh | sudo sh -s -- --read-only --hub … --token …
msiexec /i paddock-readonly_X.Y.Z_windows_amd64.msi /qn HUB_URL=… ENROLL_TOKEN=…
```

The packages replace each other (`paddock-readonly` conflicts with
`paddock`), and the enrollment is kept, so switching a machine either way is
one install.

### macOS by hand

From the release tarball (`paddock_X.Y.Z_darwin_universal.tar.gz`):

```sh
sudo ./paddock agent service install --hub https://hub.example:8080 --token et_… \
  --hub-fingerprint 0ffdb443… --admin-keys 42e85a6e…
```

It copies the binary to `/Library/Application Support/Paddock/bin`, installs
the `com.yotelohago.paddock.agent` LaunchDaemon, enrolls and starts it. Run
it again with a newer binary (no flags) to update; `sudo paddock agent
service uninstall [--forget]` removes it (`--forget` also drops the
enrollment). The Paddock app does this for the Mac it runs on ("Monitor this
Mac too?").

### Linux packages

**From the package repository** (signed; `apt upgrade` / `dnf upgrade` keep
the agent current). Channels: `stable` (releases) and `beta` (releases and
pre-releases); the page at
[yotelohago.github.io/paddock-packages](https://yotelohago.github.io/paddock-packages/)
has the same commands.

```sh
# Debian, Ubuntu
curl -fsSL https://yotelohago.github.io/paddock-packages/paddock.gpg | sudo tee /usr/share/keyrings/paddock.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/paddock.gpg] https://yotelohago.github.io/paddock-packages stable main" | sudo tee /etc/apt/sources.list.d/paddock.list
sudo apt-get update && sudo apt-get install paddock
# Fedora, RHEL, Rocky, Alma, Amazon Linux
sudo curl -fsSL -o /etc/yum.repos.d/paddock.repo https://yotelohago.github.io/paddock-packages/paddock-stable.repo
sudo dnf install paddock
# openSUSE
sudo zypper addrepo https://yotelohago.github.io/paddock-packages/paddock-stable.repo && sudo zypper install paddock
```

Then enroll (below). Alpine: the `.apk` from the release.

**From a release's files:**

```sh
sudo dpkg -i paddock_X.Y.Z_amd64.deb      # Debian, Ubuntu
sudo dnf install ./paddock_X.Y.Z_amd64.rpm # Fedora, RHEL, Rocky, Alma; zypper on openSUSE
sudo apk add --allow-untrusted paddock_X.Y.Z_amd64.apk  # Alpine (OpenRC)
sudo paddock agent enroll --hub https://hub.example:8080 --token et_… --hub-fingerprint … --admin-keys …
sudo systemctl enable --now paddock-agent  # Alpine: rc-update add paddock-agent default && rc-service paddock-agent start
```

Enrollment tokens from Add Machine are short-lived. For images and launch
templates that enroll machines over months, create a **named token** (up to
a year, up to 100,000 machines) and revoke it when you're done; see
[AWS → Launch templates](aws.md#launch-templates-and-auto-scaling).

**Unattended** (Ansible, cloud-init, golden images): write
`/etc/paddock/enroll.env` before installing the package; it enrolls and
starts the agent, then deletes the file (the token is single-use):

```sh
HUB_URL=https://hub.example:8080
ENROLL_TOKEN=et_…
HUB_FINGERPRINT=0ffdb443…
ADMIN_KEYS=42e85a6e…
```

Upgrades restart the agent and keep its enrollment. Agents installed from
release files (not the package repository) can also be updated from the app:
see [Updating agents](agent-updates.md). Removing the package
stops it and keeps `/var/lib/paddock` (delete it to forget the machine).

### Windows

**MSI** (Windows 10 1809+/11, Server 2016–2025; x64 and ARM64), e.g. with
Intune, GPO, Ansible `win_package` or SSM:

```bat
msiexec /i paddock_X.Y.Z_windows_amd64.msi /qn HUB_URL=https://hub.example:8080 ENROLL_TOKEN=et_… HUB_FINGERPRINT=… ADMIN_KEYS=…
```

To keep the token out of msiexec's and paddock's command lines, give it in
a file instead (`ENROLL_TOKEN_FILE`, MSIs from v0.8.0-beta.1 on; an older
MSI ignores the property and installs without enrolling). Lock the folder
first, so the token is never in a file others can read, then write it. The
`icacls` grants name SYSTEM and Administrators by SID, which works whatever
the Windows language; `Start-Process -Wait` waits for msiexec, which
PowerShell otherwise doesn't, so the folder isn't removed before the
install reads it:

```powershell
New-Item -ItemType Directory C:\deploy\paddock-enroll | Out-Null
icacls C:\deploy\paddock-enroll /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
Set-Content -NoNewline -Path C:\deploy\paddock-enroll\token.txt -Value 'et_…'
Start-Process msiexec.exe -Wait -ArgumentList '/i', 'paddock_X.Y.Z_windows_amd64.msi', '/qn', 'HUB_URL=https://hub.example:8080', 'ENROLL_TOKEN_FILE=C:\deploy\paddock-enroll\token.txt', 'HUB_FINGERPRINT=…', 'ADMIN_KEYS=…'
Remove-Item -Recurse C:\deploy\paddock-enroll
```

paddock reads the file as `--token-file` does (above): a regular file, not
a link or junction, holding only the token (a trailing newline is fine),
owned by SYSTEM, Administrators or an administrator, and readable by no one
else: an entry that lets another account read it, change its permissions or
take it over is refused, with the `icacls` command that fixes it. Give
`ENROLL_TOKEN_FILE` or `ENROLL_TOKEN`, not both (that fails the install).
The MSI doesn't delete the file, since a long-lived token can enroll more
machines: whatever wrote it removes it when msiexec exits, whatever the
outcome.

It installs the **Paddock** service (LocalSystem, starts with Windows,
restarts on failure) and enrolls; the token is not written to MSI logs. A
wrong token fails the install and rolls it back. Without the properties it
installs the service, which starts after `paddock agent enroll …` and
`sc start Paddock`. Upgrades keep enrollment; uninstall keeps
`%ProgramData%\Paddock`. With `ENROLL_TOKEN`, the MSI runs
`paddock.exe agent enroll` (as LocalSystem, for a few seconds) with the
token in its command line, because its custom action can't set an
environment variable for the program; `ENROLL_TOKEN_FILE` avoids that. Give
one of the two. Enrolling by hand, use `--token-file` or set
`$env:PADDOCK_ENROLL_TOKEN` instead of passing `--token`.

Without the MSI: from the release zip, in an Administrator PowerShell:

```powershell
.\paddock.exe agent enroll --hub https://hub.example:8080 --token et_… --hub-fingerprint … --admin-keys …
.\paddock.exe agent service install   # copies itself to Program Files and starts the service
```

## Hub

Any always-on Linux machine, a Mac, or a VM. The Linux packages include a
`paddock-hub` systemd unit (not started automatically; it runs as the
unprivileged `paddock` user, data in `/var/lib/paddock-hub`):

```sh
sudo systemctl enable --now paddock-hub
sudo -u paddock PADDOCK_DB_PATH=/var/lib/paddock-hub/paddock.db paddock hub pairing-code
```

Settings go in `/etc/paddock/hub.env` (`PADDOCK_LISTEN`, `PADDOCK_TAILSCALE`,
`PADDOCK_PUBLIC_DOMAIN`, …; see `go/internal/hub/config`). Pair the admin app
with the printed code, then add machines from the app.

**Backups**: `paddock hub backup` writes an encrypted backup (database, the
hub's key so agents keep trusting it, settings); `paddock hub restore FILE`
on the new machine.

## Recovery: no approved admin Mac left

If the only approved admin Mac is lost or its key is unusable: pair a Mac
again (it shows as pending), then on the hub's machine run
`paddock hub admins reset --approve <its key id>`, and on each machine, as
administrator/root, `paddock agent trust reset --admin-keys <key id>` and
restart the agent. Both need local administrator access, so the hub alone
can never make machines trust a key.
