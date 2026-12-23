# Updating agents

An admin can update a machine's agent to a newer Paddock release from the
app. It is a signed command (`updateAgent`), like a script or a reboot: the
admin approves it with Touch ID or their password, and the agent checks the
signature before doing anything.

## What the admin signs

The app picks the release file for the machine and signs exactly that file:

```json
{
  "version": "v0.4.0",
  "url": "https://github.com/yotelohago/paddock/releases/download/v0.4.0/paddock_0.4.0_arm64.deb",
  "sha256": "9b34…b75f",
  "artifact": "paddock_0.4.0_arm64.deb"
}
```

The SHA-256 comes from the release's `checksums.txt` (`checksums-msi.txt`
for the Windows installers), the same file `install.sh` checks. The app
shows the version, the file and the start of its hash before asking for the
signature.

## What the agent checks

Before downloading, the agent refuses the command when:

- it can't update itself (see [which agents can](#which-agents-can-update-themselves));
- the URL isn't exactly
  `https://github.com/yotelohago/paddock/releases/download/<version>/<artifact>`
  (no other host, repository, path, query or plain HTTP);
- the version isn't a release tag (`vX.Y.Z` or `vX.Y.Z-pre`), or isn't newer
  than the running agent: the same version and downgrades are refused;
- the file isn't the one for this machine's install method and
  architecture (a `.deb` for a dpkg install, the universal tarball on a Mac…);
- the hash isn't 64 lowercase hex characters, or the args have extra fields.

It then downloads the file over HTTPS (redirects only to HTTPS, at most
256 MB, 15 minutes) into a folder only root / SYSTEM can read
(`<state dir>/update`), and **checks the SHA-256 before using the file in
any way**. A mismatch removes the download and installs nothing.

## How each install is updated

| Install (`agentInstall.kind`) | Release file | How |
|---|---|---|
| macOS LaunchDaemon (`macosService`) | `paddock_X.Y.Z_darwin_universal.tar.gz` | The new binary is unpacked next to `/Library/Application Support/Paddock/bin/paddock`, must answer `paddock version` with the new version, then replaces the old one with an atomic rename (the old one stays as `paddock.previous`). The agent reports the result, then re-executes itself. |
| Linux tarball (`tarball`) | `paddock_X.Y.Z_linux_<arch>.tar.gz` | The same, for the running binary (e.g. `/usr/local/bin/paddock`). |
| Debian/Ubuntu package file (`deb`) | `paddock_X.Y.Z_<arch>.deb` | `dpkg -i`, run by a transient systemd timer unit (`paddock-agent-update`) two seconds later, once the result is reported, so the package's own restart of `paddock-agent` doesn't interrupt it. Its output: `journalctl -u paddock-agent-update`. |
| RPM package file (`rpm`) | `paddock_X.Y.Z_<arch>.rpm` | `rpm -U`, the same way. |
| Alpine package file (`apk`) | `paddock_X.Y.Z_<arch>.apk` | `apk add --allow-untrusted` (the hash was checked instead), in its own session; output in `/var/lib/paddock/update/install.log`. |
| Windows MSI (`msi`) | `paddock_X.Y.Z_windows_<arch>.msi` | `msiexec /i … /qn /norestart`, started detached after the result is reported. The MSI stops the service, upgrades it and starts it again; enrollment in `%ProgramData%\Paddock` is kept. Log: `%ProgramData%\Paddock\state\update\msiexec.log`. |

The command succeeds once the install is under way; the machine then shows
the new **agent version** when the agent reconnects (seconds later). If the
version doesn't change, the install failed: the old agent keeps running, and
the log above says why. The next agent start removes the downloaded file
(installer logs are kept).

Rolling back on macOS or a tarball install: `paddock.previous` is the
previous binary; move it back over `paddock` and restart the agent. Package
installs roll back with the package manager and the older release file.

## Which agents can update themselves

Every agent reports `agentInstall` in its inventory (machine summary
`summary.agentInstall`): the install method, the release-file architecture,
whether it can update itself and, if not, why. Agents older than this
feature don't report it; update them once by hand (`install.sh`, the
package, or the MSI).

| Install | Updates itself? |
|---|---|
| `macosService`, `deb`, `rpm`, `apk`, `tarball`, `msi` | Yes |
| `packageRepo` (installed from the apt/dnf/zypper repository) | No: `apt upgrade` / `dnf upgrade` keep it current, and a file installed beside the repository would fight it |
| `container` (agents before 0.6.1) | No: newer agents report how they were installed instead, see below |
| `readonly` | No: a read-only agent has no command runner, so it can't change the machine, itself included. Reinstall it with the newer release |
| `dev` (`…-dev`, snapshots, the app's debug builds) | No: update from source |

### Agents inside containers

From 0.6.1, an agent inside a container (Docker, Podman, LXC/Incus,
systemd-nspawn, a dev container such as Codespaces, Gitpod or ONA) is
treated like any other install: what decides whether it can update is how it
was installed (`deb`, `rpm`, `apk`, `tarball`) and whether it can replace its
binary, not the container. It reports `container: true` so the app can say:

- **Updatable**: the binary is writable. With systemd or OpenRC running
  inside (LXC, Proxmox containers) the service manager restarts it as on a
  VM. Without one (a plain `docker run`, a dev container) the agent installs
  the package itself and restarts into the new binary, keeping its process.
- **A note**: if the container is later recreated from its image, the image's
  version comes back; update the image too.
- **Not updatable**: a read-only container (`--read-only`) or a binary
  mounted from the host. Update the image, or the host.

Nothing restarts an agent in a container without a service manager when the
container itself restarts: start it again with `paddock agent run` (for a dev
container, in its start command, e.g. `postStartCommand`). `install.sh`
starts it in the background for you when it finds no service manager.

### Through a proxy

When the agent can only reach the network through a proxy (Tailscale in
userspace mode inside a container, a corporate proxy), save it with
`install.sh --proxy http://localhost:1055`, `paddock agent enroll --proxy …`
or later `paddock agent proxy URL` (`--clear` to remove). `http://`,
`https://` and `socks5://host:port` work. The agent uses it for its hub and
for release downloads, so updates work too; it stays in `agent.json` (mode
0600, since a proxy URL may hold a password) and is never sent to the hub.
The public IP lookup never goes through it: it must see the machine's own
address. Without a saved proxy, `HTTPS_PROXY` from the environment applies.

## Security notes

- The hub can't start an update: like every command, it needs an admin's
  signature, and the agent verifies it. A compromised hub can't change the
  URL or hash (they're inside the signed batch), only withhold the command.
- The agent downloads only from this project's GitHub releases, and only the
  file whose hash the admin signed. A compromised release download (or a
  network attacker) can't substitute a file. A malicious release published
  by the project itself would still be installed if an admin chose it: that
  is the same trust as installing it by hand.
- Nothing is run through a shell: installers get an argument list.
- The audit log records each update as `commands.create` with kind
  `updateAgent`, the version and file in its summary and the full args.

## Lab testing

Release builds only accept the GitHub URL. To try the flow against a local
server (a Lima VM in `scripts/lab.sh`, a throwaway hub), build both versions
with `-tags updatetest` and set the test server at build time:

```sh
go build -tags updatetest -ldflags "-X github.com/yotelohago/paddock/go/internal/agent.Version=0.9.0 \
  -X github.com/yotelohago/paddock/go/internal/protocol.testUpdatePrefix=https://192.0.2.1:9443/download/ \
  -X github.com/yotelohago/paddock/go/internal/agent.testUpdateCA=$(base64 < ca.pem | tr -d '\n')" ./cmd/paddock
```

Never ship such a build.
