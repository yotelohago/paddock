# Paddock

[![CI](https://github.com/yotelohago/paddock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/yotelohago/paddock/actions/workflows/ci.yml)
[![Release](https://github.com/yotelohago/paddock/actions/workflows/release.yml/badge.svg)](https://github.com/yotelohago/paddock/releases)

Self-hosted fleet monitoring and remote commands for Macs and Linux machines.
A small **agent** on each machine reports status and inventory to a **hub**
that you run yourself. There's no cloud service in between and no telemetry.

> **Status: beta.** Packages for Linux, macOS and Windows are on
> [GitHub Releases](https://github.com/yotelohago/paddock/releases). Interfaces
> may still change before 1.0.

## What it does

- **Live status**: online, sleeping, restarting, unresponsive and offline, with
  idle time, logged-in user, load, memory pressure and disk.
- **History**: agents buffer data while the hub is down and send it once it's
  back, so gaps get filled in.
- **Inventory**: hardware, OS, pending updates, FileVault/disk encryption,
  sharing and SSH settings, Lima VMs, Homebrew.
- **Remote commands that only you can sign**: shell scripts, update checks and
  installs, reboot and shutdown. Every command batch is signed with an admin
  key that is kept in the Secure Enclave of the admin's Mac. Agents run nothing
  without checking that signature, so even a compromised hub can't run
  commands on your machines.
- **Ways to reach the hub**:
  - **LAN**: found automatically with Bonjour/mDNS.
  - **Tailscale**: the hub joins *your own* tailnet with tsnet.
  - **Any VPN**: point agents at the hub's address.
  - **Public URL**: a Let's Encrypt certificate and rate limits.
  - **Pinned key**: on every address, agents check the hub's TLS key against
    the one they pinned.

## Components

| Path | What |
|---|---|
| `go/` | The `paddock` binary: `paddock hub …` and `paddock agent …` (Go, one static binary per OS/arch) |
| `protocol/` | JSON Schemas and fixtures: the wire format between agents, hub and clients |
| `apple/` | Swift packages: `PaddockProtocol` (models) and `PaddockSigning` (Secure Enclave command signing) |
| `scripts/` | Development loop, a real-systems lab (Lima VMs, Docker/Podman), protocol validation |

The admin apps (Mac, iPhone, Windows, Linux, Android) are separate,
closed-source products built on this repository's protocol and Swift packages.
Their downloads are on this repository's releases, next to the agent and hub.

- **Mac:** `Paddock-X.Y.Z.dmg` on the
  [latest release](https://github.com/yotelohago/paddock/releases/latest). The
  betas aren't notarized yet: macOS blocks the first open, so open it once,
  then click **Open Anyway** in System Settings → Privacy & Security.
- **Windows:** `Paddock-X.Y.Z-windows-x64.msi`. It isn't code-signed yet, so
  SmartScreen warns: click **More info → Run anyway**.
- **Linux:** `Paddock-X.Y.Z-linux-x64.deb` / `.rpm`, or `-linux-arm64.deb` / `.rpm`.
- **Android:** `Paddock-X.Y.Z-android-universal.apk`. Allow installs from
  your browser or file manager when Android asks.
- **iPhone:** not published yet.

Every installer has a `.sha256` file next to it to check the download.

Releases also carry `paddock-update.json` and `paddock-update.json.sig`: every
installer's name, size and SHA-256, signed with the Paddock release key
(Ed25519, key id `1abac081d6ed2fab`, public key
`gjRlHfx0/fVBqTf2IT+6QH8dNyHc75G+AO1CwXdtf+A=`). The apps update themselves
only from a release whose manifest that key signed, and only to the exact
file it lists; a release without one is just announced. The format, the
checks in order and the conformance cases every app runs are in
[protocol/fixtures/update](protocol/fixtures/update/README.md), with a
reference implementation in `go/internal/appupdate`.

## Install

Security review (data inventory, threat model, network, hardening):
[docs/security](docs/security/README.md).

Corporate certificates, load balancers that end TLS, CA trust instead of
key pinning: [docs/corporate-tls.md](docs/corporate-tls.md).

Hub in a container (distroless, non-root, `PADDOCK_OFFLINE=on` for sites
without internet): [docs/container.md](docs/container.md).

LLM access over MCP (Claude Desktop, Claude Code; off by default): read-only, plus commands an LLM proposes and you sign:
[docs/mcp.md](docs/mcp.md).

See [docs/install.md](docs/install.md): a one-line installer for Linux and
macOS, deb/rpm/apk packages, a Windows MSI, and how to run a hub.
Updating agents from the app (a signed command pinned to the release file's
SHA-256): [docs/agent-updates.md](docs/agent-updates.md).

## Build and run

Requires Go (see `go/go.mod`).

```bash
cd go && go build -o .bin/ ./cmd/paddock

# Hub (HTTPS on :8080 with a self-generated, pinned key; data next to the DB)
PADDOCK_DB_PATH=/var/lib/paddock/paddock.db go/.bin/paddock hub run
go/.bin/paddock hub fingerprint      # the key agents pin
go/.bin/paddock hub pairing-code     # one-time code for an admin app
go/.bin/paddock hub backup           # encrypted backup: database, hub key, settings
go/.bin/paddock hub restore FILE     # on the new host, with the hub stopped

# Agent (as root), with an enrollment token from an admin
sudo go/.bin/paddock agent enroll --hub https://hub.example:8080 --token et_… --hub-fingerprint <fp> --admin-keys <ids>
sudo go/.bin/paddock agent run
```

Hub settings come from environment variables, for example `PADDOCK_LISTEN`,
`PADDOCK_DB_PATH`, `PADDOCK_TAILSCALE`, `PADDOCK_PUBLIC_DOMAIN` and
`PADDOCK_BONJOUR`. See `go/internal/hub/config`.

## Development

```bash
cd go && go test ./... && go vet ./...
cd apple && swift test
python3 scripts/validate-protocol.py protocol    # needs `pip install jsonschema`
scripts/dev.sh 20                                # hub + 20 fake agents
scripts/lab.sh up && scripts/lab.sh enroll       # real agents in tiny Lima VMs and containers
```

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[Apache License 2.0](LICENSE).
