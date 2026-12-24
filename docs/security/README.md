# Paddock security review kit

For the people who approve Paddock in an organization: what it collects,
how it's built to resist a compromised server, what talks to what, and how
to deploy it tightly. Everything here describes the code in this repository;
where a protection depends on a setting, the setting is named.

| Document | Answers |
|---|---|
| [Data inventory](data-inventory.md) | What exactly does the agent read and send? What does the hub store, and for how long? |
| [Threat model](threat-model.md) | What happens if the hub, the network, an agent or an admin's Mac is compromised? |
| [Network](network.md) | Which connections exist, in which direction, on which ports? |
| [Hardening guide](hardening.md) | The settings for a locked-down deployment, as a checklist. |

Also relevant:

- [Corporate TLS](../corporate-tls.md): certificate options and load balancers.
- [Containers](../container.md): the distroless, non-root hub image and offline mode.
- [Security policy](../../SECURITY.md): how to report a vulnerability.

## In one paragraph

Each machine runs an **agent** that opens one outbound connection to your
**hub** and reports status, inventory and the services, files and ports you
asked it to watch. The hub stores that and evaluates alarms. Admins use the
**Paddock app** on a Mac. Anything that changes a machine (a script,
updates, a restart) is **signed on the admin's Mac with a key in its Secure
Enclave, approved with Touch ID**, and every agent checks that signature
against the admin keys it trusts before running it. The hub relays commands
but cannot create, alter or replay them, so a compromised hub can read what
agents report but cannot run anything on your machines. Agents built
**read-only** contain no code to run commands at all.

## Build and release integrity

- Source: Apache-2.0, public. Go modules are pinned in `go.sum`.
- CI on every change: unit, integration and race tests on Linux, macOS and
  Windows; CodeQL code scanning; a secret scan of the tree and of every pushed
  commit (keys, tokens, secret files, compiled binaries), run with the base
  branch's copy of the scanner; the container image is built and started in
  offline mode.
- Workflows pin every action by commit; the container base images are pinned
  by digest and the release tools (GoReleaser, Syft) by exact version.
- Releases: built by GitHub Actions from a tag (GoReleaser) after the tests
  pass, without build caches, into a draft release, with a `checksums.txt`
  (SHA-256) for every artifact and an SBOM (SPDX, syft) per archive. Jobs only
  add to a release while it is a draft; the hub image's `:latest` moves when
  a final release is published. `install.sh` verifies the checksum before
  installing.
- Code signing: macOS notarization and Windows Authenticode signing are
  being set up; until then, verify downloads against `checksums.txt`.
