# Threat model

## What we protect

1. **Control of the machines**: running scripts, installing updates,
   restarting or shutting down. The most valuable asset by far.
2. **Machine data**: inventory, status, command output (see the
   [data inventory](data-inventory.md)).
3. **Availability of monitoring**: knowing when something is down.

## Trust boundaries

- **Admin Mac**: holds the only keys that can authorize changes, in its
  Secure Enclave; every signature needs Touch ID or the user's password.
- **Hub**: relays and stores. Trusted for availability and for the data it
  receives, **not** trusted to authorize anything.
- **Agent**: trusts commands only when signed by an admin key it already
  trusts, and talks only to its hub (pinned key or your CA).
- **Network**: untrusted. Everything is TLS; agents and the app authenticate
  the hub by its pinned key (or your corporate CA).

## How commands are protected

An admin action becomes a **signed batch**: the command, its target machine
IDs, the hub's ID, an issue time and an expiry, signed with ECDSA P-256 by
the admin's Secure Enclave key. Every agent checks, before running anything:

- the signature, against admin keys it trusts (pinned at enrollment);
- that it is one of the targets, and that the batch is for its hub;
- that the batch isn't expired or from the future (±5 minutes of clock skew);
- that this command ID has never run before (persisted replay cache).

Changes to the set of admin keys are themselves signed by an already trusted
admin key, so the hub can't add its own.

Agent updates are signed commands too (`updateAgent`): the signed batch
carries the release file's exact URL (only this project's GitHub releases)
and SHA-256, and the agent refuses anything else, older versions included
([Updating agents](../agent-updates.md)).

## Scenarios

| If an attacker… | They can | They cannot | Mitigations |
|---|---|---|---|
| **Controls the hub** (or steals its database) | Read everything agents report; delete records; stop alarms; withhold or delay commands; show false data to admins; use the AWS credentials an admin gave it (keep them read-only: the policy the app shows) | Run commands, change admin keys, or make agents trust another key; read the admins' tokens (hashed); read machine secrets or the vault, or deliver a secret of its own (each ciphertext's digest is signed by an admin); get the vault key wrapped to a key of its own, delete vault items, or roll a device back to an older vault copy than it saw ([vault](../vault.md): the device list, sealed deletions, rollback marks) | Signed commands; read-only agents; `PADDOCK_OFFLINE`; encrypted backups; host hardening (see [hardening](hardening.md)) |
| **Is on the network** between agent and hub | Block traffic (agents buffer up to 24 h and resend) | Read or alter traffic; impersonate the hub (pinned key / your CA) | TLS 1.2+, key pinning, CA trust options |
| **Controls one agent's machine** | Send false data for that machine; read its agent token (as root) and impersonate that one machine; read the machine secrets assigned to that machine | Run commands on other machines; read other machines' secrets; read other machines' data; sign anything | Per-machine tokens; revoke by removing the machine; duplicate-agent detection flags a copied identity |
| **Has an admin's Mac** | With the user's password or fingerprint: run commands, like the admin | Sign without Touch ID / password; export the Secure Enclave key | Remove that admin device (another admin re-signs the key set); FileVault and MDM on admin Macs |
| **Runs code as the admin's user on their Mac** | Get AWS credentials for the profiles the app manages through `paddock aws credentials` (the same as reading the AWS CLI's own SSO cache) | Read the vault, sign commands, or sign in to AWS again without the person | The socket is the user's only (0600, peer user checked); sessions renew only while signed in; sign out in the app |
| **Steals an enrollment token** | Enroll a machine of their own until the token expires or is used up | Get commands run anywhere | Single-use, short-lived tokens; new machines are visible in the list and audit log |
| **Steals the static admin token** (only if `PADDOCK_ADMIN_TOKEN` is set) | Read data and change settings and alarm rules | Sign commands | Leave it unset (pairing doesn't need it); refused in public mode |
| **Steals an MCP token** (only if `PADDOCK_MCP=on`) | Read what the token's scopes allow (machines, inventory, history, commands, audit), 60 requests a minute; with `commands:propose`, put up to 10 proposals in front of an admin | Run commands (a proposal runs only as a batch an admin signs, matching it exactly), propose SSH keys or agent config changes, change settings, read the vault or machine secrets | Off by default; scoped, expiring tokens; the review shows the exact script; revoking rejects pending proposals; every call in the audit log ([LLM access](../mcp.md)) |
| **Floods the hub from the internet** (public mode) | Slow its answers for others | Hold connections open indefinitely: request headers have 10 s, bodies a minute, idle connections 2 minutes; one client (an IPv4 address, an IPv6 /64) holds at most 256 connections; 5 requests a second (bursts of 60) and a 15-minute ban after 10 refused credentials; pairing allows 10 wrong codes a minute per client | Put the hub behind Tailscale instead when you can |
| **Ships a malicious update of Paddock** | — | — | Checksums and SBOMs per release; code signing being set up; pin a version for rollouts |
| **Tampers with a release download** (or serves one from elsewhere) when an admin updates agents | — | Get a different file installed: the admin signs the exact GitHub release URL and its SHA-256, the agent accepts only that URL and checks the hash before using the file; downgrades are refused | [Updating agents](../agent-updates.md); read-only, package-repository and container agents don't update themselves |

## Residual risks, stated plainly

- **The hub sees everything agents report**, including command output. Keep
  scripts from printing secrets; restrict who can log in to the hub host.
- **Agents run as root / LocalSystem**, because installing updates and
  restarting need it. If you don't need actions, use the **read-only
  agent**: the command runner isn't in the binary at all.
- **Trust on first use when `--admin-keys` is omitted**: the agent then
  trusts the keys the hub reports at enrollment. The app's Add Machine
  command always includes `--admin-keys`; scripts should too.
- **What a hub can ask for without a signature.** The watch list (which
  services, files and ports to report), process lists and container
  overviews aren't signed: they only read. A hub you don't control can
  therefore learn whether any path it names exists on a machine and how old
  it is (the agent checks paths as root), list processes with their command
  lines (values of options such as `--password=` or `--token`, of
  variables such as `DB_PASSWORD=`, and URL passwords are redacted; a
  secret passed any other way still shows), and
  probe local ports. The agent bounds this work: one heartbeat at a time,
  at most one a second however many watches arrive; a few process or
  container answers at once (the rest are dropped); each file check within
  3 s, never two at once for one path; and no lookups below `/net`,
  `/Network` or another automount point, so a path can't make the machine
  mount a share. On Windows, no lookups of a network share (`\\server\share`,
  device paths, network drives, or a link on the way to one): the agent runs
  as LocalSystem, which would offer the machine's credentials to that server.
- **Command history and the audit log are kept until you set a retention**
  (hub Settings → History); the defaults keep everything.
- **The admin's Secure Enclave key is per Mac**: losing every approved admin
  Mac needs the documented recovery (`paddock hub admins reset` on the hub,
  `paddock agent trust reset` on each machine), which requires
  administrator access to those machines.
