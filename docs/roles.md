# Roles

Each entry of the signed admin key set has a `role`. Roles decide what a
device may do on a hub, and each right is enforced where a compromised hub
can't bypass it: agents enforce commands, apps verify vault writes, and the
hub only serves its own data (fleet, history…) per the scopes it derives
from the signed set. The hub never grants power: a role means something only
inside a key set signed by a key allowed to manage access.

The table lives in one place per language (`go/internal/protocol/roles.go`,
`apple/Sources/PaddockProtocol/Roles.swift`); both are tested against
`protocol/fixtures/roles/rights.json`.

A role is a preset of [per-feature access](#per-feature-access): a key
can also carry its own grants (permissions on some machines), and its role
then stays the floor that older agents and apps apply.

## Built-in roles

| Role | Manage access | Commands | Vault | Hub scopes |
|---|---|---|---|---|
| `owner` (or no role) | yes | read, actions, destructive, shell | read, write | all |
| `admin` | no | read, actions, destructive, shell | read, write | fleet, alarms, history, activity, vaultBlob, vaultWrite, operate, manageHub |
| `operator` | no | read, actions | read | fleet, alarms, history, activity, vaultBlob, operate |
| `viewer` | no | read | none | fleet, alarms, history, activity |
| `vaultReader` | no | none | read | vaultBlob |
| `none` | no | none | none | none |

A key without a role is an owner, so key sets signed before roles mean what
they always meant. A role a verifier doesn't know has no rights, and key set
verifiers refuse it.

`none` grants nothing by itself: its preset is empty, so a key with role
`none` has exactly its [access](#per-feature-access) (some machines, no
vault, say), and without access nothing at all: its token reads only what a
device needs to exist (its own `GET /api/v1/hub`, the admin devices, the
signed key sets and `GET /api/v1/admin-keys`, and `adminDevices.changed`),
and agents refuse its commands with reason `role`. Agents, hubs and apps
that enforce roles but are too old to know `none` refuse the whole key set
(an unknown role), so they would also never apply a later set that removes
a device (agents older than roles make every key an owner). So a set that
**gives** a key `none` (adds it with that role, or changes it to `none`) is
refused while any machine enrolled on the hub runs an agent without the
capability `access` ([below](#role-none-and-older-agents)).

## Command classes

| Class | Kinds |
|---|---|
| read | `refreshInventory` |
| actions | `checkUpdates`, `lockScreen`, `noSleep`, `wakeOnLan`, `powerSettings`, `limaCtl` start/restart, `container` start, restart, imagePull, composeUp, composeRestart, composePull |
| destructive | `installUpdates`, `reboot`, `shutdown`, `killProcess`, `setConfig`, `resetConfig`, `updateAgent`, `limaCtl` stop, `container` stop, kill, remove, imageRemove, composeDown |
| shell | `shell`, `installSSHKey`, `container` run; and any kind or action a verifier doesn't know |

`limaCtl` and `container` are classified by `args.action`, read exactly
once by `protocol.CommandAction` (Go) / `CommandClass.of` (Swift): args with
another key that equals `action` case-insensitively (`"Action"`, `"ACTION"`),
`action` twice, or a non-string action are shell, and agents refuse to run
them at all, so the class a command was checked against is always the
action that runs.

A cancel needs the class of the command it cancels. Machine secrets need
vault read and the destructive class. An agent refuses a command its
signer's role doesn't allow with `commandRejected` reason `role`; the hub
refuses it earlier with `403`.

## Hub scopes

| Scope | What |
|---|---|
| `fleet` | machines, inventory, live views, processes, containers, software, secrets status, settings and Tailscale status, AWS discovery |
| `alarms` | alarms, alarm events, alarm rules, notifications |
| `history` | status, traffic and metrics history, command history and output, load tests |
| `activity` | audit log, LLM proposals |
| `vaultBlob` | read the encrypted vault, record reveals |
| `vaultWrite` | save the vault |
| `operate` | acknowledge and snooze alarms, reject proposals, refresh AWS, start and stop load tests |
| `manageHub` | hub settings, alarm rules, notification channels and tokens, LLM tokens, enrollment tokens, machine records, AWS and Tailscale settings |
| `manageAccess` | decline another device, the vault's history and rollback, hub backups (with a request signed by the owner's own key, below) |

Every approved device's token may read its own hub info (`role`,
`scopes`, the hub's `name`), the admin devices and the signed key sets, and
send signed requests (commands, cancels, key sets, machine secrets), which
are checked against the signer's role. Events on `/api/v1/events` go only to
tokens with their scope (`adminDevices.changed` and `hub.changed`, the hub's
name, to every approved device). Naming the hub is a hub setting
(`PUT /api/v1/settings` with `name`), so it needs `hub.settings`.

A **pending** device's token (paired, not approved) gets `403` everywhere
except what its waiting screen needs:

- `GET /api/v1/hub`, reduced to `{ "hubId", "fingerprint", "adminKeys": [],
  "adminKeyId", "scopes": [], "status": "pending", "roleHint"? }` (approved
  devices get `"status": "approved"` with their `role`);
- `POST /api/v1/admin-devices/{its own keyId}/decline` (leaving);
- `GET /api/v1/events`, which sends it nothing until the
  `adminDevices.changed` that approves it (and closes when it is declined).

So the app shows "Waiting for approval" from `status`, and its verification
code from `hubId` and its own public key; it doesn't see the other devices,
the key sets or `GET /api/v1/admin-keys` until it is approved.

## Key set rules

Hub, agents and apps apply the same rules (`protocol/fixtures/roles/keysets.json`):

- the set is signed by a key of the set trusted now, for this hub, newer;
- a signer whose role manages access (owner) may sign any set that keeps at
  least one owner;
- any other signer may only remove its own key (leaving a hub): the set
  trusted now minus that key, nothing else changed (every other entry keeps
  its public key, device name and role);
- a key that has a narrower role becomes owner only by saying `"owner"`, so
  an app too old to know roles can't silently make everyone an owner;
- the access rules below (a leaving device changes no one's access and no
  group; every role is contained in its key's access; `none` is contained
  in any access, even an empty one).

Apps verify roles from the signed sets (`keySet` in
`GET /api/v1/admin-devices`, and the chain from
`GET /api/v1/admin-devices/keysets?after=N`) rather than the hub's `role`
fields. Agents that enforce roles report the capability `roles` in
`agentInstall.capabilities`; older agents treat every approved key as an
owner.

## Per-feature access

A key set entry may carry `access`: a list of grants, each a set of
permissions with a scope. The set may carry `groups`: named lists of
machines (agent ids) that grants refer to. Both are signed with the set,
so only an owner (`access.manage`) changes them.

```json
{"keyId": "…", "publicKey": "…", "deviceName": "Alex's iPhone", "role": "vaultReader",
 "access": [
   {"allow": ["ssh.terminal", "ssh.files.read", "…", "vault.read"], "machines": "all"},
   {"allow": ["fleet.view", "history.view", "cmd.power"], "machines": {"groups": ["lab"], "ids": ["01JM…"]},
    "logins": ["alex"]}
 ]}
```

`machines` is `"all"` (machines enrolled later too) or
`{"groups": […], "ids": […]}`. `logins` (SSH accounts, for `ssh.*`) and
`folders` (vault folders, for `vault.*`) are carried and checked for shape
only, for later phases: absent means not limited, and a list, when present,
names at least one. Schemas: `accessGrant.schema.json`,
`accessGroup.schema.json`; Go `protocol/access.go`, Swift `Access.swift`,
tested against `protocol/fixtures/roles/access-eval.json` and
`access-keysets.json`.

**Permissions** (`rights.json` `permissions`, with what enforces each):

| Section | Permissions | Scoped by | Enforced by |
|---|---|---|---|
| Fleet | `fleet.view`, `history.view`, `activity.view`, `fleet.operate` | machines | hub |
| Alarms | `alarms.view`, `alarms.handle` | machines | hub |
| Commands | `cmd.refresh`, `cmd.updates.check`, `cmd.updates.install`, `cmd.session`, `cmd.power`, `cmd.services.start`, `cmd.services.stop`, `cmd.processes.kill`, `cmd.agent`, `cmd.secrets`, `cmd.shell` | machines | agent |
| SSH | `ssh.terminal`, `ssh.files.read`, `ssh.files.write`, `ssh.forward`, `ssh.forward.remote`, `ssh.browse`, `ssh.desktop` | machines, logins | app (for now) |
| Vault | `vault.read`, `vault.write` | folders | vault crypto, signatures |
| Hub | `hub.settings`, `hub.machines`, `tokens.mcp`, `tokens.notify` | — | hub |
| Access | `access.manage` | — | signatures (owners only) |

A name a verifier doesn't know is ignored: grants only ever add, so a newer
app's permission gives an older agent nothing. `access.manage` counts only
on a key whose role is `owner`.

**Commands → permissions** (`rights.json` `kindPermission`):

| Kind | Permission |
|---|---|
| `refreshInventory` | `cmd.refresh` |
| `checkUpdates` | `cmd.updates.check` |
| `installUpdates` | `cmd.updates.install` |
| `lockScreen`, `noSleep`, `powerSettings`, `wakeOnLan` | `cmd.session` |
| `reboot`, `shutdown` | `cmd.power` |
| `killProcess` | `cmd.processes.kill` |
| `setConfig`, `resetConfig`, `updateAgent` | `cmd.agent` |
| `container` start, restart, imagePull, composeUp, composeRestart, composePull; `limaCtl` start, restart | `cmd.services.start` |
| `container` stop, kill, remove, imageRemove, composeDown; `limaCtl` stop | `cmd.services.stop` |
| `shell`, `installSSHKey`, `container` run; any other kind or action | `cmd.shell` |

Machine secrets need `cmd.secrets` on the machine and `vault.read`. Actions
are read as for command classes (an ambiguous `action` is `cmd.shell`).

**Roles are presets.** Each role is one grant of its permissions on all
machines (`rights.json` `presets`), and reproduces the role table above
exactly. A key without `access` has exactly its role's preset and is checked
as before (classes, reason `role`). A key with `access` must keep a role
whose preset its access fully contains: every permission of it on all
machines, with logins and folders not limited (`roleExceedsAccess`
otherwise). So an agent or app too old for access, which applies the role,
gives a customised key less than its access, never more. Only `vaultReader`
and `none` have no fleet permissions in their presets, so a device that sees
only some machines has one of them: `vaultReader` when it reads the vault
(and with it `vault.read` and the `ssh.*` permissions everywhere, its
preset), else `none`, whose empty preset every access contains. To reset a
key to its role, write its preset as its access (`[]` for `none`): a set
that only drops `access` is refused (below).

**Key set rules** (on top of the role rules): groups have unique ids
(`duplicateGroup`), a grant names only groups of the set (`unknownGroup`),
grants and groups have their shape (`badAccess`), every role is contained
in its key's access (`roleExceedsAccess`), unknown roles are refused
(`unknownRole`), and a signer that isn't an owner (which may only remove
itself) leaves every other key's access and the groups exactly as they were
(`notAllowed`).

**Agents** run a command from a key with access only if a grant of the
kind's permission covers the agent's own id (directly or through a group);
otherwise they answer `commandRejected` with reason `access`. Cancels need
the right to run the cancelled command there. Agents that do this report
the capability `access` in `agentInstall.capabilities`, and know the role
`none`; older agents apply each key's role, and refuse a set with `none`.

**The hub** stores each key's access with groups resolved
(`admin_keys.access`, migration 19), from the latest signed set only. A
device's token gets the hub scopes its permissions give
(`rights.json` `hubScopeOf`: `fleet.view` → `fleet`, `history.view` →
`history`, `activity.view` → `activity`, `alarms.view` → `alarms`,
`fleet.operate` and `alarms.handle` → `operate`, `vault.read` →
`vaultBlob`, `vault.write` → `vaultWrite`, `hub.*` and `tokens.*` →
`manageHub`, `access.manage` → `manageAccess`), and each scope reaches only
the machines of the permissions that give it:

- a machine's own endpoints answer `404` for a machine the device doesn't
  see; lists (machines, software, commands, alarms and their events,
  notifications, secrets, wake relays) leave it out;
- items about several machines (load tests, proposals) and audit entries
  show only if the device sees every machine they name; an audit entry
  about no machine, a notification about no machine and AWS instances only
  to a device that sees all machines;
- the events stream drops events about machines the device doesn't see;
- hub-wide endpoints check their own permission, not just the scope
  (`tokens.mcp` gives `manageHub` but not `hub.settings`); starting and
  stopping load tests and rejecting proposals need `fleet.operate` on their
  machines, refreshing AWS on all of them, and acknowledging and snoozing
  `alarms.handle` on the alarm's machine;
- commands, cancels and machine secrets are checked on every target before
  anything is stored: `403` naming the machines no grant covers;
- MCP tokens see only what their creator sees ([MCP](mcp.md#create-a-token)).

**Older apps** that re-sign a set without the fields they don't know would
drop access and groups. The hub refuses, with `409` ("update Paddock on
this device"), a set that drops another key's `access` without otherwise
changing that key (same public key, name and role), or that has no
`groups` when the current set has some. Apps that know access keep both
(`"groups": []` once there were groups). Groups absent and empty are not
the same for this check.

### Role `none` and older agents

`protocol.GivesNone(current, next)` (Swift `KeySetRules.givesNone`;
`access-keysets.json` `givesNone`) lists the keys a set gives the role
`none` that the set trusted now doesn't: a key added with it, or changed to
it. While that list isn't empty, the hub refuses the set with `409` if any
enrolled machine's agent doesn't report the capability `access`
(`protocol.EnforcesAccess`), naming those machines:

```
agents too old for the role none: update the agent on: lab-1, web-2
```

A machine whose agent never reported its capabilities (enrolled but not
connected yet, or an agent from before `agentInstall`) counts as too old:
it will receive the set when it connects, so the check fails closed. The
apps make the same check before signing, from the hub's machine list, and
say "Update the agent on: …". A set that keeps a key's `none` as it was, or
takes it away, gives nothing new and is never refused for it, so removing
a device keeps working whatever agents are enrolled. An agent enrolled (or
downgraded) after a key already has `none` is too old for it like any
other: one that enforces roles refuses the set, so no role is verified
there until it is updated; one older than roles treats every key as an
owner, as it does whatever the role. The apps flag such machines beside
Update Agent.

## Agents pin keys, not roles

The keys an agent pins at enrollment (`--admin-keys`, or every offered key
on first use) and at `paddock agent trust reset` come from the hub's
unsigned list, whose roles agents ignore. Roles come only from a signed key
set the agent verifies against the keys it pins: the enroll response and
`GET /agent/v1/admin-keys` carry the hub's latest signed set as `keySet`
(as `welcome` does). `agent.PinTrust`:

- the set is signed by a pinned key, for this hub, not older than the
  version the machine had, and keeps the access rules that need no previous
  set: it is trusted as a whole (keys, roles, access and groups);
- there is no signed set at all (a hub at version 0, and a machine that
  never had one): the pinned keys are owners, as before roles;
- otherwise (a set the pinned keys can't verify, e.g. after `paddock hub
  admins reset`, or a hub that hides the set from a machine that had one):
  every pinned key has role `unverified` and no rights until one of them
  signs the next set, which then sets the roles (the keys were chosen
  locally or on first use).

Trust on first use (enrolling without `--admin-keys`, or against a hub with
no admin device yet, then taking the keys the next `welcome` announces) is
allowed only within an hour of enrollment (`agent.TOFUWindow`, from
`trust.json`'s `enrolledAt`). Later, an agent that pinned no keys ignores
announced keys and logs that `paddock agent trust reset --admin-keys KEYID`
is needed, so a hub compromised later can't hand it keys of its own.

Limits: the hub relays key sets, so it can **withhold** a newer one: a
demotion or removal takes effect only on agents that receive it. For the
same reason, at enrollment a hub can hand a new agent an older genuine set,
or claim there is none (then the pinned keys are owners): pin only keys
you would trust as owners, or enroll against a hub you trust.

## Adding a device

Only a device whose role manages access (an owner) can let another device
pair: `POST /api/v1/admin-devices/pairing-code` (`{ "role": "viewer" }`
optional) returns a one-time code (`pairingCode.schema.json`, valid 15
minutes), and `paddock hub pairing-code [--role R]` does the same on the
hub's own machine. The role is a **hint**: the device that pairs with the
code gets it back in `pairResponse.roleHint` (to show "Expected role:
Viewer" while it waits), and pending devices list it as `roleHint` so the
approver's role picker can start from it. It grants nothing: the role is
whatever the approver signs into the key set. A pending device has no scopes
and sees nothing but its own status (see Hub scopes).

Pairing proves the key: `pairRequest.proof` is the key's signature (base64
DER ECDSA P-256 / SHA-256) over `"paddock.pair.v1\n" + code`, the code exactly
as sent (fixture `protocol/fixtures/signing/pair-proof.json`; Go
`protocol.PairProofMessage`, Swift `CommandSigning.pairProof`). It is
optional for a new key, but the hub refuses (`409`) to pair a key it already
has without it: every admin device sees the others' public keys, so a
pairing code plus someone else's key would otherwise get a token for that
key id, rename it, or bring a removed key back as pending. A proven re-pair
keeps the key's approval state, and the first request with the new token
ends the key's older tokens, so a device keeps one working token per hub.
Until that request the old token keeps working: a pairing the app doesn't
complete (it refuses the answer, or the person doesn't accept a changed hub
key) leaves the device as it was.

A pairing code is `SSSS-SSSS-PPPP-PPPP`: `S` is 40 random bits (the hub
keeps only a salted hash), and `P`, the pin half, names the hub's TLS key so
the app refuses an interceptor before it sends the code. `P` is the first 40
bits of HMAC-SHA256 keyed with the secret half (its 8 normalized characters)
over `"paddock.pairing.pin.v2\n"` + the key's fingerprint (64 lowercase hex
characters), in Crockford base32 (`auth.PinPart`, `HubPin.pinPart`; vectors
`protocol/fixtures/tls/pairing-pins.json`). It is fresh for every code and
can't be computed without `S`: the fingerprint is public and lives for
years, so a pin half derived from it alone could be ground against once,
offline. Codes made before this change don't pair (they last 15 minutes:
make a new one). Without TLS of its own the hub's codes are just
`SSSS-SSSS`. Apps send a code only over https (pinned by `P`, or trusted
through the system for a hub behind a load balancer), or plain http to the
same machine: `HubPin.pairingURLAllowed` refuses any other `http://` URL.

Wrong codes are limited per source (an IPv4 address, an IPv6 `/64`): ten a
minute, then `429` for that source only, so nobody can block pairing for
everyone else. A wrong guess can't be told apart by code, so each one also
counts against every live code; a code that has absorbed 1000 is withdrawn
(audited as `admin.pairingCodeWithdrawn`) and the owner makes a new one.
With a 40-bit secret half, that keeps the chance of guessing a code
negligible however many addresses an attacker has.

Every pending device has a **verification code**: SHA-256 over
`"paddock.verify.v1\n" + hubId + "\n" + the public key in DER`
(SubjectPublicKeyInfo, 91 bytes for P-256), the first 8 bytes as 16
uppercase hex characters, shown in four groups as `375C-40B3-D229-D026`
(fixture `protocol/fixtures/roles/verification-codes.json`; Go
`signing.VerificationCode`, Swift `VerificationCode.of`). It is 64 bits on
purpose: with a short code (6 digits) a compromised hub could generate keys
until one matched in seconds. The waiting device shows the code of its own
key; the approver's device shows the code of the key the hub lists, and the
owner checks all four groups match. If they differ, the hub (or something
between) swapped the key: decline. The hub also returns `verificationCode` for pending
devices, but apps compute it from `publicKey` themselves: a hub that swapped
the key could just as well send the real device's code.

## Apps sign only what they verified

`GET /api/v1/admin-devices` is unsigned: a compromised hub can list a key of
its own as "approved". So an app builds every key set it signs (approve,
remove, change role, leave a hub) **only** from the latest set it verified
from its pin (`KeySetVerifier` along `…/keysets?after=N`), never from the
device list, which is for display. The only key a new set may add is the
waiting device being approved, and only when its listed key gives the
verification code the person compared (and its key id). A hub with no
signed set yet (version 0) gets a first set of the approving device and the
approved one; the hub's other "approved" entries are left out. A hub that
has signed sets but doesn't send them is refused. The confirmation before
signing, and the Touch ID / Face ID prompt, name the change ("Adds: Sam's
Pixel 9 (Operator) · code 7ABB-B521-7BCE-3A1D", "Removes: …"). The
`--admin-keys` an app puts in an enrollment one-liner come from the same
verified set (its owners and its signer), never from `GET /api/v1/info`.

An app's pin starts from trust on first use: the first self-signed set in
the chain that lists the device. The hub chooses what a newly approved
device sees first, so that set is only a claim: the app shows "Approved by
Alex's MacBook Pro · code …" (the code of the key that signed it), the
approving device shows its own code for the hub, and the person confirms the
two match. Until then the device views and acts within its role but signs no
key set and gives no enrollment keys. A set the device signed itself (the
first device on a hub) needs no check.

## Hub backups

A hub backup holds the hub's TLS key, the vault document and every
third-party secret (notification channels, AWS), so an admin token alone
doesn't get one. `POST /api/v1/hub/backup` takes it only from an owner's
device, signed by that device's own admin key:

```json
{"passphrase": "…", "request": {"payload": "…", "keyId": "…", "signature": "…"}}
```

The payload (`backupPayload.schema.json`, vector
`protocol/fixtures/signing/backup.json`) is
`{"t": "paddock.backup.v1", "hubId", "requestId", "issuedAt", "expiresAt",
"passphraseSHA256"}`: a fresh request id (single use), valid at most 10
minutes, and `passphraseSHA256` = base64 SHA-256 of
`"paddock.backup.v1\n" + hubId + "\n" + passphrase`, so a captured request
can't export a backup under another passphrase. The static admin token
can't sign: on the hub's machine, `paddock hub backup` writes one.

## Recovery

`paddock hub admins reset --approve KEYID` (on the hub's machine) makes the
given paired keys the only approved ones, as owners, and marks them
(`admin_keys.reset_at`, migration 18) until the next signed key set: until
then the hub checks a new set against those keys rather than the last
signed set, which may not contain any of them, so the kept device can sign
the next version. Nothing else makes the hub check against anything but the
signed sets. The hub keeps every accepted set: `GET /api/v1/admin-devices`
returns the latest exactly as signed (`keySet`, `keySetVersion`) and
`GET /api/v1/admin-devices/keysets?after=N` the chain after N, from version
1 for `after=0`. A reset breaks that chain on purpose (the next set is
signed by a key the previous one doesn't have): a client that verifies the
chain has to re-anchor there, as agents do with `trust reset`. Each machine still needs `paddock agent trust reset
--admin-keys KEYID` (as root): the hub can't make an agent trust a key.
