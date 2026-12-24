# The vault format

The Paddock app keeps connection details, SSH keys and passwords in an
encrypted **vault**. It is encrypted on the admin's Mac; the hub, hub
backups and export files only ever hold the ciphertext below. The code is
[`apple/Sources/PaddockVault`](../apple/Sources/PaddockVault).

## Keys

- **Vault key (VK)**: 256 random bits. Encrypts every item with AES-256-GCM.
- VK is stored only **wrapped**, in one or more ways; any one opens the vault:
  - **Admin Mac** (`secureEnclave`): ECDH between a one-time P-256 key and the
    Mac's Secure Enclave key-agreement key (Touch ID or the login password),
    HKDF-SHA256 (salt: both public keys; info `paddock.vault.device.v1`),
    then AES-256-GCM. Another admin Mac gets its own wrap from a Mac that
    has the vault open; the hub only relays it.
  - **Recovery key** (`recovery`): 256 random bits the user saves at setup,
    written as 13 groups of 4 Crockford base32 characters; HKDF-SHA256
    (salt: the vault id; info `paddock.vault.recovery.v1`).
  - **Passphrase** (`passphrase`, optional): PBKDF2-HMAC-SHA256, 600 000
    rounds, 16-byte random salt.
- Each wrap is authenticated (AES-GCM additional data) with the vault id, its
  kind and, for a Mac, its key id: a wrap can't be moved to another vault.

## Items

Each item has an id, a revision, a timestamp and the admin key id of the Mac
that wrote it; nothing else is visible. Its content is two sealed parts:

- `meta`: kind (connection, SSH key, password, note), the machine it belongs
  to, a label and fields (host, user, public key…). Readable while the vault
  is open.
- `secret`: the private key or password. The app asks for Touch ID again to
  reveal, copy or use it (loading a key into ssh-agent for an hour, through a
  pipe, never a file), and records that in the hub's audit log (which item,
  who, when; never the value).

### Write signatures

Each item record also carries `sig`: the writer's admin key (`updatedBy`)
signs these lines, joined by `\n` (ECDSA P-256/SHA-256, DER, base64):
`paddock.vault.record.v1`, the vault id, the key generation (0 if absent),
the item id, the revision, `updatedAt` in Unix milliseconds, `updatedBy`,
`1` or `0` for deleted, and the hex SHA-256 of the `meta` and `secret` box
strings (empty when absent). Records are stamped in whole milliseconds so
the signature survives encoding. Test vectors:
`protocol/fixtures/vault/record-signatures.json`.

A device applies a record written elsewhere only if it is signed by a key
whose role in the verified admin key set may write the vault
([roles](roles.md)); anything else is kept as it was and reported. Records
without `sig` (written before roles) stay readable, and still merge while
every key in the set is an owner (a set from before roles); deletions never
do (below). Device-list entries are signed the same way (next section).
Wraps and requests aren't signed: whoever holds the vault key can give it
away, so the device list, not the wraps, says who has access.

Every merge, with or without a key set, also checks what the vault key
proves: a record written elsewhere replaces this copy's only if its parts
decrypt (and the meta decodes). A record that doesn't is refused, and when
the vault is opened it is left out of the items and reported
(`unreadableItems`) instead of hiding the rest. If a copy has the same id
twice (only a hub would send that), the newest record that decrypts is kept.

### Deleting items

A deletion is a record with `deleted: true` whose `meta` is an empty
plaintext sealed under the vault key with the item additional data and the
part `tombstone`
(`paddock.vault.item.v1|<vault id>|<item id>|tombstone|<revision>`, plus
`|g<generation>` from generation 1 on), so the signature covers it. A device
applies a deletion made elsewhere only if that box opens, and, with a
verified key set, only if a writer signed it, even in a set of owners only.
The hub can't make a deletion up; a device that can only read can't delete.
Deletions written by apps from before this (no box) aren't applied by newer
apps. Test vectors: `protocol/fixtures/vault/tombstones.json`.

## The device list

A Secure Enclave wrap says nothing trustworthy about who it is for: its
`recipient`, `keyId` and `deviceName` are plaintext the hub can change, and a
hub can add wraps of its own (with a device that still has the vault key,
even working ones). So the document carries `holders`, the vault's own list
of who has access and to which key:

```json
"holders": [
  {
    "keyId": "f910a1a5d3f655e65094e1d1281bf262",
    "revision": 1,
    "updatedAt": "2026-12-23T10:00:00.25Z",
    "updatedBy": "417f2c30990867ca1839e5b6ae927999",
    "sealed": { "box": "…" },
    "sig": "…"
  },
  { "keyId": "9c8b…", "revision": 3, "removed": true, "sealed": { "box": "…" }, … }
]
```

- `sealed` is AES-256-GCM under the vault key with the additional data
  `paddock.vault.holder.v1|<vault id>|<key id>|<revision>|g<generation>|active`
  (or `|removed`), so only a device holding the vault key can write an
  entry, and an entry can't be moved to another device, revision,
  generation or state. An active entry seals the device's own signed access
  request as JSON (keys sorted): `keyId`, `deviceName`, `signingKey`,
  `agreementKey` (X9.63, base64), `requestedAt` (Unix seconds) and
  `signature`, its admin key over
  `paddock.vault.request.v1|<vault id>|<key id>|<agreement key>|<requestedAt>`
  (the request it made, below). Nobody but the device can bind a key to its
  key id. A removal seals an empty plaintext and stays in the list, so no
  merge brings the device's wrap back.
- `sig` is the writer's (`updatedBy`) admin signature over these lines
  joined by `\n`: `paddock.vault.holder.v1`, the vault id, the key
  generation, the key id, the revision, `updatedAt` in Unix milliseconds,
  `updatedBy`, `1` or `0` for removed, and the hex SHA-256 of the box string.
- Entries merge per key id like items: the higher revision wins. A device
  applies an entry written elsewhere only if it opens, its request verifies
  and, with a verified key set, it is signed by a writer, or by the device
  itself about itself: giving its access up, or listing itself with a role
  that reads the vault, but never over an entry another device wrote (a
  removal or a grant is changed only by a writer).
- A Secure Enclave wrap counts only when the list has the device, active,
  with the wrap's `recipient` as its agreement key. Once a vault has a list,
  merges take only such wraps: never one the list doesn't have with that
  key, never one of a removed device (a removal also takes the wrap away).
  A wrap of a device with no entry at all (from an app before the list) is
  still taken for a device this copy has no wrap for, while every key in
  the verified set is an owner; it is never re-wrapped to.
- Names shown for devices with access come from the list
  (`accessList(keySet:)`), with what the vault proves about each one:
  verified, unlisted, wrong key, removed, no wrap, not in the key set, or a
  role that can't read.

Test vectors: `protocol/fixtures/vault/holders.json`.

## More devices

A device without access adds a request to the document: its key-agreement
public key, signed with its admin signing key. A device with the vault open
allows it only if the request verifies and its signing key is the one the
admin key set this device verified itself has for that key id (never the
hub's device list), with a role that reads the vault; the allowing device
must be a writer. Both devices show the request's **access code** and the
person checks they match before clicking Allow: SHA-256 over
`"paddock.vault.access.v1\n" + vault id + "\n"` + the signing public key
(65-byte X9.63) + the agreement public key (65-byte X9.63), the first 8
bytes as 16 uppercase hex characters in four groups (`7F3A-91C2-04BE-D6E5`;
`protocol/fixtures/vault/access-codes.json`). The device asking shows the
code of its own keys, the one allowing shows the code of the request it is
about to grant. Allowing wraps the vault key to the requested key and lists
the device with its request.

Remove Access deletes the device's wrap and request and makes its entry a
removal. Removing access doesn't change the vault key: a removed device may
still have the key and copies of what it saw. For a lost or stolen device,
change the key too.

## Changing the vault key

`keyGeneration` (absent: 0) counts key changes. A key change:

- makes a new random vault key and re-seals every item and tombstone with
  it, one revision higher (records that don't decrypt are left out);
- wraps it to a new recovery key, which the user saves again, and to the
  devices that keep access: those the device list has, active, whose wrap is
  still to the key in their entry, and whose signing key is in the admin key
  set the device changing the key verified, with a role that reads the
  vault. It wraps to the agreement key in each device's own request, never
  to a wrap's `recipient`, and lists them again in the new generation. Every
  other device (removed from the hub, a role without vault read, a wrap the
  list doesn't have or to another key) must ask for access again; the app
  shows who keeps access before the key changes. The device changing the
  key must be a writer and listed itself. The passphrase wrap is dropped,
  and the user can set it again;
- increments `keyGeneration`.

From generation 1 on, the wrap additional data ends in `|g<generation>`, and
so does the item additional data. A wrap or item copied from an older
generation doesn't open. Copies of different generations never merge: an app
that still has the old generation open gets a "key changed" error on its next
save, locks, and opens the vault again (if it still can). The hub refuses
any save whose `keyGeneration` is lower than the stored one (`409`, "from
before a key change"), an app from before this field included: it would
bring the old key back to every device that had it. An app with the new
generation open that is sent an older one gets a "rolled back" error instead,
and doesn't reopen anything (see Rollback). Generation 0 keeps the original
binding, so vaults written before this field existed open unchanged.

Both are AES-256-GCM with a random nonce and the additional data
`paddock.vault.item.v1|<vault id>|<item id>|<meta or secret>|<revision>`, so
the hub can't swap parts between items, or move a part to another revision,
without the Mac noticing.

## Rollback

The hub can serve any copy it ever stored, and each old copy is genuine: an
older generation still opens on a device whose old wrap is in it (and what it
saves there is readable to every device that had the old key, a lost one
included), an older revision of an item brings back an old password or a
deleted key, and an older device-list entry brings back a removed device.
So each device keeps the highest vault id, key generation, and revision of
each item and device entry it has seen (`VaultHighWater`; kept in a file per
hub by `VaultHighWaterFile`), checks every copy it fetches before opening or
merging it, and refuses one that is older: another vault id, a lower
generation, or, in the same generation, a lower revision. A higher generation
starts the marks over; entries a copy doesn't have aren't checked (a
restricted copy has no items). Only copies the hub stored are recorded (one
fetched and accepted, one saved), never unsaved local changes. The marks are
forgotten only when the person sets up a new vault or removes the hub, never
because the hub says there is no vault. A device that never saw the vault
has nothing to compare: it trusts the first copy. Test vectors:
`protocol/fixtures/vault/rollback.json`.

## Vaults from before the device list

Older documents have no `holders` and open as before; nothing has to be
converted at once:

- a device that opens a vault it isn't listed in lists itself on its next
  save, from its own signed request for its own agreement key
  (`addOwnAccess`; it knows that key is its own, it opened its wrap with
  it). The vault's creator and a device that opened the vault with the
  recovery key do the same. Devices that can only read the vault save
  through the hub only their own access changes, which don't include the
  device list yet: they are listed when a writer allows them;
- until a device is listed, its wrap still opens the vault for it, but a
  key change drops it and it asks for access again;
- deletions written by apps from before this aren't sealed, so newer apps
  don't apply them; apps from before it leave `holders` out of what they
  save (newer apps keep their own copy of the list through merges), and the
  wraps they add aren't listed. Update every app.

## Storage and sync

The hub keeps the document as an opaque blob with a revision
(`GET`/`PUT /api/v1/vault`, `If-Match`). Two Macs saving at once: the second
gets `412`, fetches, merges per item (the higher revision wins; deletions
are kept as tombstones) and saves again.

### Devices without access

A paired device that has no wrap in the stored vault (it was never allowed,
or its access was removed) gets the document with `items` empty and
`"restricted": true` (header `X-Paddock-Vault-Access: none`). Fields the hub
doesn't know are left out too. It still sees the vault id, the key
generation, the wraps, the requests and the device list (`holders`, sealed
entries it can't read): enough to ask for access, or to open the vault with
the recovery key on a new device, keep the list and then list itself (see
above). Its saves can only add or
replace its own access request and add its own `secureEnclave` wrap. The hub
applies those to the stored document and ignores the rest of the device's
copy. Its own wrap is applied only on the recovery-key restore path, which
is exactly what the apps send after opening the vault with the recovery key
(or passphrase): the restricted document it was given (items empty, same key
generation, the stored wraps by kind and key id) plus one `secureEnclave`
wrap with its own key id, from a role that reads the vault. With that wrap
the hub also takes the device's own `holders` entry (key id its own), when
the stored list has none for it or the sent one has a higher revision;
every other entry stays as stored. Anything else in such a save means the
wrap isn't applied. The hub can't check the wrap
itself, so after it the device is an ordinary writer: full saves still need
`vaultWrite`, and the apps still verify every record's signature. It may also withdraw its own pending request (for example when it
leaves the hub): it sends the document it was given, with only its own
request removed. The hub checks that nothing else changed (same wraps, the
other requests, items empty or as stored, same key generation) and stores
its own document minus that request, audited as `vault.request.withdraw`.
The request it may withdraw is the one with the key id behind its admin
token, never one named in the body. A save that is none of these is
refused (`403`). Withdraw before removing the device from the hub: its
token stops working then. A device whose wrap a save
removed can't put its own wrap back: it may have kept the vault key, so it
must ask, and a device with access must allow it. The hub remembers those
removals next to the vault. Reads and refused writes from devices without
access are audited (`vault.noAccess`), at most once an hour per device.

Roles: the hub serves the vault only to tokens with the `vaultBlob` scope
and takes full saves only from tokens with `vaultWrite`. A device whose role
reads but can't write (operator, vault reader) may still ask for access and
withdraw its request, as above, and may give up its own wrap: a save
without its `secureEnclave` wrap stores the stored document minus that wrap
(and its request), audited as `vault.removeOwnAccess`, with its own removal
entry (`"removed": true`) in `holders` if the save has a newer one. With
its wrap kept, it may list itself: a save with a newer `holders` entry of its
own stores the stored document with that entry, audited as
`vault.listOwnAccess`. Nothing else of its copy is applied. The hub can't
open the entries (they're sealed under the vault key and signed): it reads
only `keyId`, `revision` and `removed`, and the apps check the rest.

A full save without `holders` (an app from before the device list) keeps
the stored list when its key generation is the stored one; after a key
change the old entries no longer open and are left out.

The static admin token (`PADDOCK_ADMIN_TOKEN`) isn't a device: it's the hub
owner's credential and keeps full access, like every other admin endpoint.

This blocks a device that kept the vault key in memory from reading items
saved later. It doesn't undo what the device already read. For a lost
device, change the vault key.

### History and rollback

The hub keeps the revisions before the current one (the newest 10, at most
32 MB in all) in `vault-history.json`, next to `vault.json`, so a
destructive save (items wiped, wraps removed) can be undone. Owners
(`manageAccess`) list them with `GET /api/v1/vault/history` (revision, when
and by which admin key it was saved, how many items and wraps; never the
documents) and roll back with `POST /api/v1/vault/rollback`
`{"revision": 12}` and `If-Match` the current revision: the kept document is
stored again as a new revision, audited as `vault.rollback`, and the
revision it replaces is kept too, so a rollback can be undone the same way.
A device whose wrap the older document has gets its access back: the
owner's call. A revision from before a key change can't be restored
(`409`), like a save.

After every save the hub sends a `vault.changed` event to the admin apps:
the revision, who saved it (an admin key id), and how many devices are asking
for access. The apps then fetch the vault again. When a save adds a new
access request, the hub also notifies its notification channels (see
[notifications](notifications.md)). The apps record the removal of a device's
access and key changes in the audit log (`POST /api/v1/vault/events`,
actions `removeAccess` and `changeKey`), along with reveal, copy and use.
