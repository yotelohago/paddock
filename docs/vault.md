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
every key in the set is an owner (a set from before roles). Wraps and
requests aren't signed: whoever holds the vault key can give it away.

## More admin Macs

A Mac without access adds a request to the document: its key-agreement
public key, signed with its admin signing key. A Mac with the vault open
checks the signature against that Mac's approved admin key and, after a
person clicks Allow, wraps the vault key to it. Admin Macs removed from the
hub lose their wrap on the next save. Removing a wrap doesn't change the
vault key: a removed device may still have the key and copies of what it
saw. For a lost or stolen device, change the key too.

## Changing the vault key

`keyGeneration` (absent: 0) counts key changes. A key change:

- makes a new random vault key and re-seals every item and tombstone with
  it, one revision higher;
- wraps it to every remaining device (their public keys are in their wraps)
  and to a new recovery key, which the user saves again. The passphrase wrap
  is dropped, and the user can set it again;
- increments `keyGeneration`.

From generation 1 on, the wrap additional data ends in `|g<generation>`, and
so does the item additional data. A wrap or item copied from an older
generation doesn't open. Copies of different generations never merge: an app
that still has the old generation open gets a "key changed" error on its next
save, locks, and opens the vault again (if it still can). Generation 0 keeps
the original binding, so vaults written before this field existed open
unchanged.

Both are AES-256-GCM with a random nonce and the additional data
`paddock.vault.item.v1|<vault id>|<item id>|<meta or secret>|<revision>`, so
the hub can't swap parts between items, or roll an item back to an older
revision, without the Mac noticing.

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
generation, the wraps and the requests: enough to ask for access, or to open
the vault with the recovery key on a new device. Its saves can only add or
replace its own access request and add its own `secureEnclave` wrap. The hub
applies those to the stored document and ignores the rest of the device's
copy. It may also withdraw its own pending request (for example when it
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
(and its request), audited as `vault.removeOwnAccess`. Nothing else of its
copy is applied.

The static admin token (`PADDOCK_ADMIN_TOKEN`) isn't a device: it's the hub
owner's credential and keeps full access, like every other admin endpoint.

This blocks a device that kept the vault key in memory from reading items
saved later. It doesn't undo what the device already read. For a lost
device, change the vault key.

After every save the hub sends a `vault.changed` event to the admin apps:
the revision, who saved it (an admin key id), and how many devices are asking
for access. The apps then fetch the vault again. When a save adds a new
access request, the hub also notifies its notification channels (see
[notifications](notifications.md)). The apps record the removal of a device's
access and key changes in the audit log (`POST /api/v1/vault/events`,
actions `removeAccess` and `changeKey`), along with reveal, copy and use.
