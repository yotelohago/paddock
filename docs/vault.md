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

## More admin Macs

A Mac without access adds a request to the document: its key-agreement
public key, signed with its admin signing key. A Mac with the vault open
checks the signature against that Mac's approved admin key and, after a
person clicks Allow, wraps the vault key to it. Admin Macs removed from the
hub lose their wrap on the next save (the vault key itself isn't changed: a
removed Mac may still have copies of what it saw).

Both are AES-256-GCM with a random nonce and the additional data
`paddock.vault.item.v1|<vault id>|<item id>|<meta or secret>|<revision>`, so
the hub can't swap parts between items, or roll an item back to an older
revision, without the Mac noticing.

## Storage and sync

The hub keeps the document as an opaque blob with a revision
(`GET`/`PUT /api/v1/vault`, `If-Match`). Two Macs saving at once: the second
gets `412`, fetches, merges per item (the higher revision wins; deletions
are kept as tombstones) and saves again.
