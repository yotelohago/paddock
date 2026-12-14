# Machine secrets

Give a server the passwords, keys and tokens its services need, straight from
the admin app's vault, without a separate secrets server and without the hub
being able to read them. (SPEC §26; not a general secrets API: dynamic
database credentials, PKI and leases belong in OpenBao/Vault or Infisical.)

## How it works

1. Each agent (except read-only ones) creates two HPKE key pairs and reports
   the public halves: **X-Wing** (ML-KEM-768 + X25519, post-quantum) and
   **X25519**.
2. In the app you choose a vault item, the machines, a file name, who may
   read the file, and optionally a service to restart. The app encrypts the
   value **separately for each machine** (X-Wing on macOS 26 and later,
   X25519 on older macOS), binding each ciphertext to the hub, machine, name
   and version, and signs a bundle listing each machine's ciphertext digest
   with your Secure Enclave key (Touch ID).
3. The hub checks the signature and digests, stores the bundle and relays it.
   It can't decrypt anything, and it can't substitute a ciphertext of its own.
4. The agent checks the signature against its pinned admin keys, refuses
   older versions (no rollback), decrypts and writes the file atomically.
   It keeps the encrypted bundle, so the file comes back after a reboot even
   if the hub is down.

## Where the files are

| OS | Folder | Permissions |
|---|---|---|
| Linux | `/run/paddock/secrets/<name>` (RAM only) | 0400, owned by the chosen user (default root) |
| macOS | `/var/run/paddock/secrets/<name>` (cleared at boot, rewritten by the agent) | 0400, owned by the chosen user |
| Windows | `%ProgramData%\Paddock\secrets\<name>` | SYSTEM, Administrators, read for the chosen user |

Formats: **file** (the value as is, e.g. a TLS key or a password) or **env**
(`NAME="value"`, for systemd `EnvironmentFile=` and similar).

Example systemd unit:

```ini
[Service]
EnvironmentFile=/run/paddock/secrets/app.env
# or read a file directly:
ExecStart=/usr/bin/myapp --db-password-file /run/paddock/secrets/db-password
```

## Rotate and remove

A new version re-encrypts and replaces the file (restarting the chosen
service if you set one). Removing the secret sends a signed removal; the
agent deletes the file. The app shows per machine which version is in place.

## What the hub can't do

- read a value (it holds ciphertext only);
- deliver a value of its own, move a ciphertext to another name or machine,
  or roll a secret back to an older version;
- remove a secret without an admin signature.
