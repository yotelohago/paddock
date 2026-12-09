# Security policy

Paddock runs as root on the machines it manages, so security reports are taken
seriously.

## Reporting a vulnerability

Please **don't open a public issue**. Report it privately through GitHub:
**Security → Report a vulnerability** on this repository (private vulnerability
reporting). Include the affected version or commit, the impact, and the steps
to reproduce it.

You'll get an acknowledgement within a few days. Please give us reasonable time
to fix the issue before you disclose it publicly.

## Design notes

- Agents pin the hub's TLS public key, on every address the hub has.
- Commands are signed by admin keys held in the Secure Enclave of the admin's
  Mac. Agents check the signature, the target, the time window and replay
  protection before running anything. A compromised hub can't run commands.
- Tokens are stored as salted hashes. Tokens and scripts are never logged.
- Nothing is sent to anyone but your own hub. There's no telemetry.
