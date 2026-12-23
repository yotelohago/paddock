# TLS fixtures

Certificates whose key fingerprints every client must compute the same way
(Go `tlspin`, Swift `PaddockSigning.HubPin`, the Kotlin core). The private keys
were discarded: these certificates can't serve TLS, only be fingerprinted.

| File | Key | Names |
|---|---|---|
| `hub-cert.pem` / `.json` | ECDSA P-256 (a hub's own key) | CN and SAN `hub.example`, `192.0.2.10`, `2001:db8::10` |
| `corp-cert.pem` / `.json` | RSA 2048 (a corporate certificate) | CN and SAN `paddock.corp.example` |

The JSON next to each certificate holds the expected `fingerprint` (hex SHA-256
of the public key: the 65-byte X9.63 point for EC, PKCS#1 DER for RSA) and, for
the hub certificate, the `pinPart` (the 8-character pairing-code half).

## Regenerating

From `go/`:

```bash
PADDOCK_WRITE_FIXTURES=1 go test ./internal/tlspin -run '^TestFixture$'     # hub-cert.*
PADDOCK_WRITE_FIXTURES=1 go test ./internal/tlspin -run '^TestRSAFixture$'  # corp-cert.*
```

Each run makes a new key, so the fingerprint changes: update the tests that
pin it (`apple/Tests/PaddockSigningTests/HubPinTests.swift` and the Kotlin
core's `HubPinTests`). `TestFixture` fails if the hub certificate ever names
anything but the example host and addresses above.

Never copy a real hub's `hub-tls.crt` here: the hub's own certificate carries
the machine's host name and every local address (LAN, Tailscale, global IPv6).
This repository is public; fixtures use documentation names and addresses only
(`*.example`, `192.0.2.0/24`, `2001:db8::/32`).
