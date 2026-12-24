# CLAUDE.md — Paddock (agent, hub, protocol)

Self-hosted fleet management (status, inventory, signed remote commands) for Macs and Linux machines. This repository is the open-source core. The admin apps are developed separately and depend on `protocol/` and `apple/` here. Code comments that cite "SPEC §n" refer to the maintainers' design spec, which is kept privately.

## Components
- `protocol/` – JSON Schemas + fixtures. Authoritative wire format.
- `go/` – Go module `github.com/yotelohago/paddock/go`: single `paddock` binary (`cmd/paddock`) with `agent` and `hub` subcommands, plus `cmd/fake-agent`.
- `apple/` – Swift package: `PaddockProtocol` (shared models) and `PaddockSigning` (Secure Enclave signing).

## Commands
```bash
cd go && go test ./... && go vet ./...
cd go && GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./...   # Linux code must stay cross-compilable
scripts/dev.sh 20                       # hub + 20 fake agents (hub data: ~/Library/Application Support/Paddock-dev-hub)
scripts/lab.sh up && scripts/lab.sh enroll   # real-systems lab: tiny Lima VMs + Docker/Podman containers with real agents
scripts/lab.sh status | stop | destroy
scripts/dev-agent.sh install | update | status | logs | uninstall   # this Mac's agent as a LaunchDaemon (the user runs it: needs sudo)
go/.bin/paddock agent collect --dir /tmp/pdk   # real inventory from this Mac, no root needed
python3 scripts/validate-protocol.py protocol   # fixtures vs JSON Schema (pip install --require-hashes --only-binary :all: -r scripts/requirements-protocol.txt)
cd apple && swift build && swift test
scripts/secret-scan.sh --all && scripts/secret-scan-test.sh   # secret scanner over the tree, and its tests
```

## Rules
- **Public repository**: never commit secrets, tokens, keys, hub data (`*.db`, `hub-tls.*`, `hub-identity.json`, `tailscale/`, `acme/`), personal names, real IP addresses or hostnames. Fixtures use example data (`alex`, `192.0.2.x`, `example.com`).
- **Protocol changes**: update `protocol/schema`, add/adjust fixtures, then update both the Go structs and the `PaddockProtocol` Swift models in the same change. Go and Swift tests must decode every fixture. The admin app depends on these models: keep changes backward compatible or coordinate them.
- Swift 6 with strict concurrency, and no third-party Swift dependencies unless approved. Go uses the standard library plus approved deps: `github.com/coder/websocket`, `modernc.org/sqlite`, `tailscale.com` (tsnet), `github.com/godbus/dbus/v5`, `golang.org/x/crypto` (acme). Ask before adding anything else.
- **Security**: never build shell command lines by string interpolation. Use argv arrays, and temp files for scripts. Never log tokens or script bodies. Hash tokens at rest. Agents must never run a command without verifying its signed batch.
- **Privacy**: no telemetry, analytics or calls to any service other than the user's own hub (and the optional GitHub Releases update check). Never use the author's Tailscale account, API keys or OAuth apps; tsnet always joins the user's own tailnet.
- Never run destructive command kinds (reboot, shutdown, installUpdates, root shell with side effects) on the developer's Mac in tests: use the agent `Hooks`, fakes, or the Lima VMs.
- The agent must not require TCC permissions (Screen Recording, Accessibility, Full Disk Access) on macOS.
- Status logic lives only in the hub's `status` package, with a fake clock for tests. Clients display what the hub computes.
- Platform-specific agent code lives in `go/internal/platform` (`*_darwin.go`, `*_linux.go`) behind the `Platform` interface; parsers stay OS-agnostic and unit-tested.
- **Secrets**: stage files by name (never `git add -A`, `git add .` or `commit -a`) and read `git diff --cached --stat` before every commit. `scripts/secret-scan.sh` runs as the pre-commit and pre-push hook (`git config core.hooksPath scripts/githooks`, once per clone) and in CI; never bypass it with `--no-verify`. A hit means remove the secret; mark a line `secret-scan:allow` only for documented examples or test vectors. `scripts/secret-scan.public` turns on the public-repository checks (routable addresses, certificate names, and the local deny list). Keep the personal values (names, user names, home paths, host names, private repository names, real LAN/Tailscale/public addresses) in the untracked `.git/info/secret-scan-deny`, one per line; never commit them. Test changes to the scanner with `scripts/secret-scan-test.sh`.
- Prefer small, reviewable commits with clear messages. Ask before deleting files or changing the DB schema.
