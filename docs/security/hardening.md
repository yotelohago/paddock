# Hardening guide

A checklist for a locked-down deployment. Each item names the setting.

## Agents

- [ ] **Use the read-only agent** where you only need monitoring:
      `install.sh --read-only`, the `paddock-readonly` packages, or the
      `paddock-readonly_…msi`. The command runner isn't compiled in.
- [ ] **Pin the admin keys at enrollment**: always pass `--admin-keys`
      (the app's Add Machine command does). Without it, the agent trusts the
      hub's keys at first contact.
- [ ] **Pin the hub** (`--hub-fingerprint`) or trust your CA (`--hub-ca`).
      Agents (and `paddock mcp`) refuse a plain `http://` hub URL, which
      would send their token in clear, unless the hub is on the same
      machine (`localhost`, `127.0.0.1`, `::1`).
- [ ] **Short-lived enrollment tokens**: the app's default is one machine
      and 2 hours; raise the count only for a batch you're installing now.
- [ ] **Deploy with your tools**: the MSI properties (`HUB_URL`,
      `ENROLL_TOKEN`, `HUB_FINGERPRINT`/`HUB_CA`, `ADMIN_KEYS`), or
      `/etc/paddock/enroll.env` before installing the package. The token is
      deleted after use.
- [ ] **Keep the token out of the process list** on machines other people
      log in to: `--token-file` or `PADDOCK_ENROLL_TOKEN` rather than
      `--token`, `ENROLL_TOKEN_FILE` rather than `ENROLL_TOKEN` for the MSI,
      and `install.sh --values-file` rather than its flags (see
      [Install](../install.md#keeping-the-token-out-of-the-process-list)).

## Hub

- [ ] **`PADDOCK_OFFLINE=on`** where the hub should never reach the
      internet: no Tailscale, no Let's Encrypt, not even from an admin app.
- [ ] **Leave `PADDOCK_ADMIN_TOKEN` unset**: pairing codes don't need it,
      and it can't sign commands anyway. If you need it for automation,
      provide it as a file (`PADDOCK_ADMIN_TOKEN_FILE`). The hub ignores it
      when `PADDOCK_PUBLIC_URL` is set without public mode: behind your own
      reverse proxy every request comes from the proxy, so the hub can't
      refuse it from the internet the way public mode does.
- [ ] **Run the container image** (distroless, non-root, no shell) with a
      read-only root filesystem, dropped capabilities and `/data` on a
      volume. See [containers](../container.md).
- [ ] **Keep TLS on** (`PADDOCK_TLS`, default on), or terminate it at your
      load balancer as described in [corporate TLS](../corporate-tls.md).
- [ ] **Restrict the hub's port** to the networks agents and admin Macs
      come from.
- [ ] **Back up regularly** with an encrypted backup (`paddock hub backup`
      or Export Backup in the app); store the passphrase separately. The
      hub's key is in the backup: whoever restores it can be your hub.
- [ ] **Set retention** for command history and the audit log (hub
      Settings → History) to match your policy; 0 keeps everything.
- [ ] **Watch the audit log** (Settings → Hubs → Audit): pairings,
      approvals, rule changes, removals.

## Admin Macs

- [ ] **FileVault on**, managed by MDM, with a password or Touch ID.
- [ ] **Approve each admin Mac deliberately** (Settings → Hubs → Admins);
      remove Macs that are lost or replaced. Removal is signed by another
      admin and pushed to every agent.
- [ ] **Keep at least two approved admin Macs**, so losing one doesn't need
      the recovery procedure.

## Monitoring Paddock itself

- [ ] `GET /healthz` (process) and `GET /readyz` (database) for your load
      balancer or uptime checks; the container has a built-in health check.
- [ ] Hub logs are JSON on stdout (or `PADDOCK_LOG_FILE`); they never
      contain tokens.
- [ ] Keep agents and hub on the same release line; `install.sh --version`
      pins a version for staged rollouts.
