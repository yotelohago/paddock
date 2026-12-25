# Paddock behind corporate TLS

By default the hub makes its own key and serves it on HTTPS. Agents and admin
Macs **pin that key** (`--hub-fingerprint`): no certificate authority is
involved, and nobody in between can impersonate the hub. Where company
policy wants its own certificates or a load balancer in front, pick one of
three layouts.

| | Hub | Agents trust | Key rotation | Notes |
|---|---|---|---|---|
| **1. TCP passthrough** | default (its own key) | the pin | none | Simplest and strongest. NLB, or a DNS name pointing at the hub. |
| **2. Corporate certificate on the hub** | `PADDOCK_TLS_CERT` / `PADDOCK_TLS_KEY` | the corporate CA (`--hub-ca`), or the certificate's key (pin) | CA trust: nothing to do. Pin: re-pin on every new key | The hub reloads renewed files without a restart. |
| **3. TLS ended at a load balancer** | `PADDOCK_TLS=off` | the corporate CA (`--hub-ca`) | nothing to do | The balancer sees the traffic in clear. Signed commands stay safe: agents verify admin signatures, not the transport. |

## 1. TCP passthrough

Forward TCP to the hub's port (an AWS **NLB** with a TCP listener, a
Kubernetes `LoadBalancer` Service, HAProxy in `mode tcp`). The hub's own
certificate reaches agents unchanged, so the pin keeps working. Nothing to
configure in Paddock.

## 2. A corporate certificate on the hub

```sh
PADDOCK_TLS_CERT=/etc/paddock/hub.crt   # PEM: the certificate, then its chain
PADDOCK_TLS_KEY=/etc/paddock/hub.key    # PEM: RSA or ECDSA key
```

The certificate needs the names agents use (e.g. `paddock.corp.example`) in
its Subject Alternative Names. When the files are renewed, the hub picks
them up within seconds; the log says so (and warns if the key changed).

Enroll agents with the CA instead of a pin:

```sh
sudo paddock agent enroll --hub https://paddock.corp.example:8080 --token et_… --hub-ca system
#   --hub-ca system           the OS trust store (where MDM/GPO installs your corporate root)
#   --hub-ca /path/ca.pem     a CA file; it's copied into the agent's state on enroll
```

Same in the installers: `install.sh --hub-ca system`, `HUB_CA=system` in
`/etc/paddock/enroll.env`, `msiexec … HUB_CA=system`.

An agent that trusts a CA connects only to the address it was enrolled
with, so enroll it with a name the certificate covers. The other
addresses the hub announces (its Tailscale and LAN addresses) are used
only by agents that pin the key
([install](install.md#when-the-hubs-address-stops-working)).

Pinning works too: `paddock hub fingerprint` prints the corporate
certificate's key fingerprint (RSA and ECDSA keys). But a renewed
certificate usually has a new key, and pinned agents then refuse it until
they are enrolled again, so CA trust is the better fit here.

Admin Macs pair as usual; the pairing code checks the certificate's key. If
the key changes later, pair the Mac again (Settings → Hubs → Pair Again).

## 3. TLS ended at a load balancer (AWS ALB, F5, nginx)

The hub runs `PADDOCK_TLS=off` behind the balancer, which presents the
corporate certificate. Agents enroll with `--hub-ca` (as above) against the
balancer's name.

- **WebSockets**: agents and the admin app hold one WebSocket each. ALBs
  support them; nginx needs `proxy_set_header Upgrade $http_upgrade;
  proxy_set_header Connection "upgrade";`.
- **Idle timeouts**: the hub pings every WebSocket every 30 seconds, so a
  60-second idle timeout never cuts them. Set the ALB idle timeout to 120 s
  or more to be safe.
- **Admin Macs** pair with a code without the key half (the hub has no TLS
  of its own) and trust the balancer through macOS's trust store: install
  the corporate root on the Macs (MDM does this already in most companies).
- **Health checks**: `GET /healthz` (process) and `GET /readyz` (database).

What still protects you when TLS ends at the balancer: commands are signed
on the admin Mac (Secure Enclave) and verified by every agent, so neither
the balancer nor the hub can run anything on your machines.
