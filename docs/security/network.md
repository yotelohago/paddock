# Network

```mermaid
flowchart LR
    subgraph Machines
        A1[Agent<br/>macOS / Linux / Windows]
        A2[Agent]
    end
    subgraph Admins
        M[Paddock app<br/>admin Mac]
    end
    H[(Hub<br/>port 8080 TLS)]
    A1 -- "WebSocket over TLS<br/>outbound only" --> H
    A2 -- "WebSocket over TLS" --> H
    M -- "HTTPS + WebSocket<br/>signed commands" --> H
    H -. "optional, off by default" .-> T[Tailscale coordination]
    H -. "optional, public mode only" .-> L[Let's Encrypt]
```

## Connections

| From | To | Port | Protocol | When |
|---|---|---|---|---|
| Agent | Hub | 8080 (`PADDOCK_LISTEN`) | WebSocket over TLS (HTTPS for enrollment) | Always: one long-lived connection per agent |
| Admin app | Hub | 8080 | HTTPS + one WebSocket for live updates | While the app runs |
| Hub | — | — | — | **The hub never connects to agents or Macs** |
| Hub | Tailscale coordination servers | 443 | HTTPS / DERP | Only after an admin turns Tailscale on; impossible with `PADDOCK_OFFLINE=on`. Never Tailscale's log servers (see below) |
| Hub | Let's Encrypt | 443 out, 443 in | ACME TLS-ALPN-01 | Only in public mode (`PADDOCK_PUBLIC_DOMAIN`); refused with `PADDOCK_OFFLINE=on` |
| Hub | LAN | 5353 UDP | mDNS (Bonjour) | Announces itself on the local network unless `PADDOCK_BONJOUR=off`, through the OS's own mDNS service (mDNSResponder on macOS, Avahi on Linux, the built-in DNS-SD API on Windows 10+); a loopback-only hub is not announced on the LAN |
| Agent | the machine itself (127.0.0.1 / ::1) | ports you choose | TCP connect | Only for port checks in alarm rules; never other hosts |

Agents need **no inbound ports**. Firewalls only need to allow agents and
admin Macs out to the hub's port.

The hub's Tailscale node runs with Tailscale's "no logs, no support" mode
(`TS_NO_LOGS_NO_SUPPORT`): it never uploads its logs to log.tailscale.com.
Side effect: a tailnet with **network flow logs** turned on refuses nodes in
that mode, so the hub can't join such a tailnet (Tailscale reports an error
in the app's Tailscale status). Turn flow logs off for the tailnet, or reach
the hub another way.

## Traffic volume

A heartbeat is a few hundred bytes every 15 seconds per machine; an
inventory is tens of kilobytes every few hours. The hub pings each
WebSocket every 30 seconds so load balancers with a 60-second idle timeout
keep the connections open.

## Load balancers and proxies

See [corporate TLS](../corporate-tls.md): TCP passthrough (keeps key
pinning), a corporate certificate on the hub, or TLS ended at the load
balancer with the hub on `PADDOCK_TLS=off`.
