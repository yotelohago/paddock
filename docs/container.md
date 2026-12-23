# Running the hub in a container

The hub image is distroless and runs as a non-root user (65532). It contains
only the `paddock` binary: no shell, no package manager.

```
ghcr.io/yotelohago/paddock-hub:<version>     # linux/amd64, linux/arm64
```

Everything the hub keeps (database, its TLS key, settings, Tailscale state)
is in **/data**. Put it on a volume and back it up; losing the hub key means
every agent has to enroll again.

## Docker

```sh
docker run -d --name paddock-hub --restart unless-stopped \
  -p 8080:8080 -v paddock-data:/data \
  ghcr.io/yotelohago/paddock-hub:0.3.0

# Pair the admin app with a one-time code, and read the hub's key fingerprint:
docker exec paddock-hub /paddock hub pairing-code
docker exec paddock-hub /paddock hub fingerprint
```

The image has a `HEALTHCHECK` (`paddock hub healthcheck`, which asks the hub's
own `/readyz` over its pinned key).

## Docker Compose

```yaml
services:
  hub:
    image: ghcr.io/yotelohago/paddock-hub:0.3.0
    restart: unless-stopped
    ports: ["8080:8080"]
    volumes: ["paddock-data:/data"]
    environment:
      PADDOCK_OFFLINE: "on"
      PADDOCK_ADMIN_TOKEN_FILE: /run/secrets/admin_token # optional
    secrets: [admin_token]
volumes:
  paddock-data:
secrets:
  admin_token:
    file: ./admin_token # readable by uid 65532 (e.g. chmod 0444)
```

## Kubernetes

One replica (the hub keeps SQLite on its volume), a PersistentVolumeClaim
for /data, and the probes on the hub's endpoints:

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata: { name: paddock-hub }
spec:
  serviceName: paddock-hub
  replicas: 1
  selector: { matchLabels: { app: paddock-hub } }
  template:
    metadata: { labels: { app: paddock-hub } }
    spec:
      securityContext: { runAsNonRoot: true, runAsUser: 65532, fsGroup: 65532 }
      containers:
        - name: hub
          image: ghcr.io/yotelohago/paddock-hub:0.3.0
          ports: [{ containerPort: 8080 }]
          env:
            - { name: PADDOCK_OFFLINE, value: "on" }
            - { name: PADDOCK_ADMIN_TOKEN_FILE, value: /secrets/admin_token }
          volumeMounts:
            - { name: data, mountPath: /data }
            - { name: secrets, mountPath: /secrets, readOnly: true }
          readinessProbe: { httpGet: { path: /readyz, port: 8080, scheme: HTTPS } }
          livenessProbe: { httpGet: { path: /healthz, port: 8080, scheme: HTTPS } }
          securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
      volumes:
        - name: secrets
          secret: { secretName: paddock-hub, defaultMode: 0444 }
  volumeClaimTemplates:
    - metadata: { name: data }
      spec: { accessModes: [ReadWriteOnce], resources: { requests: { storage: 1Gi } } }
```

Expose it with a **TCP passthrough** (a `LoadBalancer` Service or an NLB) so
agents and the app see the hub's own key and their pin keeps working. Behind
a TLS-terminating proxy, set `PADDOCK_TLS=off` and see the corporate TLS
notes in the README.

## Settings

Every setting is an environment variable, and every one can also come from a
file: `PADDOCK_X_FILE=/path` reads `PADDOCK_X` from that file (Docker and
Kubernetes secrets, a mounted Secrets Manager value). The variable wins if
both are set. If a `*_FILE` can't be read, the hub refuses to start and says
why (usually: the file isn't readable by uid 65532).

| Variable | Default | |
|---|---|---|
| `PADDOCK_LISTEN` | `:8080` | address to listen on |
| `PADDOCK_DB_PATH` | `/data/paddock.db` | the data directory is its folder |
| `PADDOCK_OFFLINE` | off | `on`: the hub never goes online. Tailscale and public mode (Let's Encrypt) are off and can't be turned on, not even from an admin app |
| `PADDOCK_TLS` | on | `off` behind a TLS-terminating proxy |
| `PADDOCK_ADMIN_TOKEN` | — | optional static admin token (≥ 16 characters); pairing codes don't need it. Refused from the internet in public mode, and ignored altogether when `PADDOCK_PUBLIC_URL` is set without public mode (behind your own reverse proxy the hub can't tell internet requests from local ones) |
| `PADDOCK_BONJOUR` | off in the image | LAN announcement; not useful in a container network |
| `PADDOCK_LOG_LEVEL` | `info` | logs are JSON on stdout |
| `PADDOCK_UNRESPONSIVE_AFTER`, `PADDOCK_OFFLINE_AFTER` | `45s`, `120s` | when a silent machine turns unresponsive / offline |

## What the hub connects to

Nothing on the internet unless you turn it on:

- **Agents connect to the hub**, not the other way round (one outbound TCP
  connection per agent).
- **Tailscale** only when an admin signs in to it from the app (or
  `PADDOCK_TAILSCALE=on`); impossible with `PADDOCK_OFFLINE=on`.
- **Let's Encrypt** only in public mode (`PADDOCK_PUBLIC_DOMAIN`); refused
  with `PADDOCK_OFFLINE=on`.
- No update checks, no telemetry, ever.
