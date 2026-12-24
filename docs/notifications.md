# Alarm notifications

The hub can send alarms to your phone, your team chat or your inbox the
moment they fire, even while every admin Mac is asleep: the hub sends them
itself. Set them up in the app: **Settings → your hub → Alarms →
Notifications → Add Channel**.

| Channel | What you need |
|---|---|
| **ntfy** | The free [ntfy](https://ntfy.sh) app (iPhone, Android, desktop). The app suggests a random topic; subscribe to it in ntfy. On the public ntfy.sh anyone who knows a topic can read it: keep the random name, add an access token, or run your own ntfy server (http on your LAN is allowed). |
| **Pushover** | A [Pushover](https://pushover.net) account: your user key, and an application token (Your Applications → Create). |
| **Webhook** | **Slack**: an incoming webhook URL. **Microsoft Teams**: a Workflows flow “When a Teams webhook request is received” (Paddock posts an Adaptive Card). **JSON**: any HTTPS endpoint (PagerDuty-style routers, your own scripts). |
| **Email** | An SMTP server with STARTTLS (587) or TLS (465); mail is never sent unencrypted. |

For each channel choose **warnings and critical** or **critical only**, and
whether to also send a message **when the alarm clears**. **Test** sends a
test message right away and shows the result.

A message says what fired, on which machine, since when, and from which hub:

> **Critical: web-01 is low on disk space (8.2% free, limit 10%)**
> web-01 is low on disk space (8.2% free, limit 10%) since Dec 17 14:02 UTC. Paddock hub lab-hub.

The JSON webhook gets the same as fields:

```json
{"source": "paddock", "event": "fired", "severity": "critical", "machine": "web-01",
 "machineId": "01J…", "metric": "diskFreePercent", "value": 8.2, "threshold": 10,
 "title": "Critical: web-01 …", "message": "…", "at": "2026-12-17T14:02:00Z"}
```

## Vault access requests

When a device (an iPhone, another admin Mac) asks for access to the vault,
every enabled channel also gets a message, whatever its severity filter,
so someone with the vault open can allow or deny it:

> **Vault: Alex's iPhone asks for access on lab-hub**
> Alex's iPhone (admin key 5e1f00aa) asks for access to the vault on Paddock hub lab-hub. Open Paddock on a device that has the vault open to allow or deny it.

Only the device's name and a short key id are sent, never anything from
the vault. Turn these off in the hub's settings
(`vaultRequestNotifications: false`).

## Delivery

- Alarms that fire, and (if chosen) clear. Pending, acknowledged and snoozed
  alarms don't send anything.
- Sending never slows the hub's alarm checks: messages are queued and sent
  in the background, with up to three attempts.
- At most 20 messages per channel per minute. If more alarms fire at once
  (a network outage taking many machines offline), the rest are counted
  and one summary follows: “12 more alarm notifications”.
- The last success or error shows under each channel in the app. An HTTP
  error shows its status code only, never the remote's own text.

## Where notifications may connect

Whoever configures a channel chooses its host, so the hub checks every
address it actually dials (after DNS, so a name whose answer changes can't
get round it):

- **Public addresses**: always.
- **This machine, the local network and the tailnet** (loopback,
  `10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`): only when an
  owner turns on the hub setting *Notifications may reach the local network*
  (`notifyLocalNetwork`), for a self-hosted ntfy server or mail relay. An
  admin can't change it.
- **Link-local and cloud metadata addresses** (`169.254/16`, `fe80::/10`,
  `100.100.100.200`, `fd00:ec2::254`), multicast and unspecified addresses:
  never.

Redirects aren't followed: a webhook or ntfy server that answers `3xx` is
an error. A proxy the hub was started with (`HTTPS_PROXY`) is the
operator's choice and is used as configured; what it reaches is then up to
the proxy.

## Privacy and secrets

- The hub talks only to the channels you configure. A hub started with
  `PADDOCK_OFFLINE` sends nothing.
- Tokens, keys, the webhook URL and the SMTP password are stored on the hub
  in `notify.json` (mode 0600, included in encrypted hub backups). The app
  sends them once; the hub never returns them (only which ones are set, and
  for a webhook its host), and they never appear in logs or the audit log.
  Errors name the host, never the webhook URL.
- A stored secret stays with the server it was entered for. Saving a
  channel with another ntfy server, or another SMTP server, port or
  username, drops its ntfy token or SMTP password: enter it again in the
  same save (`secretsSet` shows what the hub kept). Pushover keys only go to
  Pushover, and a webhook's URL is its destination, so editing anything
  else keeps them.
- Changes to channels are in the hub's audit log (names, types, on/off).

API: `GET`/`PUT /api/v1/notify`, `POST /api/v1/notify/test`
(`protocol/schema/notifySettings.schema.json`).

## Send alerts from your scripts

Cron jobs, backup scripts and CI can send their own messages through the
same channels with `POST /api/v1/notify`. Create a token in the app
(Settings → Notifications → Send alerts from your scripts). It is shown
once, starts with `nt_`, and can do exactly one thing: send a message. It
can't read machines, reach the admin API or the MCP endpoint, and like
every hub token only a salted SHA-256 hash of it is stored.

```sh
curl -fsS https://hub.example.com:7443/api/v1/notify \
  -H "Authorization: Bearer $PADDOCK_NOTIFY_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"title":"Backup finished","message":"**nightly** took 4 min","priority":"normal","group":"backups"}'
```

| Field | | |
|---|---|---|
| `title` | required | one line, up to 200 characters |
| `message` | required | up to 4000 characters, plain text or Markdown (rendered by ntfy, Slack and Teams) |
| `priority` | `low`, `normal` (default), `high`, `critical` | `critical` also reaches channels set to critical alarms only |
| `machineId` | optional | the machine it is about; its name is added to the message |
| `group` | optional | e.g. `backups`: an ntfy tag, a `[backups]` title prefix elsewhere |

The answer is `202 {"id":"nf_…","channels":2,"at":"…"}`; `channels` is how
many channels it was queued for (0 still shows it in the apps). Errors:
`400` with the reason, `401` for a missing, revoked or expired token, `429`
with `Retry-After` past 20 messages a minute per token (10 at once).

Every message is recorded in the hub's audit log (`notify.message`, with
the token's name) and shown in the apps' Activity; refusals for the rate
limit are audited at most once a minute. Tokens are listed and revoked in
the same settings screen, which also has a **Send test** button and copyable
curl, shell and Python examples.

API: `POST /api/v1/notify` (notification token), and for admins
`GET`/`POST /api/v1/notify-tokens`, `DELETE /api/v1/notify-tokens/{id}`,
`GET /api/v1/notifications?limit=`, `POST /api/v1/notifications/test`
(`protocol/schema/notifyRequest.schema.json`, `notification.schema.json`).
Live: the `notification.posted` event.
