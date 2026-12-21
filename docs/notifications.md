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
- The last success or error shows under each channel in the app.

## Privacy and secrets

- The hub talks only to the channels you configure. A hub started with
  `PADDOCK_OFFLINE` sends nothing.
- Tokens, keys, the webhook URL and the SMTP password are stored on the hub
  in `notify.json` (mode 0600, included in encrypted hub backups). The app
  sends them once; the hub never returns them (only which ones are set, and
  for a webhook its host), and they never appear in logs or the audit log.
  Errors name the host, never the webhook URL.
- Changes to channels are in the hub's audit log (names, types, on/off).

API: `GET`/`PUT /api/v1/notify`, `POST /api/v1/notify/test`
(`protocol/schema/notifySettings.schema.json`).
