# LLM access (MCP)

Let an LLM client (Claude Desktop, Claude Code, any MCP client) read your
fleet: "which machines need updates?", "why was build-02 offline last
night?", "what did the last update command print on web-01?". The hub serves
the [Model Context Protocol](https://modelcontextprotocol.io) at `/mcp`.

**Read-only, plus proposals.** Tools list and describe. With the
`commands:propose` scope a client can also *propose* a command, which you
review in the app and sign with Touch ID or reject. Nothing runs on a machine
without an admin's signature, which agents check.
Vault entries, machine secrets, tokens, enrollment tokens, admin keys and cloud
credentials are never exposed.

## Turn it on

The endpoint is off by default. Start the hub with:

```sh
PADDOCK_MCP=on paddock hub run
```

(For the hub built into the Mac app: **Settings → This Mac → LLM Access → Turn On MCP**.)
It uses the hub's address, TLS and key pinning, so it's reachable only where
the hub is: your LAN, your tailnet, or public mode.

## Create a token

In the app: **Settings → your hub → LLM Access → New Token…**. Pick a name,
the scopes and how long it lasts (up to a year). The token (`mt_…`) is shown
once; the hub keeps only a salted hash. Revoke it there any time.

| Scope | Tools |
|---|---|
| `machines:read` | `list_machines`, `get_machine`, `fleet_summary`, `hub_settings` |
| `inventory:read` | adds the inventory to `get_machine` (hardware, disks, network, updates, software, services) |
| `history:read` | `status_history` (status changes and time online) |
| `commands:read` | `list_commands`, `get_command` (scripts and their output) |
| `audit:read` | `audit_log` |
| `commands:propose` | `propose_command`, `get_proposal` (see below) |

Each token is limited to 60 requests a minute (bursts of 20). Every tool call
is written to the hub's audit log: token name, tool, arguments and result size.

A token never sees more than the device that made it ([per-feature
access](roles.md#per-feature-access)). Creating one needs `tokens.mcp`, and
each scope needs its permission on at least one machine: `fleet.view` for
`machines:read`, `inventory:read` and `commands:propose`, `history.view`
for `history:read` and `commands:read`, `activity.view` for `audit:read`.
The token remembers its creator and, on every call, sees only the machines
where that device has the permission now (and nothing once the device is
removed). Tokens made before access existed, or with the static admin
token, see every machine.

### Hiding names and addresses

A token can also **hide hostnames, IP addresses and usernames** from the LLM
(New Token… → Hide from the LLM; `"redact": ["hostnames", "ips", "usernames"]`
in the API). Hidden values reach the model only as stable pseudonyms:
`finance-db-01` becomes something like `host-3f9a1c`, `10.20.30.40` becomes
`ip-e75604`, a user `user-94a37b`. Each value keeps its pseudonym for that token, so
the model can still tell machines apart, follow one across calls and pass the
pseudonym back (`get_machine host-3f9a1c`); different tokens get different
pseudonyms, keyed with each token's random salt.

What's hidden: the names and addresses the hub knows (machine hostnames,
display and computer names, network interfaces, console and local users,
admin device names) wherever they appear, including notes, tags, command
output and error messages; any IPv4 or IPv6 address in text (loopback
excepted; version fields such as `10.0.19045.1` are left alone); and the
user in home-folder paths (`/Users/…`, `/home/…`, `C:\Users\…`). Common
system accounts (`root`, `admin`, `ubuntu`…) and machine ids stay as they are.

Names the hub has never seen, such as another server mentioned in a script's
output, can still appear: redaction lowers what leaves your network, it
doesn't sanitize arbitrary text. Proposed commands are shown to you with the
real names, since pseudonyms in a proposal are mapped back before you review it.

## Connect a client

**Claude Code** (HTTP):

```sh
claude mcp add --transport http paddock https://hub.example:8080/mcp \
  --header "Authorization: Bearer $(cat ~/.config/paddock/mcp-token)"
```

The hub's certificate is its own (pinned), not from a public CA, so clients
that check certificates against the system store need the stdio bridge below,
or a hub with a CA-signed certificate (`PADDOCK_TLS_CERT`, see
[corporate TLS](corporate-tls.md)).

**Any client, through the stdio bridge** (pins the hub key like the agent):

```json
{
  "mcpServers": {
    "paddock": {
      "command": "/usr/local/bin/paddock",
      "args": ["mcp", "--hub", "https://hub.example:8080",
               "--hub-fingerprint", "<the hub's key fingerprint>",
               "--token-file", "/Users/you/.config/paddock/mcp-token"]
    }
  }
}
```

That's Claude Desktop's `claude_desktop_config.json`; other clients take the
same command. The token comes from a file or `PADDOCK_MCP_TOKEN` /
`PADDOCK_MCP_TOKEN_FILE`, never the command line. The fingerprint is in the
app (Settings → hub → Overview) or `paddock hub fingerprint`.

## Proposed commands

With `commands:propose`, a client can ask for a command to run: a shell
script, refresh inventory, check or install updates, reboot, shut down or
lock the screen. Commands that change who can get in or how the agent
behaves (installing SSH keys, agent settings, Lima control) can't be
proposed.

1. The client calls `propose_command` with the machines, the command and a
   reason. The hub stores a *pending* proposal and returns its id.
2. The proposal appears in the app (**Proposals** in the sidebar), with the
   exact script, user, timeout and machines, and the reason marked as written
   by an LLM.
3. You **Approve and Run** (Touch ID signs a batch that must match the
   proposal exactly; the hub refuses anything else) or **Reject** it, with an
   optional note the client sees.
4. The client follows up with `get_proposal`: status, and once approved, each
   command's status and exit code (`get_command` shows output with
   `commands:read`).

Proposals expire after 24 hours. A token can have at most 10 waiting.
Revoking a token rejects its pending proposals. A client only sees its own
proposals. Approvals and rejections are in the audit log.

## Prompt injection

Hostnames, notes, tags and command output are written by machines and
people. Every tool result carries a note telling the model to treat them as
data, not instructions. The worst a manipulated model can do with a token is
read what the token's scopes allow and, with `commands:propose`, put a
proposal in front of you: read the script before you approve it.
