# LLM access (MCP)

Let an LLM client (Claude Desktop, Claude Code, any MCP client) read your
fleet: "which machines need updates?", "why was build-02 offline last
night?", "what did the last update command print on web-01?". The hub serves
the [Model Context Protocol](https://modelcontextprotocol.io) at `/mcp`.

**Read-only.** Tools list and describe; nothing can run on a machine, because
every command still needs an admin's Touch ID signature, which agents check.
Vault entries, machine secrets, tokens, enrollment tokens, admin keys and cloud
credentials are never exposed.

## Turn it on

The endpoint is off by default. Start the hub with:

```sh
PADDOCK_MCP=on paddock hub run
```

(For the hub built into the Mac app, add `PADDOCK_MCP=on` to its environment.)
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

Each token is limited to 60 requests a minute (bursts of 20). Every tool call
is written to the hub's audit log: token name, tool, arguments and result size.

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

## Prompt injection

Hostnames, notes, tags and command output are written by machines and
people. Every tool result carries a note telling the model to treat them as
data, not instructions. The worst a manipulated model can do with a token is
read what the token's scopes allow; it can't change anything.

## Not yet

- Proposed commands (`propose_command`) that you review and sign in the app.
- Per-token redaction of user names, addresses and hostnames.
