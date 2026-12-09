#!/bin/zsh
# Local dev loop: run the hub plus N fake agents. Ctrl-C stops both.
#   export PADDOCK_ADMIN_TOKEN=$(cat ~/.paddock-dev-token)  # static token: lets fake-agent enroll
#   The admin app pairs with the printed one-time code (needed to sign commands).
#   scripts/dev.sh [count]
set -euo pipefail
: "${PADDOCK_ADMIN_TOKEN:?set PADDOCK_ADMIN_TOKEN first, e.g. export PADDOCK_ADMIN_TOKEN=\$(openssl rand -base64 32)}"
count=${1:-20}
root=${0:A:h:h}
export PADDOCK_LISTEN=${PADDOCK_LISTEN:-127.0.0.1:8080}
# Hub data (DB, TLS key, Tailscale state) lives outside the repo so it is never committed.
export PADDOCK_DB_PATH=${PADDOCK_DB_PATH:-$HOME/Library/Application Support/Paddock-dev-hub/paddock.db}
mkdir -p "${PADDOCK_DB_PATH:h}"
hub_url="https://$PADDOCK_LISTEN"

cd "$root/go"
go build -o .bin/ ./cmd/...
.bin/paddock hub run &
hub_pid=$!
trap 'kill $hub_pid 2>/dev/null' EXIT INT TERM
# The hub creates its TLS identity on start; read the fingerprint only once it's up.
# (-k only skips CA checks for this local health probe; agents pin the key.)
until curl -skf "$hub_url/healthz" >/dev/null; do sleep 0.2; done
export PADDOCK_HUB_FINGERPRINT=$(.bin/paddock hub fingerprint --raw)
echo "hub up at $hub_url (db: $PADDOCK_DB_PATH)"
.bin/paddock hub fingerprint
# A fresh one-time code to pair the admin app (Settings → Connection → Pair).
.bin/paddock hub pairing-code
echo "starting $count fake agents"
.bin/fake-agent --hub "$hub_url" --count "$count"
