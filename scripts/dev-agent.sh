#!/usr/bin/env bash
# Runs this Mac's Paddock agent as a system service (LaunchDaemon) from the
# current dev build, until real packages exist (M8). Run it as yourself: it
# builds as you and asks for your password (sudo) only for the system steps.
#
#   scripts/dev-agent.sh install      build, install, migrate a foreground dev agent's state, start at boot
#   scripts/dev-agent.sh update       rebuild and restart with the new binary
#   scripts/dev-agent.sh enroll ARGS  enroll (ARGS as in `paddock agent enroll`, e.g. --hub … --token …)
#   scripts/dev-agent.sh status       service state and agent status
#   scripts/dev-agent.sh logs         follow the agent log
#   scripts/dev-agent.sh uninstall [--purge]   stop and remove (--purge also deletes enrollment/state)
#
# install moves the enrollment of an agent you ran in a terminal
# (`paddock agent run --dir DIR`) into the service, so the Mac keeps its
# machine record. It takes it only from your own folder, $PADDOCK_DEV_AGENT_DIR
# or ~/.paddock-dev-agent, and only if you alone can change everything in it:
# the service runs as root and trusts the admin keys in that state, so state
# from /tmp (where any user can plant a folder) is never copied.
#
# Layout (all root-owned, so nothing writable by your user runs as root):
#   /Library/Application Support/Paddock-dev/            agent.json + state/ (enrollment, trust, buffer)
#   /Library/Application Support/Paddock-dev/bin/paddock the installed binary (copied from go/.bin)
#   /Library/LaunchDaemons/com.yotelohago.paddock.agent-dev.plist
#   /Library/Logs/Paddock-dev/agent.log
set -euo pipefail

LABEL=com.yotelohago.paddock.agent-dev
DIR="/Library/Application Support/Paddock-dev"
BIN="$DIR/bin/paddock"
PLIST="/Library/LaunchDaemons/$LABEL.plist"
LOGDIR=/Library/Logs/Paddock-dev
LEGACY="${PADDOCK_DEV_AGENT_DIR:-$HOME/.paddock-dev-agent}"
OLD_TMP=/tmp/pdk # earlier versions ran the foreground agent here
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

die() { echo "error: $*" >&2; exit 1; }
[[ "$(uname -s)" == Darwin ]] || die "macOS only (Linux lab VMs use scripts/lab.sh)"
[[ $EUID -ne 0 ]] || die "run as yourself, not with sudo (it builds as you and asks for sudo when needed)"

loaded() { sudo launchctl print "system/$LABEL" >/dev/null 2>&1; }
enrolled() { sudo test -f "$DIR/state/credentials.json"; }

build() {
  echo "building paddock…"
  (cd "$ROOT/go" && go build -o .bin/ ./cmd/paddock)
}

install_binary() {
  sudo mkdir -p "$DIR/bin" "$LOGDIR"
  sudo chown root:wheel "$DIR" "$DIR/bin"
  sudo chmod 755 "$DIR" "$DIR/bin"
  sudo install -o root -g wheel -m 755 "$ROOT/go/.bin/paddock" "$BIN"
}

write_plist() {
  local tmp
  tmp="$(mktemp)"
  cat >"$tmp" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$BIN</string>
    <string>agent</string>
    <string>run</string>
    <string>--dir</string>
    <string>$DIR</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>$LOGDIR/agent.log</string>
  <key>StandardErrorPath</key><string>$LOGDIR/agent.log</string>
</dict>
</plist>
EOF
  plutil -lint "$tmp" >/dev/null
  sudo install -o root -g wheel -m 644 "$tmp" "$PLIST"
  rm -f "$tmp"
}

start() {
  if loaded; then sudo launchctl bootout "system/$LABEL" 2>/dev/null || true; fi
  sudo launchctl bootstrap system "$PLIST"
  sudo launchctl enable "system/$LABEL"
}

foreground_agent_running() { pgrep -f "paddock agent run --dir ($LEGACY|$OLD_TMP)" >/dev/null 2>&1; }

# state_dir_ok DIR [sudo]: DIR is a real folder (not a symlink) that only
# you (and root) can change, and so is everything in it: owned by you or
# root, not group- or world-writable, no symlinks, nothing but folders and
# files. "sudo" reads it as root (a foreground agent run with sudo leaves
# root-only files).
state_dir_ok() {
  local d="$1" as="${2:-}" uid bad
  uid="$(id -u)"
  [[ -d "$d" && ! -L "$d" && "$(stat -f %u "$d")" == "$uid" ]] || { echo "not migrating $d: not a folder of yours"; return 1; }
  bad="$($as find "$d" \( -type l -o \( ! -type d ! -type f \) -o \( ! -user "$uid" ! -user 0 \) -o -perm -g+w -o -perm -o+w \) -print -quit 2>&1)" ||
    { echo "not migrating $d: can't check it: $bad"; return 1; }
  [[ -z "$bad" ]] || { echo "not migrating $d: $bad is a symlink, not a plain file, someone else's, or writable by others"; return 1; }
}

# Earlier dev installs used another label: stop and remove them so two agents
# never share one identity (their state in $DIR is kept and reused).
remove_old_labels() {
  local p old
  for p in /Library/LaunchDaemons/com.*.paddock.agent-dev.plist; do
    [[ -e "$p" && "$p" != "$PLIST" ]] || continue
    old="$(basename "$p" .plist)"
    echo "removing the previous dev agent service $old"
    sudo launchctl bootout "system/$old" 2>/dev/null || true
    sudo rm -f "$p"
  done
}

cmd_install() {
  if foreground_agent_running; then
    die "an agent is still running from $LEGACY in a terminal: stop it (Ctrl-C) first, so two agents don't share one identity"
  fi
  remove_old_labels
  build
  install_binary
  # Keep this Mac's identity: copy a foreground dev agent's state (once),
  # only from your own folder (see the top of this file).
  if ! enrolled && sudo test -f "$LEGACY/state/credentials.json"; then
    if state_dir_ok "$LEGACY" sudo; then
      echo "moving the existing enrollment from $LEGACY (same machine record, no re-enroll)"
      sudo cp -R "$LEGACY/." "$DIR/"
      install_binary # in case the copy brought an old binary along
    fi
  elif ! enrolled && sudo test -e "$OLD_TMP/state/credentials.json"; then
    echo "note: not taking the enrollment in $OLD_TMP: any user can create folders in /tmp, and the service would trust its admin keys as root."
    echo "      If that folder is yours, move it to $LEGACY and run install again, or enroll afresh."
  fi
  sudo chown -R root:wheel "$DIR"
  [[ ! -d "$DIR/state" ]] || sudo chmod 700 "$DIR/state"
  write_plist
  if enrolled; then
    start
    echo "installed and started: $LABEL (starts at boot, restarts if it stops)"
    echo "log: $LOGDIR/agent.log   status: scripts/dev-agent.sh status"
  else
    echo "installed, but this Mac isn't enrolled yet. In the admin app: Add Machine → copy the command, then run:"
    echo "  scripts/dev-agent.sh enroll --hub URL --token TOKEN --hub-fingerprint FP --admin-keys KEYID"
    echo "(the same flags as the app's 'sudo paddock agent enroll …' line)"
  fi
}

cmd_update() {
  [[ -f "$PLIST" ]] || die "not installed: run scripts/dev-agent.sh install"
  remove_old_labels
  build
  install_binary
  sudo launchctl kickstart -k "system/$LABEL"
  echo "updated and restarted"
}

cmd_enroll() {
  [[ -x "$BIN" ]] || die "not installed: run scripts/dev-agent.sh install"
  [[ $# -gt 0 ]] || die "usage: scripts/dev-agent.sh enroll --hub URL --token TOKEN [--hub-fingerprint FP] [--admin-keys IDS]"
  sudo "$BIN" agent enroll --dir "$DIR" "$@"
  sudo chown -R root:wheel "$DIR"
  start
  echo "enrolled and started"
}

cmd_status() {
  if loaded; then
    sudo launchctl print "system/$LABEL" | grep -E '^[[:space:]]*(state|pid|last exit code|runs) =' | sed 's/^[[:space:]]*/  /'
  else
    echo "  service: not loaded"
  fi
  [[ -x "$BIN" ]] && sudo "$BIN" agent status --dir "$DIR" || true
}

cmd_uninstall() {
  if loaded; then sudo launchctl bootout "system/$LABEL" || true; fi
  sudo rm -f "$PLIST" "$BIN"
  sudo rmdir "$DIR/bin" 2>/dev/null || true
  if [[ "${1:-}" == --purge ]]; then
    sudo rm -rf "$DIR" "$LOGDIR"
    echo "removed the service, its enrollment and logs (the machine stays in the hub until you remove it there)"
  else
    echo "removed the service; enrollment kept in $DIR (reinstall resumes as the same machine; --purge deletes it)"
  fi
}

case "${1:-}" in
  install) shift; cmd_install "$@" ;;
  update) shift; cmd_update ;;
  enroll) shift; cmd_enroll "$@" ;;
  status) shift; cmd_status ;;
  logs) sudo tail -n 50 -F "$LOGDIR/agent.log" ;;
  uninstall) shift; cmd_uninstall "$@" ;;
  check-state) shift; state_dir_ok "${1:?usage: scripts/dev-agent.sh check-state DIR}" && echo ok ;; # what install checks; no sudo
  *) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
