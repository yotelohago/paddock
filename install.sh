#!/bin/sh
# Paddock agent installer for Linux and macOS.
#
#   curl -fsSL https://github.com/yotelohago/paddock/releases/latest/download/install.sh |
#     sudo sh -s -- --hub https://hub.example:8080 --token et_… --hub-fingerprint … --admin-keys …
#
# Downloads the release for this machine, verifies its SHA-256 checksum,
# installs it (deb, rpm or apk package on Linux; a LaunchDaemon on macOS),
# enrolls with the given hub and starts the agent. Without --hub/--token it
# only installs. Options:
#   --hub-ca system|FILE  trust the hub by certificate authority instead of a
#                      pinned key (corporate certificate, TLS ended at a load balancer)
#   --read-only        install the read-only agent (no command runner: it
#                      reports status and inventory but can't change the machine)
#   --version vX.Y.Z   install that release instead of the latest
#   --file PATH        install a package or tarball you already downloaded
#                      (skips the download; a copy is made first and that copy
#                      is installed, so the file can't change during the install)
#   --file-sha256 HEX  with --file: install only if the copy has this SHA-256
#   --replace          macOS: drop this Mac's earlier enrollment first (it was
#                      enrolled with another hub, or its hub was reset)
#   --proxy URL        reach GitHub and the hub through this proxy
#                      (http://host:port or socks5://host:port, e.g. Tailscale's
#                      userspace proxy in a container); the agent keeps using it
#   --values-file PATH read the enrollment values from a file instead of the
#                      command line, so the token isn't in this script's argv
#                      (a GUI running it through pkexec or sudo). KEY=VALUE
#                      lines, as in /etc/paddock/enroll.env: HUB_URL,
#                      ENROLL_TOKEN, HUB_FINGERPRINT, HUB_CA, ADMIN_KEYS, PROXY.
#                      Must be a regular file, mode 0600, owned by root or the
#                      user running sudo/pkexec. Not deleted: the caller does.
#
# Without systemd or OpenRC running (a container), the agent is started in the
# background and restarts itself after updates; start it again with
# `paddock agent run` when the container restarts.
set -eu

REPO="yotelohago/paddock"
HUB="" TOKEN="" FP="" KEYS="" VERSION="" FILE="" FILE_SHA="" NAME="paddock" CA="" REPLACE="" PROXY="" VALUES="" VALUES_SET=""

die() { echo "paddock install: $*" >&2; exit 1; }
say() { echo "==> $*" >&2; }

while [ $# -gt 0 ]; do
	case "$1" in
		--hub) HUB="${2:-}"; shift 2 ;;
		--token) TOKEN="${2:-}"; shift 2 ;;
		--hub-fingerprint) FP="${2:-}"; shift 2 ;;
		--hub-ca) CA="${2:-}"; shift 2 ;;
		--admin-keys) KEYS="${2:-}"; shift 2 ;;
		--version) VERSION="${2:-}"; shift 2 ;;
		--file) FILE="${2:-}"; shift 2 ;;
		--file-sha256) FILE_SHA="${2:-}"; shift 2 ;;
		--read-only) NAME="paddock-readonly"; shift ;;
		--replace) REPLACE=1; shift ;;
		--proxy) PROXY="${2:-}"; shift 2 ;;
		--values-file) VALUES="${2:-}" VALUES_SET=1; shift 2 ;;
		-h|--help) sed -n '2,35p' "$0" 2>/dev/null || true; exit 0 ;;
		*) die "unknown option $1 (see --help)" ;;
	esac
done

# --values-file: the same values as the flags, read from a file that only its
# owner can read. Parsed line by line, never sourced or evaluated; the values
# are checked below exactly like the flags' values.
read_values() { # path
	vf="$1"
	[ -n "$vf" ] || die "--values-file needs a path"
	[ ! -L "$vf" ] || die "--values-file: $vf is a symbolic link"
	[ -f "$vf" ] || die "--values-file: $vf is not a regular file"
	before=$(ls -lni "$vf") || die "--values-file: can't read $vf"
	# -rw------- exactly; a trailing @ (macOS extended attributes) or . (SELinux
	# context) is fine, a + (an ACL granting someone else access) is not.
	set -f
	# shellcheck disable=SC2086
	set -- $before # inode, mode, links, owner uid, …
	set +f
	case "$2" in -rw-------|-rw-------@|-rw-------.) ;; *) die "--values-file: $vf must have mode 0600 (chmod 600 it)" ;; esac
	owner_ok=""
	for u in 0 "$(id -u)" "${SUDO_UID:-}" "${PKEXEC_UID:-}"; do
		[ -n "$u" ] && [ "$4" = "$u" ] && owner_ok=1
	done
	[ -n "$owner_ok" ] || die "--values-file: $vf must be owned by root or the user running the installer"
	[ "$(wc -c < "$vf" | tr -d ' ')" -le 65536 ] || die "--values-file: $vf is too large"
	seen=" "
	while IFS= read -r line || [ -n "$line" ]; do
		case "$line" in ""|"#"*) continue ;; *=*) ;; *) die "--values-file: expected KEY=VALUE lines" ;; esac
		key=${line%%=*} val=${line#*=}
		case "$seen" in *" $key "*) die "--values-file: $key is set twice" ;; esac
		seen="$seen$key "
		case "$key" in
			HUB_URL) [ -z "$HUB" ] || die "--hub given twice (flag and --values-file)"; HUB="$val" ;;
			ENROLL_TOKEN) [ -z "$TOKEN" ] || die "--token given twice (flag and --values-file)"; TOKEN="$val" ;;
			HUB_FINGERPRINT) [ -z "$FP" ] || die "--hub-fingerprint given twice (flag and --values-file)"; FP="$val" ;;
			HUB_CA) [ -z "$CA" ] || die "--hub-ca given twice (flag and --values-file)"; CA="$val" ;;
			ADMIN_KEYS) [ -z "$KEYS" ] || die "--admin-keys given twice (flag and --values-file)"; KEYS="$val" ;;
			PROXY) [ -z "$PROXY" ] || die "--proxy given twice (flag and --values-file)"; PROXY="$val" ;;
			*) die "--values-file: unknown key $(printf '%s' "$key" | tr -cd 'A-Za-z0-9_' | cut -c 1-40)" ;;
		esac
	done < "$vf"
	# Refuse a file swapped for another while it was being checked and read.
	[ "$(ls -lni "$vf")" = "$before" ] || die "--values-file: $vf changed while it was read"
}
if [ -n "$VALUES_SET" ]; then read_values "$VALUES"; fi

# Values end up as command arguments and in /etc/paddock/enroll.env: allow
# only the characters they can contain.
only() { # value, allowed characters, name
	case "$1" in *[!$2]*) die "$3 has unexpected characters" ;; esac
}
only "$HUB" ']A-Za-z0-9:/._[-' "--hub"
only "$TOKEN" 'A-Za-z0-9_.-' "--token"
only "$FP" '0-9a-fA-F' "--hub-fingerprint"
only "$CA" '/A-Za-z0-9._-' "--hub-ca"
only "$KEYS" '0-9a-fA-F,' "--admin-keys"
only "$VERSION" 'A-Za-z0-9.+-' "--version"
only "$PROXY" ']A-Za-z0-9:/._@%[-' "--proxy"
only "$FILE_SHA" '0-9a-f' "--file-sha256"
if [ -n "$FILE_SHA" ]; then
	[ -n "$FILE" ] || die "--file-sha256 goes with --file"
	[ "${#FILE_SHA}" -eq 64 ] || die "--file-sha256 needs the 64 lowercase hex digits of a SHA-256"
fi
case "$PROXY" in ""|http://*|https://*|socks5://*|socks5h://*) ;; *) die "--proxy: use http://host:port or socks5://host:port" ;; esac
if [ -n "$PROXY" ]; then
	# This script's own downloads (curl understands socks5:// here too).
	HTTPS_PROXY="$PROXY" https_proxy="$PROXY"
	export HTTPS_PROXY https_proxy
fi
if { [ -n "$HUB" ] && [ -z "$TOKEN" ]; } || { [ -z "$HUB" ] && [ -n "$TOKEN" ]; }; then
	die "--hub and --token go together"
fi
[ "$(id -u)" = 0 ] || die "run as root (sudo sh -s -- …)"

fetch() { # url, output file
	if command -v curl >/dev/null 2>&1; then curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then wget -q -O "$2" "$1"
	else die "needs curl or wget"; fi
}
sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
	else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

OS=$(uname -s)
case "$(uname -m)" in
	x86_64|amd64) ARCH=amd64 ;;
	aarch64|arm64) ARCH=arm64 ;;
	armv7l|armv7) ARCH=armv7 ;;
	*) die "unsupported CPU $(uname -m)" ;;
esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

if [ -z "$FILE" ]; then
	if [ -z "$VERSION" ]; then
		# "latest" skips pre-releases; with only betas published, take the newest one.
		fetch "https://api.github.com/repos/$REPO/releases/latest" "$TMP/latest.json" ||
			fetch "https://api.github.com/repos/$REPO/releases?per_page=1" "$TMP/latest.json" ||
			die "can't find the latest release (no release yet? use --version)"
		VERSION=$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "$TMP/latest.json" | head -n 1)
		[ -n "$VERSION" ] || die "can't read the latest release version"
		only "$VERSION" 'A-Za-z0-9.+-' "release version"
	fi
	V=${VERSION#v}
fi

pkgtype() {
	if command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then echo deb
	elif command -v rpm >/dev/null 2>&1 && { command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1 || command -v zypper >/dev/null 2>&1; }; then echo rpm
	elif command -v apk >/dev/null 2>&1; then echo apk
	else echo tar; fi
}

download() { # asset name → $TMP/asset, verified against checksums.txt
	base="https://github.com/$REPO/releases/download/$VERSION"
	say "downloading $1 ($VERSION)"
	fetch "$base/$1" "$TMP/$1" || die "download failed: $base/$1"
	fetch "$base/checksums.txt" "$TMP/checksums.txt" || die "download failed: checksums.txt"
	want=$(awk -v f="$1" '$2 == f { print $1 }' "$TMP/checksums.txt")
	[ -n "$want" ] || die "$1 is not in checksums.txt"
	[ "$(sha256 "$TMP/$1")" = "$want" ] || die "checksum mismatch for $1: refusing to install"
	echo "$TMP/$1"
}

# --file: copy it into $TMP (root's own folder, mode 0700) and install the copy,
# so nobody can change the file between the check and the install; with
# --file-sha256 the copy must have that checksum.
local_file() { # path, name in $TMP → $TMP/name
	[ -f "$1" ] || die "--file: $1 is not a regular file"
	cat < "$1" > "$TMP/$2" || die "--file: can't read $1"
	if [ -n "$FILE_SHA" ]; then
		[ "$(sha256 "$TMP/$2")" = "$FILE_SHA" ] || die "checksum mismatch for $(basename "$1"): refusing to install"
	fi
	echo "$TMP/$2"
}

write_enroll_env() {
	[ -n "$HUB" ] || return 0
	mkdir -p /etc/paddock && chmod 700 /etc/paddock
	umask 077
	{
		echo "HUB_URL=$HUB"
		echo "ENROLL_TOKEN=$TOKEN"
		if [ -n "$FP" ]; then echo "HUB_FINGERPRINT=$FP"; fi
		if [ -n "$CA" ]; then echo "HUB_CA=$CA"; fi
		if [ -n "$KEYS" ]; then echo "ADMIN_KEYS=$KEYS"; fi
		if [ -n "$PROXY" ]; then echo "PROXY=$PROXY"; fi
	} > /etc/paddock/enroll.env
}

# --- token helpers (go/cmd/paddock/installsh_test.go runs these with fake paddocks)
# The token is handed to paddock in its environment, which only root can read,
# rather than in its arguments, which every local user can see (ps,
# /proc/*/cmdline). Releases older than this option only take --token: they
# don't mention PADDOCK_ENROLL_TOKEN in their help, and get --token as before.
token_from_env() { # paddock binary
	"$1" agent enroll --help 2>&1 | grep -q PADDOCK_ENROLL_TOKEN
}
with_token() { # paddock binary, arguments…: runs it with the token
	if token_from_env "$1"; then
		PADDOCK_ENROLL_TOKEN="$TOKEN" "$@"
	else
		"$@" --token "$TOKEN"
	fi
}

enroll_now() { # paddock binary
	[ -n "$HUB" ] || return 0
	set -- "$1" agent enroll --hub "$HUB"
	if [ -n "$FP" ]; then set -- "$@" --hub-fingerprint "$FP"; fi
	if [ -n "$CA" ]; then set -- "$@" --hub-ca "$CA"; fi
	if [ -n "$KEYS" ]; then set -- "$@" --admin-keys "$KEYS"; fi
	if [ -n "$PROXY" ]; then set -- "$@" --proxy "$PROXY"; fi
	with_token "$@"
}
# --- end of token helpers

# No service manager running (a container): systemd isn't PID 1 and OpenRC
# didn't boot this system.
no_init() { [ ! -d /run/systemd/system ] && [ ! -e /run/openrc/softlevel ]; }

# PIDs of running agents, without needing pgrep: the program is paddock and
# its next arguments are exactly `agent run`.
agent_pids() {
	for d in /proc/[0-9]*; do
		[ "${d#/proc/}" = "$$" ] && continue
		is_agent "$(tr '\0' '\n' < "$d/cmdline" 2>/dev/null | head -n 3)" && echo "${d#/proc/}"
	done
	return 0
}
is_agent() { # first three arguments, one per line
	exe=$(printf '%s\n' "$1" | sed -n 1p) a1=$(printf '%s\n' "$1" | sed -n 2p) a2=$(printf '%s\n' "$1" | sed -n 3p)
	case "$exe" in paddock|*/paddock) [ "$a1" = agent ] && [ "$a2" = run ] ;; *) return 1 ;; esac
}

# Start the agent in the background (stopping an older one first, so the new
# version runs). It restarts itself after updates from the app.
start_detached() { # paddock binary
	[ -s /var/lib/paddock/credentials.json ] || {
		echo "Installed. Enroll it (paddock agent enroll --hub URL --token T …), then start it: $1 agent run"
		return 0
	}
	for p in $(agent_pids); do
		say "stopping the running agent ($p)"
		kill "$p" 2>/dev/null || true
	done
	sleep 1
	mkdir -p /var/log
	say "no service manager here: starting the agent in the background (log: /var/log/paddock-agent.log)"
	if command -v setsid >/dev/null 2>&1; then
		setsid "$1" agent run </dev/null >>/var/log/paddock-agent.log 2>&1 &
	else
		nohup "$1" agent run </dev/null >>/var/log/paddock-agent.log 2>&1 &
	fi
	echo "Started. When this container restarts, start it again with: $1 agent run"
	echo "  (a dev container: add it to the start command, e.g. postStartCommand)"
}

case "$OS" in
Linux)
	T=$(pkgtype)
	if [ -n "$FILE" ]; then
		case "$FILE" in *.deb) T=deb ;; *.rpm) T=rpm ;; *.apk) T=apk ;; *) T=tar ;; esac
		case "$T" in tar) P=$(local_file "$FILE" package.tar.gz) ;; *) P=$(local_file "$FILE" "package.$T") ;; esac
	elif [ "$T" = tar ]; then
		P=$(download "${NAME}_${V}_linux_${ARCH}.tar.gz")
	else
		P=$(download "${NAME}_${V}_${ARCH}.${T}")
	fi
	# The package's post-install step enrolls from enroll.env and starts the agent.
	if [ "$T" != tar ]; then write_enroll_env; fi
	case "$T" in
		deb) say "installing $(basename "$P")"; dpkg -i "$P" ;;
		rpm)
			say "installing $(basename "$P")"
			if command -v dnf >/dev/null 2>&1; then dnf install -y "$P"
			elif command -v zypper >/dev/null 2>&1; then zypper --non-interactive install --allow-unsigned-rpm "$P"
			else rpm -Uvh "$P"; fi ;;
		apk) say "installing $(basename "$P")"; apk add --allow-untrusted "$P" ;;
		tar)
			say "installing /usr/local/bin/paddock (no supported package manager)"
			tar -xzf "$P" -C "$TMP" paddock
			mkdir -p /usr/local/bin
			install -m 0755 "$TMP/paddock" /usr/local/bin/paddock
			enroll_now /usr/local/bin/paddock
			if no_init; then start_detached /usr/local/bin/paddock
			else echo "Installed. Run it as a service with your init system: /usr/local/bin/paddock agent run"; fi ;;
	esac
	if [ "$T" != tar ] && no_init; then start_detached /usr/bin/paddock; fi
	;;
Darwin)
	if [ -n "$FILE" ]; then P=$(local_file "$FILE" package.tar.gz); else P=$(download "${NAME}_${V}_darwin_universal.tar.gz"); fi
	tar -xzf "$P" -C "$TMP" paddock
	# Copies the binary to /Library/Application Support/Paddock/bin, writes the
	# LaunchDaemon, enrolls (when --hub is given) and starts the agent.
	set -- "$TMP/paddock" agent service install
	if [ -n "$HUB" ]; then set -- "$@" --hub "$HUB"; fi
	if [ -n "$FP" ]; then set -- "$@" --hub-fingerprint "$FP"; fi
	if [ -n "$CA" ]; then set -- "$@" --hub-ca "$CA"; fi
	if [ -n "$KEYS" ]; then set -- "$@" --admin-keys "$KEYS"; fi
	if [ -n "$REPLACE" ]; then set -- "$@" --replace; fi
	if [ -n "$HUB" ]; then with_token "$@"; else "$@"; fi
	;;
	*) die "unsupported OS $OS (Windows: use the MSI or 'paddock.exe agent service install')" ;;
esac
say "done"
