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
#   --version vX.Y.Z   install that release instead of the latest
#   --file PATH        install a package or tarball you already downloaded
#                      (skips the download; checksum not verified)
set -eu

REPO="yotelohago/paddock"
HUB="" TOKEN="" FP="" KEYS="" VERSION="" FILE=""

die() { echo "paddock install: $*" >&2; exit 1; }
say() { echo "==> $*" >&2; }

while [ $# -gt 0 ]; do
	case "$1" in
		--hub) HUB="${2:-}"; shift 2 ;;
		--token) TOKEN="${2:-}"; shift 2 ;;
		--hub-fingerprint) FP="${2:-}"; shift 2 ;;
		--admin-keys) KEYS="${2:-}"; shift 2 ;;
		--version) VERSION="${2:-}"; shift 2 ;;
		--file) FILE="${2:-}"; shift 2 ;;
		-h|--help) sed -n '2,15p' "$0" 2>/dev/null || true; exit 0 ;;
		*) die "unknown option $1 (see --help)" ;;
	esac
done

# Values end up as command arguments and in /etc/paddock/enroll.env: allow
# only the characters they can contain.
only() { # value, allowed characters, name
	case "$1" in *[!$2]*) die "$3 has unexpected characters" ;; esac
}
only "$HUB" ']A-Za-z0-9:/._[-' "--hub"
only "$TOKEN" 'A-Za-z0-9_.-' "--token"
only "$FP" '0-9a-fA-F' "--hub-fingerprint"
only "$KEYS" '0-9a-fA-F,' "--admin-keys"
only "$VERSION" 'A-Za-z0-9.+-' "--version"
if { [ -n "$HUB" ] && [ -z "$TOKEN" ]; } || { [ -z "$HUB" ] && [ -n "$TOKEN" ]; }; then
	die "--hub and --token go together"
fi
[ "$(id -u)" = 0 ] || die "run as root (sudo sh -s -- …)"

need() { command -v "$1" >/dev/null 2>&1 || die "needs $1"; }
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
		fetch "https://api.github.com/repos/$REPO/releases/latest" "$TMP/latest.json" ||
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

write_enroll_env() {
	[ -n "$HUB" ] || return 0
	mkdir -p /etc/paddock && chmod 700 /etc/paddock
	umask 077
	{
		echo "HUB_URL=$HUB"
		echo "ENROLL_TOKEN=$TOKEN"
		if [ -n "$FP" ]; then echo "HUB_FINGERPRINT=$FP"; fi
		if [ -n "$KEYS" ]; then echo "ADMIN_KEYS=$KEYS"; fi
	} > /etc/paddock/enroll.env
}

enroll_now() { # paddock binary
	[ -n "$HUB" ] || return 0
	set -- "$1" agent enroll --hub "$HUB" --token "$TOKEN"
	if [ -n "$FP" ]; then set -- "$@" --hub-fingerprint "$FP"; fi
	if [ -n "$KEYS" ]; then set -- "$@" --admin-keys "$KEYS"; fi
	"$@"
}

case "$OS" in
Linux)
	T=$(pkgtype)
	if [ -n "$FILE" ]; then
		P="$FILE"
		case "$FILE" in *.deb) T=deb ;; *.rpm) T=rpm ;; *.apk) T=apk ;; *) T=tar ;; esac
	elif [ "$T" = tar ]; then
		P=$(download "paddock_${V}_linux_${ARCH}.tar.gz")
	else
		P=$(download "paddock_${V}_${ARCH}.${T}")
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
			echo "Installed. Run it as a service with your init system: /usr/local/bin/paddock agent run" ;;
	esac
	;;
Darwin)
	need launchctl
	if [ -n "$FILE" ]; then P="$FILE"; else P=$(download "paddock_${V}_darwin_universal.tar.gz"); fi
	BASE="/Library/Application Support/Paddock"
	LABEL="com.yotelohago.paddock.agent"
	PLIST="/Library/LaunchDaemons/$LABEL.plist"
	say "installing $BASE/bin/paddock"
	tar -xzf "$P" -C "$TMP" paddock
	mkdir -p "$BASE/bin" /Library/Logs/Paddock
	install -m 0755 "$TMP/paddock" "$BASE/bin/paddock"
	chown -R root:wheel "$BASE" && chmod 755 "$BASE" "$BASE/bin"
	cat > "$TMP/agent.plist" <<PLIST_EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>$BASE/bin/paddock</string><string>agent</string><string>run</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>/Library/Logs/Paddock/agent.log</string>
  <key>StandardErrorPath</key><string>/Library/Logs/Paddock/agent.log</string>
</dict>
</plist>
PLIST_EOF
	plutil -lint "$TMP/agent.plist" >/dev/null
	install -m 0644 "$TMP/agent.plist" "$PLIST"
	chown root:wheel "$PLIST"
	enroll_now "$BASE/bin/paddock"
	launchctl bootout "system/$LABEL" 2>/dev/null || true
	if [ -s "$BASE/state/credentials.json" ]; then
		launchctl bootstrap system "$PLIST"
		say "started the Paddock agent (logs: /Library/Logs/Paddock/agent.log)"
	else
		echo "Installed. Enroll it, then start it: sudo launchctl bootstrap system $PLIST"
	fi
	;;
*) die "unsupported OS $OS (Windows: use the MSI or 'paddock.exe agent service install')" ;;
esac
say "done"
