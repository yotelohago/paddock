#!/bin/sh
# Runs after install and upgrade (deb, rpm, apk). Never fails the package.
set -u

enrolled() { [ -s /var/lib/paddock/credentials.json ]; }

# The hub runs as an unprivileged system user.
if ! getent passwd paddock >/dev/null 2>&1; then
	if command -v useradd >/dev/null 2>&1; then
		useradd --system --home-dir /var/lib/paddock-hub --no-create-home --shell /usr/sbin/nologin paddock 2>/dev/null || true
	elif command -v adduser >/dev/null 2>&1; then
		adduser -S -D -H -h /var/lib/paddock-hub -s /sbin/nologin paddock 2>/dev/null || true
	fi
fi

# Unattended enrollment (configuration management): put HUB_URL, ENROLL_TOKEN
# and optionally HUB_FINGERPRINT (or HUB_CA: "system" or a CA file path),
# ADMIN_KEYS and PROXY (http:// or socks5://host:port) in /etc/paddock/enroll.env
# before installing. The file is deleted once used (the token is single-use).
# The file is parsed, never executed, and every value is checked.
envval() { sed -n "s/^$1=//p" /etc/paddock/enroll.env | head -n 1 | tr -d '\r"'"'"; }
safe() { # value, allowed characters
	[ -z "$1" ] && return 0
	case "$1" in *[!$2]*) return 1 ;; esac
}
if ! enrolled && [ -r /etc/paddock/enroll.env ]; then
	HUB_URL=$(envval HUB_URL) ENROLL_TOKEN=$(envval ENROLL_TOKEN)
	HUB_FINGERPRINT=$(envval HUB_FINGERPRINT) ADMIN_KEYS=$(envval ADMIN_KEYS) HUB_CA=$(envval HUB_CA) PROXY=$(envval PROXY)
	if ! safe "$HUB_URL" ']A-Za-z0-9:/._[-' || ! safe "$ENROLL_TOKEN" 'A-Za-z0-9_.-' ||
		! safe "$HUB_FINGERPRINT" '0-9a-fA-F' || ! safe "$ADMIN_KEYS" '0-9a-fA-F,' || ! safe "$HUB_CA" '/A-Za-z0-9._-' ||
		! safe "$PROXY" ']A-Za-z0-9:/._@%[-'; then
		echo "paddock: /etc/paddock/enroll.env has unexpected characters; not enrolling" >&2
		HUB_URL=""
	fi
	if [ -n "$HUB_URL" ] && [ -n "$ENROLL_TOKEN" ]; then
		# The token goes in paddock's environment (readable only by root), not
		# its arguments (visible to every local user); this package's paddock
		# reads PADDOCK_ENROLL_TOKEN.
		set -- agent enroll --hub "$HUB_URL"
		[ -n "$HUB_FINGERPRINT" ] && set -- "$@" --hub-fingerprint "$HUB_FINGERPRINT"
		[ -n "$HUB_CA" ] && set -- "$@" --hub-ca "$HUB_CA"
		[ -n "$ADMIN_KEYS" ] && set -- "$@" --admin-keys "$ADMIN_KEYS"
		[ -n "$PROXY" ] && set -- "$@" --proxy "$PROXY"
		if PADDOCK_ENROLL_TOKEN="$ENROLL_TOKEN" /usr/bin/paddock "$@"; then
			rm -f /etc/paddock/enroll.env
		else
			echo "paddock: enrollment from /etc/paddock/enroll.env failed; run 'paddock agent enroll' by hand" >&2
		fi
	fi
fi

if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
	if enrolled; then
		systemctl enable paddock-agent >/dev/null 2>&1 || true
		systemctl restart paddock-agent || true
	else
		echo "paddock: not enrolled yet. Run: sudo paddock agent enroll --hub URL --token TOKEN ..., then: sudo systemctl enable --now paddock-agent"
	fi
	# The hub is never started automatically: sudo systemctl enable --now paddock-hub
elif command -v rc-service >/dev/null 2>&1 && [ -e /run/openrc/softlevel ]; then
	if enrolled; then
		rc-update add paddock-agent default >/dev/null 2>&1 || true
		rc-service paddock-agent restart >/dev/null 2>&1 || true
	else
		echo "paddock: not enrolled yet. Run: paddock agent enroll --hub URL --token TOKEN ..., then: rc-update add paddock-agent default && rc-service paddock-agent start"
	fi
fi
exit 0
