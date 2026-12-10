#!/bin/sh
# Before removal. deb passes "remove"/"upgrade", rpm passes 0 (erase) or 1+
# (upgrade), apk runs this only on removal. Stop services only when removing;
# enrollment and state in /var/lib/paddock are kept (purge deletes them).
set -u
case "${1:-remove}" in
	upgrade|1|2) exit 0 ;;
esac
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
	systemctl disable --now paddock-agent >/dev/null 2>&1 || true
	systemctl disable --now paddock-hub >/dev/null 2>&1 || true
elif command -v rc-service >/dev/null 2>&1; then
	rc-service paddock-agent stop >/dev/null 2>&1 || true
	rc-update del paddock-agent default >/dev/null 2>&1 || true
fi
exit 0
