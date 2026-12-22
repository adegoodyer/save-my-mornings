#!/bin/sh
# Before removing: stop the collector. An upgrade passes "upgrade" (deb) or 1 (rpm) and leaves
# it running, so that the new version restarts it.
case "$1" in
upgrade | 1) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
	systemctl disable --now smm-collector.service >/dev/null 2>&1 || true
elif command -v rc-service >/dev/null 2>&1; then
	rc-service smm-collector stop >/dev/null 2>&1 || true
	rc-update del smm-collector >/dev/null 2>&1 || true
fi
exit 0
