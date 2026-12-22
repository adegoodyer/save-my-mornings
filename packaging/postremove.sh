#!/bin/sh
# After removing: the key and the user stay, so that reinstalling carries on. Only a purge
# (apt purge) deletes them.
if [ "$1" = "purge" ]; then
	rm -rf /var/lib/smm
	if command -v userdel >/dev/null 2>&1; then
		userdel smm >/dev/null 2>&1 || true
	fi
fi
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi
exit 0
