#!/bin/sh
# After installing or upgrading: the collector's user and the folder for its key. It isn't
# started, as it can't do anything until it has joined a server.
set -e

if ! getent passwd smm >/dev/null 2>&1; then
	nologin=$(command -v nologin || echo /sbin/nologin)
	if command -v useradd >/dev/null 2>&1; then
		useradd --system --user-group --home-dir /var/lib/smm --no-create-home --shell "$nologin" --comment "smm collector" smm
	else
		addgroup -S smm 2>/dev/null || true
		adduser -S -D -H -h /var/lib/smm -s "$nologin" -G smm -g "smm collector" smm
	fi
fi
mkdir -p /var/lib/smm
chown smm:smm /var/lib/smm
chmod 0700 /var/lib/smm

if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
	systemctl try-restart smm-collector.service || true # only if it was running, such as after an upgrade
elif command -v rc-service >/dev/null 2>&1 && rc-service smm-collector status >/dev/null 2>&1; then
	rc-service smm-collector restart || true
fi

if [ ! -f /var/lib/smm/collector.json ]; then
	cat <<'EOT'

smm is installed. To report this machine to an smm server:
  1. On your own machine, get a code:  smm server invite <name for this machine>
  2. Here, join with it as the smm user:
       sudo -u smm smm collector join --file /var/lib/smm/collector.json <server> <code>
  3. Start the collector:
       sudo systemctl enable --now smm-collector              (systemd)
       rc-update add smm-collector && rc-service smm-collector start   (Alpine)
More: https://github.com/adegoodyer/save-my-mornings/blob/master/docs/configuration.md#running-a-collector

EOT
fi
