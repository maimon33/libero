#!/bin/sh
# Installs the agent on a Linux machine with systemd. Run as root, from the folder that build.sh made.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

id libero >/dev/null 2>&1 || useradd --system --home-dir /var/lib/libero --shell /usr/sbin/nologin libero
install -d -o libero -g libero -m 0700 /var/lib/libero
install -d -m 0755 /etc/libero
# What this machine lets the hub ask for. Never overwritten.
[ -f /etc/libero/policy.json ] || install -m 0644 policy.json /etc/libero/policy.json
install -m 0755 liberod /usr/local/bin/liberod
install -m 0644 liberod.service /etc/systemd/system/liberod.service
systemctl daemon-reload
systemctl enable liberod

if [ -f /var/lib/libero/agent.json ]; then
  systemctl restart liberod
  echo "Updated and restarted."
else
  echo "Installed. Now enroll with the command from the Libero page, then: systemctl start liberod
Compare the fingerprint it prints with the one on the page, and approve it there."
fi
