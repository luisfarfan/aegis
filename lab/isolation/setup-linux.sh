#!/usr/bin/env bash
# Separate-user mode on Linux (ADR 0014, docs/isolation.md): custodian system user `aegis`,
# private home, socket directory and a systemd unit for the gateway. Changes the system:
# read it, then run it yourself.
#
#   lab/isolation/setup-linux.sh --agent-user <user>              # print the plan
#   sudo lab/isolation/setup-linux.sh --agent-user <user> --apply # do it
set -euo pipefail
AGENT=""; APPLY=0; BIN=${AEGIS_BIN:-/usr/local/bin/aegis}
while [ $# -gt 0 ]; do case $1 in --agent-user) AGENT=$2; shift;; --apply) APPLY=1;; --bin) BIN=$2; shift;; *) echo "unknown: $1"; exit 2;; esac; shift; done
[ -n "$AGENT" ] || { echo "give --agent-user <name>"; exit 2; }
run() { echo "+ $*"; if [ $APPLY = 1 ]; then "$@"; fi; }
if [ $APPLY = 1 ] && [ "$(id -u)" != 0 ]; then echo "--apply needs sudo"; exit 1; fi
id "$AGENT" >/dev/null 2>&1 || { echo "no user $AGENT"; exit 1; }
run useradd --system --create-home --home-dir /var/lib/aegis --shell /usr/sbin/nologin aegis
run chmod 0700 /var/lib/aegis
run runuser -u aegis -- env AEGIS_HOME=/var/lib/aegis/home "$BIN" init --backend file
cat > /tmp/aegis-gateway.service <<U
[Unit]
Description=AEGIS gateway (custodian, separate-user mode)
[Service]
User=aegis
Environment=AEGIS_HOME=/var/lib/aegis/home
RuntimeDirectory=aegis
RuntimeDirectoryMode=0755
ExecStart=$BIN gateway serve --socket /run/aegis/gateway.sock --allow-user $AGENT
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/aegis
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
U
run install -m 0644 /tmp/aegis-gateway.service /etc/systemd/system/aegis-gateway.service
run systemctl daemon-reload
run systemctl enable --now aegis-gateway
echo "agent side: aegis doctor --connect /run/aegis/gateway.sock"
