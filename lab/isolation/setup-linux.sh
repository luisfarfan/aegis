#!/usr/bin/env bash
# Separate-user mode on Linux (ADR 0014, docs/isolation.md): custodian system user `aegis`,
# its private home, and a systemd unit that runs the gateway. Changes the system: read it,
# then run it yourself. Without --apply it only prints what it would do.
#
#   setup-linux.sh --agent-user <user> [--agent-user <user>…]        # print the plan
#   sudo setup-linux.sh --agent-user <user> --apply                  # do it (safe to repeat)
#   sudo setup-linux.sh --refresh --bin <new aegis> --apply          # after an upgrade
#   sudo setup-linux.sh --remove [--purge] --apply                   # undo it
#
# The service runs a root-owned copy in /usr/local/libexec/aegis, never --bin in place, so an
# install owned by you (Homebrew, standalone) works and cannot be swapped under the custodian.
#
# --remove stops the service and deletes the user. It keeps /var/lib/aegis (the vault)
# unless --purge is given.
set -euo pipefail
AGENTS=(); OWNERS=(); APPLY=0; REMOVE=0; PURGE=0; REFRESH=0; BIN=${AEGIS_BIN:-/usr/local/bin/aegis}
HOME_DIR=/var/lib/aegis; UNIT=/etc/systemd/system/aegis-gateway.service
STABLE_DIR=/usr/local/libexec/aegis; STABLE=$STABLE_DIR/aegis
while [ $# -gt 0 ]; do
  case $1 in
    --agent-user) AGENTS+=("$2"); shift ;;
    --owner-user) OWNERS+=("$2"); shift ;;
    --bin) BIN=$2; shift ;;
    --apply) APPLY=1 ;;
    --refresh) REFRESH=1 ;;
    --remove) REMOVE=1 ;;
    --purge) PURGE=1 ;;
    *) echo "unknown: $1"; exit 2 ;;
  esac
  shift
done
run() { echo "+ $*"; if [ $APPLY = 1 ]; then "$@"; fi; }
if [ $APPLY = 1 ] && [ "$(id -u)" != 0 ]; then echo "--apply needs sudo"; exit 1; fi

# The gateway runs a binary as the custodian: nobody but root may be able to replace it.
safe_bin() {
  local p; p=$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")
  while :; do
    [ "$(stat -c %u "$p")" = 0 ] || { echo "$p is not owned by root: an agent could replace the binary"; exit 1; }
    [ -z "$(find "$p" -maxdepth 0 -perm /022 2>/dev/null)" ] || { echo "$p is writable by group or others"; exit 1; }
    [ "$p" = / ] && break; p=$(dirname "$p")
  done
}
# Copy $BIN to $STABLE, root:root 0755, through a temp file and a rename.
install_bin() {
  [ -x "$BIN" ] || { echo "no aegis binary at $BIN (install it first, or pass --bin)"; exit 1; }
  local src; src=$(readlink -f "$BIN")
  [ "$src" = "$STABLE" ] && { echo "$STABLE is already the service's copy"; return; }
  run install -d -m 0755 -o root -g root "$STABLE_DIR"
  run install -m 0755 -o root -g root "$src" "$STABLE_DIR/.aegis.new"
  run mv -f "$STABLE_DIR/.aegis.new" "$STABLE"
  if [ $APPLY = 1 ]; then safe_bin "$STABLE"; fi
  echo "service binary: $STABLE ($("$src" --version 2>/dev/null || echo "version unknown"))"
}

if [ $REFRESH = 1 ]; then
  [ -e $UNIT ] || { echo "separate-user mode is not set up ($UNIT is missing): run aegis isolation setup"; exit 1; }
  install_bin
  if ! grep -q "^ExecStart=$STABLE " $UNIT; then
    # an install from before 2.3.0 runs its binary in place: point the unit at the copy
    echo "+ point $UNIT at $STABLE"
    if [ $APPLY = 1 ]; then sed -i "s#^ExecStart=[^ ]*#ExecStart=$STABLE#" $UNIT; fi
    run systemctl daemon-reload
  fi
  run systemctl restart aegis-gateway
  exit 0
fi

if [ $REMOVE = 1 ]; then
  if [ -e $UNIT ]; then
    run systemctl disable --now aegis-gateway
    run rm -f $UNIT
    run systemctl daemon-reload
  fi
  run rm -rf "$STABLE_DIR"
  if id aegis >/dev/null 2>&1; then run userdel aegis; fi
  if [ $PURGE = 1 ]; then run rm -rf $HOME_DIR
  else
    # the uid is free again: nobody who gets it later may own the vault
    if [ -e $HOME_DIR ]; then run chown -R 0:0 $HOME_DIR; fi
    echo "kept $HOME_DIR (the vault); --purge deletes it"
  fi
  exit 0
fi

[ ${#AGENTS[@]} -gt 0 ] || { echo "give --agent-user <name>"; exit 2; }
ALLOW=()
for a in "${AGENTS[@]}"; do
  id "$a" >/dev/null 2>&1 || { echo "no user $a"; exit 1; }
  ALLOW+=(--allow-user "$a")
done
if [ ${#OWNERS[@]} -gt 0 ]; then
  # the owner plane (ADR 0019): reachable by these users, every request needs presence
  ALLOW+=(--owner-socket /run/aegis/owner.sock)
  for o in "${OWNERS[@]}"; do
    id "$o" >/dev/null 2>&1 || { echo "no user $o"; exit 1; }
    ALLOW+=(--owner-user "$o")
  done
fi
install_bin
BIN=$STABLE

if ! id aegis >/dev/null 2>&1; then
  run useradd --system --create-home --home-dir $HOME_DIR --shell /usr/sbin/nologin aegis
fi
run chown -R aegis: $HOME_DIR # a home kept by an earlier --remove may carry an old uid
run chmod 0700 $HOME_DIR
if [ ! -e $HOME_DIR/home/registry.db ]; then
  run runuser -u aegis -- env AEGIS_HOME=$HOME_DIR/home "$BIN" init --backend file
fi
unit() {
  cat <<U
[Unit]
Description=AEGIS gateway (custodian, separate-user mode)
[Service]
User=aegis
Environment=AEGIS_HOME=$HOME_DIR/home
RuntimeDirectory=aegis
RuntimeDirectoryMode=0755
ExecStart=$BIN gateway serve --socket /run/aegis/gateway.sock ${ALLOW[*]}
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$HOME_DIR
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
U
}
echo "+ write $UNIT:"; unit | sed 's/^/    /'
if [ $APPLY = 1 ]; then unit | install -m 0644 /dev/stdin $UNIT; fi
run systemctl daemon-reload
run systemctl enable aegis-gateway
run systemctl restart aegis-gateway
cat <<T

Administer (as an administrator):
  sudo -u aegis env AEGIS_HOME=$HOME_DIR/home $BIN <command>
Owner side (aegis owner): aegis owner init, then aegis owner status
Agent side (as ${AGENTS[*]}):
  aegis doctor --connect /run/aegis/gateway.sock
  MCP config: command "aegis", args ["mcp", "--connect", "/run/aegis/gateway.sock", "--token-file", "<0600 file>"]
T
