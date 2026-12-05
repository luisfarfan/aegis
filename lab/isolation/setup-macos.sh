#!/usr/bin/env bash
# Separate-user mode on macOS (ADR 0014, docs/isolation.md). Creates the hidden custodian
# user `_aegis`, its private home and the socket directory, and a LaunchDaemon that runs the
# gateway. Changes the system: run it yourself as an administrator, after reading it.
#
#   lab/isolation/setup-macos.sh --agent-user <your-agent-user>            # print the plan
#   sudo lab/isolation/setup-macos.sh --agent-user <user> --apply          # do it
#
# The agent user is the account your coding agents run as (a separate macOS account is the
# strongest choice; your own account works, but then only the vault is separated from you).
set -euo pipefail
AGENT=""; APPLY=0; BIN=${AEGIS_BIN:-/usr/local/bin/aegis}
while [ $# -gt 0 ]; do case $1 in --agent-user) AGENT=$2; shift;; --apply) APPLY=1;; --bin) BIN=$2; shift;; *) echo "unknown: $1"; exit 2;; esac; shift; done
[ -n "$AGENT" ] || { echo "give --agent-user <name>"; exit 2; }
HOME_DIR=/var/aegis; RUN_DIR=/var/aegis-run; PLIST=/Library/LaunchDaemons/dev.aegis.gateway.plist
run() { echo "+ $*"; if [ $APPLY = 1 ]; then "$@"; fi; }
if [ $APPLY = 1 ] && [ "$(id -u)" != 0 ]; then echo "--apply needs sudo"; exit 1; fi
id "$AGENT" >/dev/null 2>&1 || { echo "no user $AGENT"; exit 1; }
# a free UID below 500 (hidden system range)
UIDN=$(for i in $(seq 480 499); do dscl . -search /Users UniqueID "$i" | grep -q . || { echo "$i"; break; }; done)
echo "custodian _aegis uid=$UIDN, home $HOME_DIR (0700), socket $RUN_DIR/gateway.sock, agent user $AGENT"
run dscl . -create /Groups/_aegis
run dscl . -create /Groups/_aegis PrimaryGroupID "$UIDN"
run dscl . -create /Users/_aegis
run dscl . -create /Users/_aegis UniqueID "$UIDN"
run dscl . -create /Users/_aegis PrimaryGroupID "$UIDN"
run dscl . -create /Users/_aegis UserShell /usr/bin/false
run dscl . -create /Users/_aegis NFSHomeDirectory "$HOME_DIR"
run dscl . -create /Users/_aegis IsHidden 1
run mkdir -p "$HOME_DIR" "$RUN_DIR"
run chown _aegis:_aegis "$HOME_DIR" "$RUN_DIR"
run chmod 0700 "$HOME_DIR"
run chmod 0755 "$RUN_DIR"
run sudo -u _aegis env AEGIS_HOME="$HOME_DIR/home" "$BIN" init --backend file
cat > /tmp/dev.aegis.gateway.plist <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>dev.aegis.gateway</string>
  <key>UserName</key><string>_aegis</string>
  <key>ProgramArguments</key><array>
    <string>$BIN</string><string>gateway</string><string>serve</string>
    <string>--socket</string><string>$RUN_DIR/gateway.sock</string>
    <string>--allow-user</string><string>$AGENT</string>
  </array>
  <key>EnvironmentVariables</key><dict><key>AEGIS_HOME</key><string>$HOME_DIR/home</string></dict>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>$HOME_DIR/gateway.log</string>
</dict></plist>
P
run install -m 0644 -o root -g wheel /tmp/dev.aegis.gateway.plist "$PLIST"
run launchctl bootstrap system "$PLIST"
cat <<T

Next (as an administrator):
  sudo -u _aegis env AEGIS_HOME=$HOME_DIR/home $BIN roots add <code dir readable by _aegis>
  sudo -u _aegis env AEGIS_HOME=$HOME_DIR/home $BIN policy apply <policy with require_isolation: true>
  sudo -u _aegis env AEGIS_HOME=$HOME_DIR/home $BIN session create --agent <name> --env development
Agent side (as $AGENT):
  aegis doctor --connect $RUN_DIR/gateway.sock
  MCP config: command "aegis", args ["mcp", "--connect", "$RUN_DIR/gateway.sock"]
T
