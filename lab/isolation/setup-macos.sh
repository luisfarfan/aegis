#!/usr/bin/env bash
# Separate-user mode on macOS (ADR 0014, docs/isolation.md): hidden custodian user `_aegis`,
# its private home, the socket directory, and a LaunchDaemon that runs the gateway. Changes
# the system: read it, then run it yourself as an administrator. Without --apply it only
# prints what it would do.
#
#   setup-macos.sh --agent-user <user> [--owner-user <user>]…       # print the plan
#   sudo setup-macos.sh --agent-user <user> --apply                  # do it (safe to repeat)
#   sudo setup-macos.sh --refresh --bin <new aegis> --apply          # after an upgrade
#   sudo setup-macos.sh --remove [--purge] --apply                   # undo it
#
# The service never runs --bin in place: it runs a root-owned copy in /usr/local/libexec/aegis,
# so a Homebrew or standalone install (owned by you, removed by upgrades) works, and an agent
# running as you cannot replace the binary the custodian runs. --refresh copies a new --bin
# there and restarts the service.
#
# The agent user is the account your coding agents run as. A separate macOS account is the
# strongest choice; with your own account, the vault is still out of reach of your agents.
# --remove stops the service and deletes the user. It keeps /var/aegis (the vault) unless
# --purge is given.
set -euo pipefail
AGENTS=(); OWNERS=(); APPLY=0; REMOVE=0; PURGE=0; REFRESH=0; BIN=${AEGIS_BIN:-/usr/local/bin/aegis}
HOME_DIR=/var/aegis; RUN_DIR=/var/aegis-run; LABEL=dev.aegis.gateway
PLIST=/Library/LaunchDaemons/$LABEL.plist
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
loaded() { launchctl print system/$LABEL >/dev/null 2>&1; }

# The gateway runs a binary as the custodian: nobody but root may be able to replace it.
safe_bin() {
  local p; p=$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")
  while :; do
    [ "$(stat -f %u "$p")" = 0 ] || { echo "$p is not owned by root: an agent could replace the binary"; exit 1; }
    [ -z "$(find "$p" -maxdepth 0 -perm +022 2>/dev/null)" ] || { echo "$p is writable by group or others"; exit 1; }
    [ "$p" = / ] && break; p=$(dirname "$p")
  done
}
# Copy $BIN (and aegis-presence beside it) to $STABLE_DIR, root:wheel 0755, through a temp
# file and a rename: a running gateway keeps its old file until it restarts.
install_bin() {
  [ -x "$BIN" ] || { echo "no aegis binary at $BIN (install it first, or pass --bin)"; exit 1; }
  local src; src=$(cd "$(dirname "$BIN")" && pwd -P)/$(basename "$BIN")
  [ "$src" = "$STABLE" ] && { echo "$STABLE is already the service's copy"; return; }
  [ -d /usr/local/libexec ] || run install -d -m 0755 -o root -g wheel /usr/local/libexec
  run install -d -m 0755 -o root -g wheel "$STABLE_DIR"
  for f in aegis aegis-presence; do
    local from; from=$(dirname "$src")/$f; [ $f = aegis ] && from=$src
    [ -f "$from" ] || continue
    run install -m 0755 -o root -g wheel "$from" "$STABLE_DIR/.$f.new"
    run mv -f "$STABLE_DIR/.$f.new" "$STABLE_DIR/$f"
  done
  if [ $APPLY = 1 ]; then safe_bin "$STABLE"; fi
  echo "service binary: $STABLE ($("$src" --version 2>/dev/null || echo "version unknown"))"
}
reload() {
  if loaded; then
    run launchctl bootout system/$LABEL
    if [ $APPLY = 1 ]; then for _ in 1 2 3 4 5 6 7 8 9 10; do loaded || break; sleep 1; done; fi
  fi
  run launchctl bootstrap system "$PLIST"
}

if [ $REFRESH = 1 ]; then
  [ -e "$PLIST" ] || { echo "separate-user mode is not set up ($PLIST is missing): run aegis isolation setup"; exit 1; }
  install_bin
  CUR=$(plutil -extract ProgramArguments.0 raw -o - "$PLIST")
  if [ "$CUR" != "$STABLE" ]; then
    # an install from before 2.3.0 runs $CUR in place: point the service at the copy
    echo "+ point $PLIST at $STABLE (was $CUR)"
    if [ $APPLY = 1 ]; then
      T=$(mktemp); cp "$PLIST" "$T"
      plutil -replace ProgramArguments.0 -string "$STABLE" "$T"
      plutil -lint "$T" >/dev/null || { echo "rewritten plist is not valid"; rm -f "$T"; exit 1; }
      install -m 0644 -o root -g wheel "$T" "$PLIST"; rm -f "$T"
    fi
    reload
  elif loaded; then
    run launchctl kickstart -k system/$LABEL
  else
    run launchctl bootstrap system "$PLIST"
  fi
  exit 0
fi

if [ $REMOVE = 1 ]; then
  if loaded; then run launchctl bootout system/$LABEL; fi
  run rm -f $PLIST
  run rm -rf "$STABLE_DIR"
  if id _aegis >/dev/null 2>&1; then run dscl . -delete /Users/_aegis; fi
  if dscl . -read /Groups/_aegis >/dev/null 2>&1; then run dscl . -delete /Groups/_aegis; fi
  run rm -rf $RUN_DIR
  if [ $PURGE = 1 ]; then run rm -rf $HOME_DIR
  else
    # the uid is free again: nobody who gets it later may own the vault
    if [ -e $HOME_DIR ]; then run chown -R 0:0 $HOME_DIR; fi
    echo "kept $HOME_DIR (the vault); --purge deletes it"
  fi
  exit 0
fi

[ ${#AGENTS[@]} -gt 0 ] || { echo "give --agent-user <name>"; exit 2; }
ALLOW=""
for a in "${AGENTS[@]}"; do
  id "$a" >/dev/null 2>&1 || { echo "no user $a"; exit 1; }
  ALLOW="$ALLOW<string>--allow-user</string><string>$a</string>"
done
if [ ${#OWNERS[@]} -gt 0 ]; then
  # the owner plane (ADR 0019): reachable by these users, every request needs presence
  ALLOW="$ALLOW<string>--owner-socket</string><string>$RUN_DIR/owner.sock</string>"
  for o in "${OWNERS[@]}"; do
    id "$o" >/dev/null 2>&1 || { echo "no user $o"; exit 1; }
    ALLOW="$ALLOW<string>--owner-user</string><string>$o</string>"
  done
fi
install_bin
BIN=$STABLE

if ! id _aegis >/dev/null 2>&1; then
  # a free id below 500 (the hidden system range), for both the user and its group
  N=""
  for i in $(seq 480 499); do
    if ! dscl . -search /Users UniqueID "$i" | grep . >/dev/null && ! dscl . -search /Groups PrimaryGroupID "$i" | grep . >/dev/null; then N=$i; break; fi
  done
  [ -n "$N" ] || { echo "no free id between 480 and 499"; exit 1; }
  echo "custodian _aegis: uid and gid $N"
  run dscl . -create /Groups/_aegis
  run dscl . -create /Groups/_aegis PrimaryGroupID "$N"
  run dscl . -create /Users/_aegis
  run dscl . -create /Users/_aegis UniqueID "$N"
  run dscl . -create /Users/_aegis PrimaryGroupID "$N"
  run dscl . -create /Users/_aegis UserShell /usr/bin/false
  run dscl . -create /Users/_aegis Password "*"
  run dscl . -create /Users/_aegis RealName "AEGIS custodian"
  run dscl . -create /Users/_aegis NFSHomeDirectory "$HOME_DIR"
  run dscl . -create /Users/_aegis IsHidden 1
fi
run mkdir -p "$HOME_DIR" "$RUN_DIR"
run chown -R _aegis:_aegis "$HOME_DIR" "$RUN_DIR" # a home kept by an earlier --remove may carry an old uid
run chmod 0700 "$HOME_DIR"
run chmod 0755 "$RUN_DIR"
if [ ! -e "$HOME_DIR/home/registry.db" ]; then
  run sudo -u _aegis env AEGIS_HOME="$HOME_DIR/home" "$BIN" init --backend file
fi
plist() {
  cat <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>UserName</key><string>_aegis</string>
  <key>ProgramArguments</key><array>
    <string>$BIN</string><string>gateway</string><string>serve</string>
    <string>--socket</string><string>$RUN_DIR/gateway.sock</string>
    $ALLOW
  </array>
  <key>EnvironmentVariables</key><dict><key>AEGIS_HOME</key><string>$HOME_DIR/home</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>$HOME_DIR/gateway.log</string>
</dict></plist>
P
}
echo "+ write $PLIST:"; plist | sed 's/^/    /'
if [ $APPLY = 1 ]; then
  # through a file: the BSD install cannot read /dev/stdin
  T=$(mktemp); plist > "$T"
  plutil -lint "$T" >/dev/null || { echo "generated plist is not valid"; rm -f "$T"; exit 1; }
  install -m 0644 -o root -g wheel "$T" "$PLIST"; rm -f "$T"
fi
reload
cat <<T

Administer (as an administrator):
  sudo -u _aegis env AEGIS_HOME=$HOME_DIR/home $BIN <command>
Owner side (Studio, aegis owner): aegis owner init, then aegis owner status
Agent side (as ${AGENTS[*]}):
  aegis doctor --connect $RUN_DIR/gateway.sock
  MCP config: command "aegis", args ["mcp", "--connect", "$RUN_DIR/gateway.sock", "--token-file", "<0600 file>"]
T
