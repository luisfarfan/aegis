#!/usr/bin/env bash
# Separate-user mode on macOS (ADR 0014, docs/isolation.md): hidden custodian user `_aegis`,
# its private home, the socket directory, and a LaunchDaemon that runs the gateway. Changes
# the system: read it, then run it yourself as an administrator. Without --apply it only
# prints what it would do.
#
#   setup-macos.sh --agent-user <user> [--owner-user <user>]…       # print the plan
#   sudo setup-macos.sh --agent-user <user> --apply                  # do it (safe to repeat)
#   sudo setup-macos.sh --refresh --version <X.Y.Z> --apply         # after an upgrade
#   sudo setup-macos.sh --remove [--purge] --apply                   # undo it
#
# The service runs a root-owned copy in /usr/local/libexec/aegis. Its bytes come from --bin
# only when every directory of --bin's path is root-owned (a system install); otherwise the
# release --version is downloaded as root, checked against SHA256SUMS and unpacked in a
# root-only directory. A file you own (Homebrew, ~/.local/lib/aegis) is never copied: an
# agent running as you could swap it while sudo runs. --refresh does the same for a new
# version and restarts the service.
#
# The agent user is the account your coding agents run as. A separate macOS account is the
# strongest choice; with your own account, the vault is still out of reach of your agents.
# --remove stops the service and deletes the user. It keeps /var/aegis (the vault) unless
# --purge is given.
set -euo pipefail
# Root runs this, and sudo may keep the caller's PATH and HOME (macOS does): nothing of the
# caller's environment may pick a program (PATH, exported functions) or a configuration
# (~/.curlrc, a proxy, a CA bundle, gh's login) for the download and the install.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
while read -r _ _ f; do unset -f "$f"; done < <(declare -F)
unset CURL_HOME XDG_CONFIG_HOME GH_CONFIG_DIR GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GH_HOST \
  SSL_CERT_FILE SSL_CERT_DIR CURL_CA_BUNDLE SSLKEYLOGFILE http_proxy https_proxy HTTP_PROXY \
  HTTPS_PROXY ALL_PROXY all_proxy NO_PROXY no_proxy TAR_OPTIONS PERL5LIB PERL5OPT PERLLIB \
  BASH_ENV ENV CDPATH LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH
export HOME=/var/root TMPDIR=/tmp LC_ALL=C
AGENTS=(); OWNERS=(); APPLY=0; REMOVE=0; PURGE=0; REFRESH=0; BIN=/usr/local/bin/aegis
HOME_DIR=/var/aegis; RUN_DIR=/var/aegis-run; LABEL=dev.aegis.gateway
PLIST=/Library/LaunchDaemons/$LABEL.plist
STABLE_DIR=/usr/local/libexec/aegis; STABLE=$STABLE_DIR/aegis
VERSION=""; RELEASES=https://github.com/luisfarfan/aegis/releases/download; WHY=""
case $(uname -m) in arm64) TRIPLE=aarch64-apple-darwin ;; *) TRIPLE="" ;; esac
while [ $# -gt 0 ]; do
  case $1 in
    --agent-user) AGENTS+=("$2"); shift ;;
    --owner-user) OWNERS+=("$2"); shift ;;
    --bin) BIN=$2; shift ;;
    --version) VERSION=$2; shift ;;
    --apply) APPLY=1 ;;
    --refresh) REFRESH=1 ;;
    --remove) REMOVE=1 ;;
    --purge) PURGE=1 ;;
    *) echo "unknown: $1"; exit 2 ;;
  esac
  shift
done
# it becomes part of a URL and a path
if [ -n "$VERSION" ] && ! [[ $VERSION =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then echo "--version must be X.Y.Z: refused"; exit 1; fi
run() { echo "+ $*"; if [ $APPLY = 1 ]; then "$@"; fi; }
if [ $APPLY = 1 ] && [ "$(id -u)" != 0 ]; then echo "--apply needs sudo"; exit 1; fi
loaded() { launchctl print system/$LABEL >/dev/null 2>&1; }

# Is every directory from / down to $1, and $1, owned by root and not writable by group
# or others? Sets WHY when not.
root_chain() {
  local d p
  d=$(cd "$(dirname "$1")" 2>/dev/null && pwd -P) || { WHY="$1 does not exist"; return 1; }
  p=$d/$(basename "$1")
  [ -e "$p" ] || { WHY="$p does not exist"; return 1; }
  while :; do
    [ "$(stat -f %u "$p")" = 0 ] || { WHY="$p is not owned by root"; return 1; }
    [ -z "$(find "$p" -maxdepth 0 -perm +022 2>/dev/null)" ] || { WHY="$p is writable by group or others"; return 1; }
    [ "$p" = / ] && break; p=$(dirname "$p")
  done
}
# The gateway runs a binary as the custodian: nobody but root may be able to replace it.
safe_bin() { root_chain "$1" || { echo "$WHY: an agent could replace the binary"; exit 1; }; }

# gh for the attestation, only from a root-owned path that is not a link (a Homebrew gh
# lives in a Cellar the user owns) and with root's own login (HOME is root's).
root_gh() {
  local g
  for g in /usr/bin/gh /usr/local/bin/gh /opt/homebrew/bin/gh; do
    if [ -f "$g" ] && [ ! -L "$g" ] && root_chain "$g"; then echo "$g"; return 0; fi
  done
  return 1
}

# Download aegis $VERSION for this platform as root into a directory under $STABLE_DIR
# (already checked root-owned), check it against the release's SHA256SUMS (and its
# attestation when a root-owned gh is signed in for root), unpack it there. Sets FETCHED.
fetch_release() {
  local name=aegis-$VERSION-$TRIPLE base=$RELEASES/v$VERSION want got gh
  W=$(mktemp -d "$STABLE_DIR/.fetch.XXXXXX"); chmod 0700 "$W"; trap 'rm -rf "$W"' EXIT
  if ! curl -q -fsSL --proto =https --proto-redir =https --max-time 600 -o "$W/SHA256SUMS" "$base/SHA256SUMS" ||
     ! curl -q -fsSL --proto =https --proto-redir =https --max-time 600 -o "$W/$name.tar.gz" "$base/$name.tar.gz"; then
    echo "cannot download aegis $VERSION from $base (offline, or not a published release)."
    echo "Refused: the service only runs a verified release or a root-owned binary. Install aegis"
    echo "where only root can write (e.g. sudo install -m 0755 aegis /usr/local/bin/) and pass --bin."
    exit 1
  fi
  want=$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$W/SHA256SUMS")
  got=$(shasum -a 256 "$W/$name.tar.gz" | awk '{ print $1 }')
  if [ ${#want} != 64 ] || [ "$want" != "$got" ]; then echo "$name.tar.gz does not match SHA256SUMS: refused"; exit 1; fi
  echo "sha256 ok ($name.tar.gz)"
  if gh=$(root_gh) && "$gh" auth status >/dev/null 2>&1; then
    "$gh" attestation verify "$W/$name.tar.gz" --repo luisfarfan/aegis >/dev/null || { echo "attestation verification failed: refused"; exit 1; }
    echo "attestation verified"
  else
    echo "attestation: skipped (no root-owned gh signed in for root; SHA256SUMS was checked)"
  fi
  mkdir "$W/x"; tar -xzf "$W/$name.tar.gz" -C "$W/x"
  if [ ! -d "$W/x/$name" ] || [ -L "$W/x/$name" ]; then echo "unexpected archive layout: refused"; exit 1; fi
  FETCHED=$W/x/$name
}

# Install the service's copy in $STABLE_DIR (root:wheel, 0755, temp file + rename: a running
# gateway keeps its old file until it restarts). The bytes come from a source no one but
# root can write: $BIN if its whole path is root-owned (a system install), else the release
# of this aegis's version, downloaded and verified as root. A file you own (Homebrew's
# Cellar, ~/.local/lib/aegis) is never copied: it could be swapped under sudo.
install_bin() {
  local src="" from_dir f from
  [ -d /usr/local/libexec ] || run install -d -m 0755 -o root -g wheel /usr/local/libexec
  run install -d -m 0755 -o root -g wheel "$STABLE_DIR"
  if [ $APPLY = 1 ]; then safe_bin "$STABLE_DIR"; fi
  if [ -f "$BIN" ] && root_chain "$BIN"; then
    src=$(cd "$(dirname "$BIN")" && pwd -P)/$(basename "$BIN")
    if [ "$src" = "$STABLE" ]; then echo "$STABLE is already the service's copy"; return; fi
    from_dir=$(dirname "$src")
    echo "service binary source: $src (root-owned)"
  else
    [ -n "$VERSION" ] || { echo "$WHY, and no --version to download: refused"; exit 1; }
    [ -n "$TRIPLE" ] || { echo "no release archive for $(uname -m): pass a root-owned --bin"; exit 1; }
    echo "service binary source: release v$VERSION, downloaded and verified as root ($BIN is not used: $WHY)"
    if [ $APPLY = 1 ]; then
      fetch_release; from_dir=$FETCHED
    else
      echo "+ download $RELEASES/v$VERSION/aegis-$VERSION-$TRIPLE.tar.gz and SHA256SUMS into $STABLE_DIR/.fetch.*, verify, unpack"
      from_dir="<release v$VERSION>"
    fi
  fi
  for f in aegis aegis-presence; do
    from=$from_dir/$f
    if [ -n "$src" ] && ! root_chain "$from"; then
      if [ $f = aegis ]; then echo "$WHY: refused"; exit 1; fi
      echo "skipping $from: $WHY"; continue
    fi
    if [ $APPLY = 1 ] && { [ ! -f "$from" ] || [ -L "$from" ]; }; then
      if [ $f = aegis ]; then echo "no regular file $from: refused"; exit 1; fi
      continue
    fi
    run install -m 0755 -o root -g wheel "$from" "$STABLE_DIR/.$f.new"
    run mv -f "$STABLE_DIR/.$f.new" "$STABLE_DIR/$f"
  done
  if [ $APPLY = 1 ]; then safe_bin "$STABLE"; echo "service binary: $STABLE ($("$STABLE" --version))"; fi
}
reload() {
  if loaded; then
    run launchctl bootout system/$LABEL
    if [ $APPLY = 1 ]; then for _ in 1 2 3 4 5 6 7 8 9 10; do loaded || break; sleep 1; done; fi
  fi
  run launchctl bootstrap system "$PLIST"
}

# Argument $2 of the service in the plist $1; empty when there is none.
service_arg() { /usr/libexec/PlistBuddy -c "Print :ProgramArguments:$2" "$1" 2>/dev/null || true; }
# Does the plist $1 run $STABLE, with no second path to aegis after it?
service_ok() {
  [ "$(service_arg "$1" 0)" = "$STABLE" ] || return 1
  case $(service_arg "$1" 1) in */aegis) return 1 ;; esac
}
# Make the plist $1 run $STABLE with the arguments it has. Not with `plutil -replace`: given
# an array item, macOS 27 inserts and keeps the old program as an argument, and the gateway
# exits with a usage error. A plist left like that by 2.3.0 is repaired too.
point_service() {
  /usr/libexec/PlistBuddy -c "Set :ProgramArguments:0 $STABLE" "$1"
  while case $(service_arg "$1" 1) in */aegis) true ;; *) false ;; esac; do
    /usr/libexec/PlistBuddy -c "Delete :ProgramArguments:1" "$1"
  done
}

if [ $REFRESH = 1 ]; then
  [ -e "$PLIST" ] || { echo "separate-user mode is not set up ($PLIST is missing): run aegis isolation setup"; exit 1; }
  install_bin
  if ! service_ok "$PLIST"; then
    # an install from before 2.3.0 runs its binary in place: point the service at the copy
    echo "+ point $PLIST at $STABLE (was $(service_arg "$PLIST" 0) $(service_arg "$PLIST" 1))"
    if [ $APPLY = 1 ]; then
      T=$(mktemp); cp "$PLIST" "$T"
      point_service "$T"
      { plutil -lint "$T" >/dev/null && service_ok "$T"; } || { echo "rewritten plist is not valid"; rm -f "$T"; exit 1; }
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
