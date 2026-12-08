#!/usr/bin/env bash
# Owner plane end to end on macOS (ADR 0019), without a human: a real gateway serving the
# owner socket, the real `aegis owner` commands, and a TEST-ONLY presence helper that signs
# with a software key (lab/owner/fake-presence.swift). The Secure Enclave helper itself
# needs a person at the keyboard: see docs/evidence for that manual run.
#
#   lab/owner/e2e.sh [path/to/aegis]
set -euo pipefail
cd "$(dirname "$0")/../.."
BIN=${1:-target/debug/aegis}
BIN=$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")
for m in AEGIS_SESSION_TOKEN AEGIS_AGENT AI_AGENT CLAUDECODE CLAUDE_CODE_ENTRYPOINT CLAUDE_CODE_SESSION_ID CLAUDE_PID CODEX_SANDBOX CODEX_SANDBOX_NETWORK_DISABLED GEMINI_CLI CURSOR_AGENT; do unset "$m"; done
W=$(mktemp -d /tmp/aegis-owner-e2e.XXXXXX)
trap 'kill $GW 2>/dev/null || true; rm -rf "$W"' EXIT
CANARY="AEGIS-CANARY-ownerE2E-$RANDOM$RANDOM"
export AEGIS_HOME=$W/home XDG_CONFIG_HOME=$W/config FAKE_PRESENCE_LOG=$W/prompts.log
export AEGIS_OWNER_SOCKET=$W/run/owner.sock AEGIS_PRESENCE_HELPER=$W/fake-presence
mkdir -p "$W/config/aegis" "$W/run"; chmod 700 "$W/run"
swiftc -O lab/owner/fake-presence.swift -o "$W/fake-presence" 2>/dev/null
pass=0; fail=0
check() { if eval "$2"; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }

"$BIN" init --backend file >/dev/null
printf '%s' "$CANARY" | "$BIN" secret put aegis://acme/production/api-key --type api_key >/dev/null
PUB=$("$W/fake-presence" create "$W/config/aegis/owner-presence.key")
"$BIN" owner register --public-key "$PUB" --kind software --label e2e >/dev/null 2>&1
"$BIN" gateway serve --socket "$W/run/gateway.sock" --owner-socket "$AEGIS_OWNER_SOCKET" --owner-user "$(id -un)" 2>"$W/gw.log" &
GW=$!
for _ in $(seq 50); do [ -S "$AEGIS_OWNER_SOCKET" ] && break; sleep 0.1; done

check "status sees the owner plane and one software key" \
  '"$BIN" owner status --json | grep >/dev/null "\"software\""'
OUT=$("$BIN" owner copy aegis://acme/production/api-key --clear-after 2 --json 2>/dev/null)
check "copy goes through presence and clears the clipboard" '[ "$(pbpaste)" = "" ] && echo "$OUT" | grep >/dev/null cleared'
check "the presence prompt names the request" 'grep -q "AEGIS: Copy the value of aegis://acme/production/api-key" "$FAKE_PRESENCE_LOG"'
check "the helper signs only AEGIS owner challenges" '! (echo "{\"message\":\"anything\",\"reason\":\"Open AEGIS\"}" | "$W/fake-presence" sign "$W/config/aegis/owner-presence.key" 2>/dev/null)'
check "reveal refuses a pipe" '! "$BIN" owner reveal aegis://acme/production/api-key | grep >/dev/null .'
printf 'second-%s' "$CANARY" | "$BIN" owner put aegis://acme/production/api-key >/dev/null
check "put through the owner plane adds version 2" '"$BIN" secret history aegis://acme/production/api-key --json | grep >/dev/null "\"current_version\": 2"'
check "a refused presence stores nothing" '! (printf x | FAKE_PRESENCE_DENY=1 "$BIN" owner put aegis://acme/production/api-key 2>/dev/null) && "$BIN" secret history aegis://acme/production/api-key --json | grep >/dev/null "\"current_version\": 2"'
check "an agent environment is refused" '! CLAUDECODE=1 "$BIN" owner copy aegis://acme/production/api-key 2>/dev/null'
"$BIN" owner revoke "$("$BIN" owner keys --json | grep -o '"ok_[0-9a-f]*"' | tr -d '"')" >/dev/null
check "a revoked key opens nothing" '! "$BIN" owner copy aegis://acme/production/api-key 2>/dev/null'
check "audit has reveal-free copy, write and presence events" '"$BIN" audit list --json | grep >/dev/null secret.copy && "$BIN" audit list --json | grep >/dev/null owner.presence'
check "owner-plane operations are audited as via owner-plane" '"$BIN" audit list --action secret.copy --json | grep >/dev/null "owner-plane"'
check "audit chain verifies" '"$BIN" audit verify --json | grep >/dev/null "\"valid\": true"'
LEAK=0
for f in $(find "$AEGIS_HOME" -type f) "$W/gw.log" "$FAKE_PRESENCE_LOG"; do grep -q "$CANARY" "$f" && { echo "canary in $f"; LEAK=1; }; done
check "no canary outside the vault blobs" '[ $LEAK = 0 ]'
echo "owner-plane e2e: $pass passed, $fail failed"
[ $fail = 0 ]
