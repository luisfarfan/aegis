#!/usr/bin/env bash
# Real MCP client check: Claude Code and Codex talk to `aegis mcp` on a synthetic home.
#
# Manual, never in CI. It uses the local login of each client, makes one short model request
# per client, and stores only synthetic data. The clients' own configuration is not modified:
# Claude Code gets --mcp-config with --strict-mcp-config, and Codex gets -c overrides.
#
# Usage: lab/mcp_clients.sh [claude] [codex]      Evidence: lab/out/mcp-clients/
set -uo pipefail
cd "$(dirname "$0")/.."
BIN=$PWD/target/release/aegis
OUT=$PWD/lab/out/mcp-clients
rm -rf "$OUT" && mkdir -p "$OUT/code/demo"
export AEGIS_HOME=$OUT/home
MARKERS=(AEGIS_SESSION_TOKEN AEGIS_AGENT AI_AGENT CLAUDECODE CLAUDE_CODE_ENTRYPOINT CLAUDE_CODE_SESSION_ID
         CLAUDE_PID CODEX_SANDBOX CODEX_SANDBOX_NETWORK_DISABLED GEMINI_CLI CURSOR_AGENT)
UNSET=(); for m in "${MARKERS[@]}"; do UNSET+=(-u "$m"); done
human() { env "${UNSET[@]}" AEGIS_HOME="$AEGIS_HOME" "$BIN" "$@"; }
CANARY="AEGIS-CANARY-mcpclient$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
REF=aegis://demo/development/stripe/secret-key
PASS=0; FAIL=0
check() { if eval "$1"; then PASS=$((PASS+1)); echo "  ok   $2"; else FAIL=$((FAIL+1)); echo "  FAIL $2"; fi; }

echo "== setup (synthetic)"
human init --backend file >/dev/null
printf 'STRIPE_SECRET_KEY=%s\n' "$CANARY" > "$OUT/code/demo/.env"
printf 'version: 1\nproject: demo\nenvironment: development\nconfiguration:\n  STRIPE_SECRET_KEY: {ref: %s, access: runtime}\n' "$REF" \
  > "$OUT/code/demo/aegis.yaml"
human roots add "$OUT/code" >/dev/null && human scan >/dev/null
printf %s "$CANARY" | human secret put "$REF" >/dev/null
cat > "$OUT/policy.yaml" <<'YAML'
version: 1
default: deny
rules:
  - id: clients-read-metadata
    effect: allow
    principals: [{kind: agent, name: "client-*"}]
    operations: [inventory.read, secret.describe]
    environments: [development]
YAML
human policy apply "$OUT/policy.yaml" >/dev/null
PROMPT="Use only the MCP server named aegis. Call its secrets_search tool with the query STRIPE_SECRET_KEY. Then answer with: the exact names of every tool the aegis server offers, and every aegis:// reference the search returned. Do not run shell commands or edit files."

run_client() {
  local name=$1; shift
  local token="$OUT/$name.token"
  (umask 077; human session create --agent "client-$name" --ttl 15m --env development > "$token")
  echo "== $name"
  "$@" > "$OUT/$name.out" 2> "$OUT/$name.err"; local rc=$?
  check "[ $rc -eq 0 ]" "$name exited 0 (rc=$rc)"
  check "grep -q 'secrets_search' '$OUT/$name.out'" "$name lists the aegis tools"
  check "grep -q '$REF' '$OUT/$name.out'" "$name received the reference from secrets_search"
  check "! grep -qE 'get_secret|exec_command' '$OUT/$name.out'" "$name saw no value-returning or exec tool"
  check "! grep -rq '$CANARY' '$OUT/$name.out' '$OUT/$name.err'" "the value never reached $name"
  human --json audit list --limit 200 > "$OUT/$name.audit.json"
  check "python3 -c \"import json,sys; e=json.load(open('$OUT/$name.audit.json')); sys.exit(0 if any(x['actor']=='client-$name' and x['action']=='mcp.secrets_search' for x in e) else 1)\"" \
        "audit records mcp.secrets_search by client-$name"
}

ARGS=" $* "
if [[ $# -eq 0 || "$ARGS" == *" claude "* ]] && command -v claude >/dev/null; then
  printf '{"mcpServers":{"aegis":{"command":"%s","args":["mcp","--token-file","%s"],"env":{"AEGIS_HOME":"%s"}}}}\n' \
    "$BIN" "$OUT/claude.token" "$AEGIS_HOME" > "$OUT/claude-mcp.json"
  run_client claude env "${UNSET[@]}" claude -p --mcp-config "$OUT/claude-mcp.json" --strict-mcp-config \
    --allowedTools "mcp__aegis__secrets_search" --output-format text "$PROMPT"
fi
if [[ $# -eq 0 || "$ARGS" == *" codex "* ]] && command -v codex >/dev/null; then
  run_client codex env "${UNSET[@]}" codex exec --skip-git-repo-check -s read-only \
    -c "mcp_servers.aegis.command=\"$BIN\"" \
    -c "mcp_servers.aegis.args=[\"mcp\",\"--token-file\",\"$OUT/codex.token\"]" \
    -c "mcp_servers.aegis.env={AEGIS_HOME=\"$AEGIS_HOME\"}" \
    "$PROMPT"
fi
rm -f "$OUT/code/demo/.env"
human session list --all > "$OUT/sessions.txt" 2>&1
for s in $(human --json session list | python3 -c "import json,sys; print(' '.join(x['id'] for x in json.load(sys.stdin)))"); do
  human session revoke "$s" >/dev/null
done
check "! grep -rq '$CANARY' '$OUT' --exclude-dir=home" "no value anywhere in the evidence"
echo "== $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
