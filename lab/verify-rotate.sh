#!/bin/bash
# kill -9 at a given delay during `aegis key rotate`, then complete and verify every value.
set -u
A=$1; H=$2; N=$3; DELAY=$4
unset AEGIS_SESSION_TOKEN AEGIS_AGENT AI_AGENT CLAUDECODE CLAUDE_CODE_ENTRYPOINT CLAUDE_CODE_SESSION_ID CLAUDE_PID CODEX_SANDBOX CODEX_SANDBOX_NETWORK_DISABLED GEMINI_CLI CURSOR_AGENT
export AEGIS_HOME=$H
rm -rf "$H" "$H.r" "$H.id" "$H.bak"; "$A" init --backend file >/dev/null
for i in $(seq 1 $N); do printf "AEGIS-CANARY-rot%04d" $i | "$A" secret put aegis://shared/dev/k$i >/dev/null; done
"$A" key rotate --yes >/dev/null 2>&1 & p=$!; sleep "$DELAY"; kill -9 $p 2>/dev/null; wait $p 2>/dev/null
echo "rotation killed after ${DELAY}s; journal present: $([ -f $H/keys/rotation.json ] && echo yes || echo no)"
"$A" key rotate --yes 2>&1 | tail -1
"$A" key retire --yes 2>&1 | tail -1
"$A" backup --out "$H.bak" >/dev/null && rm -rf "$H.r" && "$A" key export --out "$H.id" --passphrase-file /private/tmp/claude-501/s/195582583399/scratchpad/pp.txt >/dev/null 2>&1; echo "values verified by restore:"; "$A" --home "$H.r" restore --from "$H.bak" --identity-export "$H.id" --passphrase-file /private/tmp/claude-501/s/195582583399/scratchpad/pp.txt --json 2>&1 | grep -o '"verified_secrets": *[0-9]*'
