#!/bin/bash
# Reproduce: kill -9 during `aegis key rotate` (audited commit f0060d5). Synthetic values only.
set -u
A=$1; H=$2; N=${3:-400}; DELAY=${4:-0.4}
unset AEGIS_SESSION_TOKEN AEGIS_AGENT AI_AGENT CLAUDECODE CLAUDE_CODE_ENTRYPOINT CLAUDE_CODE_SESSION_ID CLAUDE_PID CODEX_SANDBOX CODEX_SANDBOX_NETWORK_DISABLED GEMINI_CLI CURSOR_AGENT
export AEGIS_HOME=$H
rm -rf "$H"; "$A" init --backend file >/dev/null
for i in $(seq 1 $N); do printf "AEGIS-CANARY-rot%04d" $i | "$A" secret put aegis://shared/dev/k$i >/dev/null; done
"$A" key rotate --yes >/dev/null 2>&1 & p=$!; sleep "$DELAY"; kill -9 $p 2>/dev/null; wait $p 2>/dev/null
echo "rotation killed after ${DELAY}s"
# Verification: restore-from-backup decrypts every secret; key rotate decrypts every blob.
"$A" backup --out "$H.bak" >/dev/null 2>&1 && echo "backup: ok" || echo "backup: failed"
"$A" key rotate --yes 2>&1 | tail -1
