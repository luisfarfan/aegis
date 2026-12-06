#!/bin/bash
# Reproduce the two backup findings with synthetic values. Usage: repro-backup.sh <aegis> <tmpdir>
set -u
A=$1; T=$2; PP=$T/pp.txt
unset AEGIS_SESSION_TOKEN AEGIS_AGENT AI_AGENT CLAUDECODE CLAUDE_CODE_ENTRYPOINT CLAUDE_CODE_SESSION_ID CLAUDE_PID CODEX_SANDBOX CODEX_SANDBOX_NETWORK_DISABLED GEMINI_CLI CURSOR_AGENT
rm -rf "$T"; mkdir -p "$T"; echo "correct horse battery staple" > $PP
a() { "$A" --home "$1" "${@:2}"; }
a $T/vault init --backend file >/dev/null
a $T/recovery init --backend file >/dev/null          # an independent recovery identity
printf 'AEGIS-CANARY-bk-0001' | a $T/vault secret put aegis://shared/dev/api-key >/dev/null
a $T/vault session create --agent test-agent --ttl 1h --json > $T/session.json 2>/dev/null
SID=$(python3 -c "import json;print(json.load(open('$T/session.json'))['session']['id'])")
a $T/vault backup --out $T/b.bak --recipient "$(cat $T/recovery/keys/recipient.txt)" >/dev/null
a $T/vault session revoke "$SID" >/dev/null
echo "1) restore with ONLY the independent recovery identity:"
a $T/recovery key export --out $T/recovery.id --passphrase-file $PP >/dev/null
a $T/r1 restore --from $T/b.bak --identity-export $T/recovery.id --passphrase-file $PP 2>&1 | tail -2
echo "2) restore with the vault identity; status of the session revoked after the backup:"
a $T/vault key export --out $T/vault.id --passphrase-file $PP >/dev/null
a $T/r2 restore --from $T/b.bak --identity-export $T/vault.id --passphrase-file $PP >/dev/null 2>&1
a $T/r2 session list --all --json 2>/dev/null | python3 -c "import json,sys; d=json.load(sys.stdin); d=d if isinstance(d,list) else d.get('sessions',d); print([ (s['id']=='$SID') and s['status'] for s in d])"
