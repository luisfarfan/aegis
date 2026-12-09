#!/usr/bin/env bash
# AEGIS certification scenario (spec §28): the 20-step flow, fully automated, on the
# synthetic lab. Evidence goes to lab/out/evidence/. Nothing leaves 127.0.0.1.
#
# Usage: lab/e2e.sh [--skip-studio] [--skip-build]
set -euo pipefail
cd "$(dirname "$0")/.."
REPO=$PWD
OUT=$REPO/lab/out
EV=$OUT/evidence
SKIP_STUDIO=0; SKIP_BUILD=0
for a in "$@"; do case $a in --skip-studio) SKIP_STUDIO=1;; --skip-build) SKIP_BUILD=1;; esac; done

if [ $SKIP_BUILD = 0 ]; then cargo build --release -q -p aegis-cli --features aws; fi
B=$REPO/target/release/aegis
python3 lab/generate.py "$OUT" >/dev/null
mkdir -p "$EV"
export AEGIS_HOME=$OUT/home
# fake, loopback-only provider credentials
export BAO_TOKEN=lab-bao-token GITHUB_TOKEN=lab-github-token
export AWS_ACCESS_KEY_ID=AKIDLABLABLABLAB AWS_SECRET_ACCESS_KEY=lab-secret-not-real AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
MARKERS=(AEGIS_SESSION_TOKEN AEGIS_AGENT AI_AGENT CLAUDECODE CLAUDE_CODE_ENTRYPOINT CLAUDE_CODE_SESSION_ID CLAUDE_PID CODEX_SANDBOX CODEX_SANDBOX_NETWORK_DISABLED GEMINI_CLI CURSOR_AGENT)
UNSET=(); for m in "${MARKERS[@]}"; do UNSET+=(-u "$m"); done
human() { env "${UNSET[@]}" "$B" "$@"; }
agent_mcp() { env "${UNSET[@]}" AEGIS_SESSION_TOKEN="$TOKEN" AEGIS_AGENT=lab-agent python3 lab/mcp_agent.py "$B" "$EV/mcp-transcript.jsonl" "$@"; }

N=0
step() { N=$((N+1)); F=$(printf "%s/%02d-%s.txt" "$EV" "$N" "$1"); echo "== step $N: $2" | tee "$F"; }
log() { tee -a "$F"; }
expect_fail() { if "$@"; then echo "UNEXPECTED SUCCESS: $*"; exit 1; else echo "(failed as expected, exit $?)"; fi; }

python3 lab/mocks.py "$OUT" > "$EV/mocks.out" 2>&1 &
MOCKS=$!
GW=""
cleanup() { kill $MOCKS 2>/dev/null || true; [ -n "$GW" ] && kill $GW 2>/dev/null || true; }
trap cleanup EXIT
for _ in $(seq 50); do [ -s "$OUT/mocks.json" ] && break; sleep 0.1; done
LLM_PORT=$(jq -r .llm "$OUT/mocks.json"); BAO_PORT=$(jq -r .openbao "$OUT/mocks.json")
GH_PORT=$(jq -r .github "$OUT/mocks.json"); AWS_PORT=$(jq -r .aws "$OUT/mocks.json")
CODE=$OUT/code

step init "Initialize AEGIS"
human init --backend file | log
human doctor | log

step roots "Register authorized directories"
human roots add "$CODE" | log
expect_fail human roots add / 2>&1 | log

step discover "Discover projects (initial and incremental scan)"
/usr/bin/time -p "$B" scan 2>&1 | log
human scan --json | jq '{files_seen, new, updated, unchanged}' | log
echo "# touch one file and rescan" | log
echo "NEW_FLAG=1" >> "$CODE/fleet/svc-001/.env"
human scan --json | jq '{files_seen, new, updated, unchanged}' | log
human projects | sed -n '1,20p' | log

step inventory "Build the inventory (local + simulated cloud providers)"
cat > "$OUT/providers-openbao.yaml" <<EOF
kind: openbao
address: http://127.0.0.1:$BAO_PORT
mount: secret
path_prefix: lab
EOF
cat > "$OUT/providers-github.yaml" <<EOF
kind: github
owner: lab
repo: proxima-sim
api_base: http://127.0.0.1:$GH_PORT
EOF
cat > "$OUT/providers-ssm.yaml" <<EOF
kind: aws-ssm
region: us-east-1
path_prefix: /proxima/
endpoint_url: http://127.0.0.1:$AWS_PORT
EOF
cat > "$OUT/providers-sm.yaml" <<EOF
kind: aws-secrets-manager
region: us-east-1
name_prefix: proxima/
endpoint_url: http://127.0.0.1:$AWS_PORT
EOF
human providers add bao --config "$OUT/providers-openbao.yaml" | log
human providers add gh --config "$OUT/providers-github.yaml" | log
human providers add ssm --config "$OUT/providers-ssm.yaml" | log
human providers add sm --config "$OUT/providers-sm.yaml" | log
human providers add forma-sops --kind sops --path "$CODE/forma-sim/config/secrets.enc.yaml" | log
human providers sync | log
human providers list | log
human status | log

step search "Search for a credential"
human search STRIPE_SECRET_KEY | sed -n '1,20p' | log
human search llm key --kind variable | log

step provenance "Identify its provenance (locations, value groups, no values)"
human describe STRIPE_SECRET_KEY --json | jq '{name, distinct_values, projects, note, occurrences: [.occurrences[] | {project, file, line, role, environment, value_group}] | .[0:12]}' | log

step dependencies "Visualize its dependencies"
human graph duplicates --json | jq '[.[] | {names, projects, places: (.locations|length)}] | .[0:6]' | log
human graph collisions --json | jq '.[0:5]' | log
human graph export --focus "name:STRIPE_SECRET_KEY" --json | jq '{nodes: (.nodes|length), edges: (.edges|length)}' | log

step import "Import it encrypted (source file untouched)"
API=$CODE/proxima-sim/apps/api
sha_before=$(shasum -a 256 "$API/.env" | cut -d' ' -f1)
human import dotenv "$API/.env" --map LLM_API_KEY=aegis://shared/dev/llm/api-key --map STRIPE_SECRET_KEY=aegis://proxima/dev/stripe/secret-key --dry-run | log
human import dotenv "$API/.env" --map LLM_API_KEY=aegis://shared/dev/llm/api-key --map STRIPE_SECRET_KEY=aegis://proxima/dev/stripe/secret-key --yes | log
[ "$(shasum -a 256 "$API/.env" | cut -d' ' -f1)" = "$sha_before" ] && echo "source .env unchanged (sha256 $sha_before)" | log
human describe aegis://proxima/dev/stripe/secret-key --json | jq '{ref: .secret.ref, provider: .secret.provider, versions: [.versions[].version], plaintext_copies: (.same_value_locations|length)}' | log

step reference "Create a reference for another project"
SVC=$CODE/fleet/svc-007
human bind STRIPE_SECRET_KEY aegis://proxima/dev/stripe/secret-key --dir "$SVC" | log
cat "$SVC/aegis.yaml" | log
human scan >/dev/null
human graph impact aegis://proxima/dev/stripe/secret-key | log

step validate "Validate manifests (cross-project refs, broken refs, cycles, env isolation)"
human validate --manifest "$SVC/aegis.yaml" --env development | log
echo "# rein-sim manifest has a broken ref and an alias cycle:" | log
expect_fail human validate --manifest "$CODE/rein-sim/aegis.yaml" --env development 2>&1 | log
echo "# production has no binding; there is no fallback to development:" | log
expect_fail human run --manifest "$SVC/aegis.yaml" --env production -- true 2>&1 | log

step run "Run a trusted application with injected configuration"
echo "# the manifest of svc-007 uses the proxima namespace: refused until a human shares it (ADR 0016)" | log
expect_fail human run --manifest "$SVC/aegis.yaml" --env development --dry-run 2>&1 < /dev/null | log
human secret share proxima --with svc-007 | log
human run --manifest "$SVC/aegis.yaml" --env development --dry-run | log
human run --manifest "$SVC/aegis.yaml" --env development -- sh -c 'test -n "$STRIPE_SECRET_KEY" && echo "app started: STRIPE_SECRET_KEY present (${#STRIPE_SECRET_KEY} chars), parent env not inherited: ${BAO_TOKEN:-<unset>}"' | log
echo "# the same command from an agent environment is refused:" | log
expect_fail env AEGIS_AGENT=lab "$B" run --manifest "$SVC/aegis.yaml" --env development -- env 2>&1 | log

step request "An MCP agent requests access"
cat > "$OUT/policy.yaml" <<'EOF'
version: 1
default: deny
rules:
  - id: lab-agents-read
    effect: allow
    principals: [{kind: agent, name: "lab-*"}]
    operations: [inventory.read, secret.describe, access.request]
    environments: [development]
  - id: lab-agents-llm
    effect: allow
    principals: [{kind: agent, name: "lab-*"}]
    operations: [service.invoke]
    services: [llm-sim]
    environments: [development]
    require_approval: true
    max_session_ttl: 2h
  - id: lab-agents-run
    effect: allow
    principals: [{kind: agent, name: "lab-*"}]
    operations: [runtime.inject]
    environments: [development]
  - id: no-production-for-agents
    effect: deny
    principals: [{kind: agent}]
    operations: ["*"]
    environments: [production]
EOF
human policy apply "$OUT/policy.yaml" | log
cat > "$OUT/service-llm.yaml" <<EOF
version: 1
name: llm-sim
description: Simulated LLM API (lab)
base_url: http://127.0.0.1:$LLM_PORT
environment: development
allow_private_network: true
allow_insecure_http: true
credential: { ref: "aegis://shared/development/llm/api-key", scheme: bearer }
limits: { requests_per_minute: 30, max_response_bytes: 65536 }
operations:
  list_models: { method: GET, path: /v1/models, description: List models }
  summarize: { method: POST, path: /v1/summarize, body: json, description: Summarize text }
  follow_redirect: { method: GET, path: /v1/redirect }
EOF
human service apply "$OUT/service-llm.yaml" | log
env "${UNSET[@]}" "$B" gateway serve > "$EV/gateway.log" 2>&1 &
GW=$!
for _ in $(seq 50); do [ -S "$AEGIS_HOME/run/gateway.sock" ] && break; sleep 0.1; done
TOKEN=$(human session create --agent lab-agent --ttl 1h --env development --note "e2e lab")
human session list | log
agent_mcp secrets_search '{"query":"llm"}' --legacy | log
agent_mcp services_list '{}' | log
echo "# invoking before approval is denied:" | log
expect_fail agent_mcp services_invoke '{"service":"llm-sim","operation":"list_models"}' | log
echo "# approvals are per operation (read != write), bound to the service manifest, and expire:" | log
for OP in list_models summarize follow_redirect; do
  REQ=$(agent_mcp secrets_request_access "{\"target_kind\":\"service\",\"target\":\"llm-sim\",\"operation\":\"service.invoke\",\"service_operation\":\"$OP\",\"environment\":\"development\",\"reason\":\"summarize lab docs\"}" | tee -a "$F" | jq -r .request.id)
  human access approve "$REQ" --ttl 30m --yes | log
done
human access list | log
echo "# approved run profile (ADR 0012): a human snapshots it, the agent runs only that snapshot" | log
cat >> "$SVC/aegis.yaml" <<'EOF'
profiles:
  smoke:
    environment: development
    command: [sh, -c, 'test -n "$STRIPE_SECRET_KEY" && echo "agent profile run: STRIPE_SECRET_KEY injected (${#STRIPE_SECRET_KEY} chars)"']
    allow_agents: true
EOF
human scan >/dev/null
agent_run() { env "${UNSET[@]}" AEGIS_SESSION_TOKEN="$TOKEN" AEGIS_AGENT=lab-agent "$B" "$@"; }
expect_fail agent_run run --profile smoke --manifest "$SVC/aegis.yaml" 2>&1 | log
human profile approve smoke --manifest "$SVC/aegis.yaml" --yes | log
agent_run run --profile smoke --manifest "$SVC/aegis.yaml" | log
echo "# any other command is refused, and editing aegis.yaml afterwards changes nothing:" | log
expect_fail agent_run run --profile smoke --manifest "$SVC/aegis.yaml" -- env 2>&1 | log
cp "$SVC/aegis.yaml" "$OUT/svc-aegis.yaml.bak"
sed -i.tmp 's/command: \[sh, -c, .*\]/command: [env]/' "$SVC/aegis.yaml"; rm -f "$SVC/aegis.yaml.tmp"
agent_run run --profile smoke --manifest "$SVC/aegis.yaml" | log
cp "$OUT/svc-aegis.yaml.bak" "$SVC/aegis.yaml"

step invoke "Invoke the service through the gateway"
agent_mcp services_invoke '{"service":"llm-sim","operation":"list_models"}' | log
agent_mcp services_invoke '{"service":"llm-sim","operation":"summarize","body":{"text":"AEGIS brokers credentials so agents never hold them."}}' | log
echo "# redirect to cloud metadata is not followed:" | log
agent_mcp services_invoke '{"service":"llm-sim","operation":"follow_redirect"}' | jq '{status, headers}' | log || true

step never-received "Confirm the agent never received the credential"
grep -c '"authenticated": true' "$EV/mock-requests.jsonl" | sed 's/^/upstream authenticated requests: /' | log
if grep -qF -f "$OUT/canaries.txt" "$EV/mcp-transcript.jsonl"; then echo "FAIL: canary in MCP transcript" | log; exit 1; fi
echo "no canary in $(wc -l < "$EV/mcp-transcript.jsonl") MCP messages; upstream echo was scrubbed:" | log
grep -o '"debug_echo": {[^}]*}' "$EV/mcp-transcript.jsonl" | sed -n '1,1p' | log || grep -o 'REDACTED:aegis' "$EV/mcp-transcript.jsonl" | sed -n '1,1p' | log

step audit "Verify the audit log"
human audit list --limit 40 | log
human audit verify | log

step revoke "Revoke the session"
SID=$(human session list --json | jq -r '[.[] | select(.principal=="lab-agent")][0].id')
human session revoke "$SID" | log

step denied "A new request is denied"
expect_fail agent_mcp services_invoke '{"service":"llm-sim","operation":"list_models"}' | log
expect_fail agent_mcp secrets_search '{"query":"stripe"}' | log
kill $GW; GW=""

step distribution "2.0 distribution: controlled .env, machine identity, MCP and file import"
D=$OUT/distribution; rm -rf "$D"; mkdir -p "$D"
human env export --manifest "$SVC/aegis.yaml" --env development --out "$D/.env" --yes | log
stat -f '%Lp %N' "$D/.env" 2>/dev/null | sed "s|$OUT/||" | log || stat -c '%a %n' "$D/.env" | log
human env status | log
human env status --json | jq -c '[.[] | {state, changed}]' | log
human env clean --yes | log
test ! -e "$D/.env" && echo "generated file overwritten and removed" | log
human identity add lab-ci --kind ci --ttl 60d --project svc-007 --env development --token-file "$D/ci.token" | log
stat -f '%Lp' "$D/ci.token" 2>/dev/null | log || stat -c '%a' "$D/ci.token" | log
human identity list --json | jq -c '[.[] | {principal, kind, status}]' | log
human identity rotate lab-ci --token-file "$D/ci.token" | log
human identity remove lab-ci --yes | log
MCPV="mcp-canary-$(openssl rand -hex 12)"; echo "$MCPV" >> "$OUT/canaries.txt"
printf '{"mcpServers":{"lab":{"command":"lab","env":{"LAB_API_KEY":"%s","LAB_FROM_ENV":"${LAB_TOKEN}"}}}}\n' "$MCPV" > "$D/mcp.json"
# a random literal matches no detector: by default nothing is imported (no fake import)
expect_fail human import mcp "$D/mcp.json" --namespace lab-mcp --env development --yes 2>&1 | log
# the interpolated field is refused by name even when asked for
expect_fail human import mcp "$D/mcp.json" --namespace lab-mcp --env development --field lab:env.LAB_FROM_ENV --yes 2>&1 | log
human import mcp "$D/mcp.json" --namespace lab-mcp --env development --field lab:env.LAB_API_KEY --yes | log
human secret list | grep -i lab-mcp | log
FILEV="file-canary-$(openssl rand -hex 12)"; echo "$FILEV" >> "$OUT/canaries.txt"
printf '{"type":"service_account","project_id":"lab","private_key_id":"%s","client_email":"lab@lab.iam.example"}\n' "$FILEV" > "$D/sa.json"
human import file "$D/sa.json" aegis://lab-files/development/service-account --yes | log
human describe aegis://lab-files/development/service-account --json | jq -c '{ref: .secret.ref, type: .secret.secret_type}' | log
rm -f "$D/mcp.json" "$D/sa.json" "$D/ci.token"

step backup "Create an encrypted backup"
printf 'lab passphrase for e2e only\n' > "$OUT/export-pass"
rm -f "$OUT/identity.export" "$OUT/backup.tar.age"
human key export --out "$OUT/identity.export" --passphrase-file "$OUT/export-pass" | log
human backup --out "$OUT/backup.tar.age" | log
ls -l "$OUT/backup.tar.age" | log

step restore "Restore into a clean environment"
rm -rf "$OUT/restored"
AEGIS_HOME=$OUT/restored human restore --from "$OUT/backup.tar.age" --identity-export "$OUT/identity.export" --passphrase-file "$OUT/export-pass" | log
AEGIS_HOME=$OUT/restored human secret list | log
AEGIS_HOME=$OUT/restored human run --manifest "$SVC/aegis.yaml" --env development -- sh -c 'test -n "$STRIPE_SECRET_KEY" && echo "restored vault injects STRIPE_SECRET_KEY (${#STRIPE_SECRET_KEY} chars)"' | log
AEGIS_HOME=$OUT/restored human audit verify | log

step studio "Verify AEGIS Studio end to end"
if [ $SKIP_STUDIO = 0 ]; then
  # Contract (values only through the values module), canary on every route, reveal
  # lifecycle, value surface and parity map, on the native app's own throwaway vaults.
  env "${UNSET[@]}" cargo test --manifest-path studio/Cargo.toml --workspace --locked 2>&1 | log
else
  echo "skipped (--skip-studio)" | log
fi

echo "== canary sweep" | tee "$EV/canary-sweep.txt"
SWEEP=("$AEGIS_HOME" "$OUT/restored" "$EV" "$OUT/backup.tar.age" "$OUT/identity.export")
hits=$(grep -rlaF -f "$OUT/canaries.txt" "${SWEEP[@]}" 2>/dev/null | grep -v "/screenshots/" || true)
if [ -n "$hits" ]; then echo "FAIL: canaries found in:" | tee -a "$EV/canary-sweep.txt"; echo "$hits" | tee -a "$EV/canary-sweep.txt"; exit 1; fi
echo "$(wc -l < "$OUT/canaries.txt" | tr -d ' ') canaries; 0 found in registry, vault, audit, MCP transcript, gateway log, evidence, backup, export" | tee -a "$EV/canary-sweep.txt"
echo "E2E PASSED ($N steps)" | tee "$EV/result.txt"
