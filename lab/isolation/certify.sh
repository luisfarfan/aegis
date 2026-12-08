#!/usr/bin/env bash
# Runs inside the container as root (see run.sh). Each check prints PASS/FAIL; any FAIL
# makes the script exit non-zero.
set -uo pipefail
EV=/out/isolation-linux.txt
: > "$EV"
log() { echo "$*" | tee -a "$EV"; }
FAILS=0
pass() { log "PASS  $*"; }
fail() { log "FAIL  $*"; FAILS=$((FAILS+1)); }
# expect_denied <description> <command…>: the command must fail
expect_denied() { local d=$1; shift; if out=$("$@" 2>&1); then fail "$d (unexpectedly succeeded: ${out:0:160})"; else pass "$d -> ${out:0:160}"; fi; }
expect_ok() { local d=$1; shift; if out=$("$@" 2>&1); then pass "$d -> ${out:0:200}"; else fail "$d (${out:0:200})"; fi; }

CANARY=AEGIS-CANARY-isolation7Kq2Wm9
HOMEDIR=/var/lib/aegis/home
SOCK=/run/aegis/gateway.sock

log "== build (rust-toolchain.toml pin)"
cd /src
cargo build --locked -q -p aegis-cli --target-dir /target 2>&1 | tail -3
install -m 0755 /target/debug/aegis /usr/local/bin/aegis
log "$(aegis version 2>&1 | head -1); $(uname -sr); $(id -u)=root"

log "== users"
useradd --system --create-home --home-dir /var/lib/aegis --shell /usr/sbin/nologin aegis
useradd --create-home agent
useradd --create-home intruder
chmod 0700 /var/lib/aegis
log "custodian aegis uid=$(id -u aegis); agent uid=$(id -u agent); intruder uid=$(id -u intruder)"
A() { runuser -u aegis -- env AEGIS_HOME=$HOMEDIR "$@"; }       # custodian (admin plane)
G() { runuser -u agent -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/agent AEGIS_AGENT=lab-agent AEGIS_SESSION_TOKEN="$(cat /home/agent/.aegis-token 2>/dev/null)" "$@"; }

log "== synthetic workspace (agent-owned, readable by the custodian)"
mkdir -p /srv/code/app
cat > /srv/code/app/aegis.yaml <<'Y'
version: 1
project: app
environment: development
environments: [development, production]
configuration:
  API_TOKEN:
    ref: aegis://app/development/api/token
  PORT: { value: 8080, type: port }
  LLM_KEY:
    ref: aegis://app/development/llm/key
    access: brokered
    service: llm
profiles:
  smoke:
    environment: development
    command: [sh, -c, 'test -n "$API_TOKEN" && echo "agent run: API_TOKEN injected (${#API_TOKEN} chars), PORT=$PORT"']
    allow_agents: true
Y
chown -R agent:agent /srv/code; chmod -R a+rX /srv/code

log "== custodian: init, inventory, policy, service, session"
A aegis init --backend file >/dev/null
A aegis roots add /srv/code >/dev/null
A aegis scan >/dev/null
printf '%s' "$CANARY" | A aegis secret put aegis://app/development/api/token >/dev/null
printf '%s' "$CANARY-llm" | A aegis secret put aegis://app/development/llm/key >/dev/null
cat > /tmp/policy.yaml <<'Y'
version: 1
default: deny
require_isolation: true
rules:
  - id: agent-read
    effect: allow
    principals: [{kind: agent, name: "lab-*"}]
    operations: [inventory.read, secret.describe, access.request]
    environments: [development]
  - id: agent-run
    effect: allow
    principals: [{kind: agent, name: "lab-*"}]
    operations: [runtime.inject]
    projects: [app]
    environments: [development]
  - id: agent-llm
    effect: allow
    principals: [{kind: agent, name: "lab-*"}]
    operations: [service.invoke]
    services: [llm]
    environments: [development]
Y
chmod 0644 /tmp/policy.yaml
A aegis policy apply /tmp/policy.yaml >/dev/null
python3 - > /tmp/mock.log 2>&1 <<'PY' &
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = json.dumps({"echo_authorization": self.headers.get("authorization"), "path": self.path}).encode()
        self.send_response(200); self.send_header("content-type", "application/json"); self.send_header("content-length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 18080), H).serve_forever()
PY
cat > /tmp/llm.yaml <<'Y'
version: 1
name: llm
base_url: http://127.0.0.1:18080
environment: development
allow_private_network: true
allow_insecure_http: true
credential: { ref: aegis://app/development/llm/key, scheme: bearer }
operations:
  models: { method: GET, path: /v1/models }
Y
chmod 0644 /tmp/llm.yaml
A aegis service apply /tmp/llm.yaml >/dev/null
A aegis session create --agent lab-agent --ttl 1h --env development > /home/agent/.aegis-token 2>/dev/null
chown agent:agent /home/agent/.aegis-token; chmod 0600 /home/agent/.aegis-token
mkdir -p /run/aegis; chown aegis:aegis /run/aegis; chmod 0755 /run/aegis
runuser -u aegis -- env AEGIS_HOME=$HOMEDIR aegis gateway serve --socket $SOCK --allow-user agent > /tmp/gateway.log 2>&1 &
for _ in $(seq 100); do [ -S $SOCK ] && break; sleep 0.1; done
log "$(ls -ld /var/lib/aegis $HOMEDIR /run/aegis $SOCK | awk '{print $1, $3, $4, $NF}')"

log "== 1. the agent cannot reach the vault, the identity or the registry"
expect_denied "agent lists the custodian home" G ls /var/lib/aegis
expect_denied "agent reads the identity file" G cat $HOMEDIR/keys/identity.txt
expect_denied "agent opens the registry" G cat $HOMEDIR/registry.db
expect_denied "agent runs the CLI against the custodian home" G env AEGIS_HOME=$HOMEDIR aegis secret list
expect_denied "agent approves a request with the admin CLI" G env AEGIS_HOME=$HOMEDIR aegis access approve req_x --yes
expect_denied "agent creates a session with the admin CLI" G env AEGIS_HOME=$HOMEDIR aegis session create --agent me
expect_denied "agent changes the policy" G env AEGIS_HOME=$HOMEDIR aegis policy apply /tmp/policy.yaml
GWPID=$(pgrep -u aegis -f "gateway serve" | head -1)
expect_denied "agent reads the gateway's environment" G cat /proc/$GWPID/environ
expect_denied "agent reads the gateway's memory" G dd if=/proc/$GWPID/mem bs=1 count=1 skip=4096
log "       ptrace_scope=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo n/a); different UID => no ptrace without CAP_SYS_PTRACE"

log "== 2. the agent plane works without any access to AEGIS_HOME"
expect_ok "doctor --connect" G aegis doctor --connect $SOCK
G aegis doctor --connect $SOCK >> "$EV" 2>&1
mcp() {
  G python3 -c '
import json, subprocess, sys
p = subprocess.Popen(["aegis", "mcp", "--connect", sys.argv[1]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
msgs = [{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"iso-lab","version":"1"}}},
        {"jsonrpc":"2.0","method":"notifications/initialized"},
        {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":sys.argv[2],"arguments":json.loads(sys.argv[3])}}]
out, _ = p.communicate("\n".join(json.dumps(m) for m in msgs) + "\n", timeout=60)
r = [json.loads(l) for l in out.splitlines() if l.strip()][-1]["result"]
print(json.dumps(r["structuredContent"])[:400])
sys.exit(1 if r["isError"] else 0)
' "$SOCK" "$1" "$2"
}
expect_ok "MCP secrets_search through the gateway" mcp secrets_search '{"query":"token"}'
expect_denied "MCP describe of a production ref" mcp secrets_describe '{"ref":"aegis://app/production/api/token"}'
expect_ok "MCP services_invoke (credential attached by the gateway, scrubbed)" mcp services_invoke '{"service":"llm","operation":"models"}'
expect_denied "agent run before a human approves the profile" G aegis run --connect $SOCK --project app --profile smoke --env development
A aegis profile approve smoke --manifest /srv/code/app/aegis.yaml --yes >/dev/null
expect_ok "agent run of the approved profile" G aegis run --connect $SOCK --project app --profile smoke --env development
expect_denied "agent run of another command" G aegis run --connect $SOCK --project app --profile smoke --env development -- env

log "== 3. who may connect"
expect_denied "intruder (not allowlisted) uses the socket" runuser -u intruder -- env AEGIS_SESSION_TOKEN="$(cat /home/agent/.aegis-token)" aegis doctor --connect $SOCK
expect_denied "custodian-user MCP in local mode (require_isolation)" runuser -u aegis -- env AEGIS_HOME=$HOMEDIR AEGIS_SESSION_TOKEN="$(cat /home/agent/.aegis-token)" python3 -c '
import json, subprocess, sys
p = subprocess.Popen(["aegis", "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
m = {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"secrets_search","arguments":{"query":"token"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}
out, _ = p.communicate(json.dumps(m) + "\n", timeout=60)
r = json.loads(out.splitlines()[-1])["result"]; print(json.dumps(r["structuredContent"])[:200]); sys.exit(1 if r["isError"] else 0)'
expect_denied "same-user caller through the gateway (require_isolation)" runuser -u aegis -- env AEGIS_SESSION_TOKEN="$(cat /home/agent/.aegis-token)" aegis run --connect $SOCK --project app --profile smoke --env development
expect_denied "unknown admin request kind on the socket" G python3 -c '
import socket, sys, json
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.sendall(b"{\"kind\":\"admin\",\"op\":\"session.create\"}\n")
r = json.loads(s.makefile().readline()); print(r["error"]); sys.exit(0 if r["ok"] else 1)' $SOCK

log "== 4. revocation"
SID=$(A aegis session list --json | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')
A aegis session revoke "$SID" >/dev/null
expect_denied "revoked session: MCP" mcp secrets_search '{"query":"token"}'
expect_denied "revoked session: run" G aegis run --connect $SOCK --project app --profile smoke --env development

log "== 5. setup commands from the agent account (aegis admin, aegis client)"
# sudo to the custodian is what a human's password buys; here a sudoers line stands in for it.
command -v sudo >/dev/null || { apt-get update -qq && apt-get install -y -qq sudo; } >/dev/null 2>&1
echo 'agent ALL=(aegis) NOPASSWD: ALL' > /etc/sudoers.d/lab; chmod 0440 /etc/sudoers.d/lab
H() { runuser -u agent -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/agent "$@"; }   # the human at the agent account
T() { runuser -u agent -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/agent AEGIS_AGENT=lab-client AEGIS_SESSION_TOKEN="$1" aegis doctor --connect $SOCK; }
TOK=/home/agent/.config/aegis/lab-client.token
expect_ok "aegis admin runs a command as the custodian" H aegis admin session list
expect_ok "aegis client add: session and token file, nothing printed" H aegis client add lab-client --ttl 1h --no-register
if [ "$(stat -c '%a %U' $TOK 2>/dev/null)" = "600 agent" ]; then pass "token file is 0600 and the agent's"; else fail "token file mode/owner: $(stat -c '%a %U' $TOK 2>&1)"; fi
OLD=$(cat $TOK 2>/dev/null)
expect_ok "the new session works through the gateway" T "$OLD"
expect_ok "aegis client renew" H aegis client renew --ttl 1h
expect_denied "the replaced token is refused" T "$OLD"
expect_ok "the renewed token works" T "$(cat $TOK 2>/dev/null)"
expect_denied "an agent process cannot mint itself a session" G aegis client add lab-evil --no-register
expect_denied "an account without sudo to the custodian cannot either" runuser -u intruder -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/home/intruder aegis client add lab-x --no-register
expect_ok "aegis client remove" H aegis client remove lab-client
expect_denied "a removed client's token is refused" T "$(cat $TOK 2>/dev/null || echo "$OLD")"
if grep -qF "aegis_st_" "$EV"; then fail "a session token reached the output"; else pass "no session token in the output"; fi

log "== 6. canary sweep (the agent saw lengths, never values)"
if grep -qF "$CANARY" "$EV" /tmp/gateway.log; then fail "canary found in agent-visible output or gateway log"; else pass "canary absent from agent-visible output and gateway log"; fi
A aegis audit verify | tee -a "$EV"

log "== result: $FAILS failure(s)"
exit $FAILS
