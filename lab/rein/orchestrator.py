#!/usr/bin/env python3
"""Synthetic orchestrator certifying docs/rein-contract.md (spec §14).

It plays an orchestrator like REIN using only AEGIS's public interfaces (CLI --json, MCP,
the gateway). It knows nothing about REIN's code and changes nothing in it. Three agent runs,
one per git worktree, go through the contract concurrently:

   1 create a worktree             6 run the agent (MCP + approved profile, via the gateway)
   2 identify project/environment  7 pre-authorized operations need no human
   3 detect required configuration 8 a human approves only what policy marks require_approval
   4 validate references           9 revoke the session at the end of the run
   5 open a scoped session        10 collect the run's audit trail

Roles are kept apart: `human()` is the person (or a supervisor running as the person, with
no agent markers); `orchestrator` creates sessions and surfaces requests but never approves;
agents hold only their session token. All data is synthetic.

Usage: orchestrator.py AEGIS_BIN OUT_DIR
"""
import http.server
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time

BIN, OUT = sys.argv[1], os.path.abspath(sys.argv[2])
HERE = os.path.dirname(os.path.abspath(__file__))
MCP_AGENT = os.path.join(HERE, "..", "mcp_agent.py")
HOME = os.path.join(OUT, "home")
REPO = os.path.join(OUT, "code", "shop")
WT = os.path.join(OUT, "code", "shop-worktrees")
EV = os.path.join(OUT, "evidence")
MARKERS = ["AEGIS_SESSION_TOKEN", "AEGIS_AGENT", "AI_AGENT", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT",
           "CLAUDE_CODE_SESSION_ID", "CLAUDE_PID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED",
           "GEMINI_CLI", "CURSOR_AGENT"]
os.makedirs(EV, exist_ok=True)
LOG = open(os.path.join(EV, "rein.txt"), "w")
lock = threading.Lock()
results = {"pass": 0, "fail": 0}
CANARIES = []


def say(msg):
    with lock:
        print(msg, flush=True)
        LOG.write(msg + "\n")
        LOG.flush()


def check(cond, msg):
    with lock:
        results["pass" if cond else "fail"] += 1
    say(("PASS " if cond else "FAIL ") + msg)
    return cond


def base_env():
    e = {k: v for k, v in os.environ.items() if k not in MARKERS}
    e["AEGIS_HOME"] = HOME
    return e


def human(*args, stdin=None, ok=True):
    p = subprocess.run([BIN, "--json", *args], env=base_env(), input=stdin, capture_output=True, text=True)
    if ok and p.returncode != 0:
        raise SystemExit(f"human command failed: aegis {' '.join(args)}: {p.stderr.strip()[-400:]}")
    return json.loads(p.stdout) if p.stdout.strip() else None


def canary(tag):
    v = f"AEGIS-CANARY-rein{tag}{secrets.token_hex(9)}"
    CANARIES.append(v)
    return v


# ------------------------------------------------------------------ a brokered service (mock)
API_KEY = canary("api")


class Docs(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def authed(self):
        if self.headers.get("authorization") != f"Bearer {API_KEY}":
            self.reply(401, {"error": "bad key"})
            return False
        return True

    def do_GET(self):
        if self.authed():
            self.reply(200, {"docs": ["intro", "api"]})

    def do_POST(self):
        if self.authed():
            n = int(self.headers.get("content-length") or 0)
            self.rfile.read(n)
            self.reply(200, {"summary": "two documents"})


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Docs)
threading.Thread(target=srv.serve_forever, daemon=True).start()
PORT = srv.server_address[1]


def git(cwd, *args):
    env = dict(base_env(), GIT_AUTHOR_NAME="lab", GIT_AUTHOR_EMAIL="lab@example.invalid", GIT_COMMITTER_NAME="lab",
               GIT_COMMITTER_EMAIL="lab@example.invalid")
    subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True)


# ------------------------------------------------------------------ human setup (once)
say("== setup by the human (vault, policy, service, project, approved profile)")
human("init", "--backend", "file")
os.makedirs(REPO, exist_ok=True)
git(REPO, "init", "-q", "-b", "main")
git(REPO, "config", "commit.gpgsign", "false")
with open(os.path.join(REPO, "package.json"), "w") as f:
    f.write('{"name":"shop","scripts":{"test":"node -e 1"}}\n')
with open(os.path.join(REPO, ".gitignore"), "w") as f:
    f.write(".env\n")
with open(os.path.join(REPO, "aegis.yaml"), "w") as f:
    f.write("""version: 1
project: shop
environment: development
configuration:
  STRIPE_SECRET_KEY:
    ref: aegis://shop/development/stripe/secret-key
    access: runtime
  DOCS_API_KEY:
    ref: aegis://shop/development/docs/api-key
    access: brokered
    service: docs-api
profiles:
  test:
    environment: development
    command: [sh, -c, 'test -n "$STRIPE_SECRET_KEY" && echo "tests ran with STRIPE_SECRET_KEY injected (${#STRIPE_SECRET_KEY} chars)"']
    allow_agents: true
""")
git(REPO, "add", "-A")
git(REPO, "commit", "-q", "-m", "shop")
human("secret", "put", "aegis://shop/development/stripe/secret-key", stdin=canary("stripe"))
human("secret", "put", "aegis://shop/development/docs/api-key", stdin=API_KEY)
with open(os.path.join(OUT, "service.yaml"), "w") as f:
    f.write(f"""version: 1
name: docs-api
description: Synthetic documentation API
base_url: http://127.0.0.1:{PORT}
environment: development
allow_private_network: true
allow_insecure_http: true
credential: {{ ref: "aegis://shop/development/docs/api-key", scheme: bearer }}
operations:
  list_docs: {{ method: GET, path: /v1/docs, description: List documents }}
  summarize: {{ method: POST, path: /v1/summarize, body: json, description: Summarize documents }}
""")
human("service", "apply", os.path.join(OUT, "service.yaml"))
with open(os.path.join(OUT, "policy.yaml"), "w") as f:
    f.write("""version: 1
default: deny
rules:
  # low-risk, routine: pre-authorized, no human in the loop
  - id: rein-read
    effect: allow
    principals: [{kind: agent, name: "rein-*"}]
    operations: [inventory.read, secret.describe, access.request]
    environments: [development]
  - id: rein-docs-read
    effect: allow
    principals: [{kind: agent, name: "rein-*"}]
    operations: [service.invoke]
    services: [docs-api]
    service_operations: [list_*]
    environments: [development]
  - id: rein-run-profiles
    effect: allow
    principals: [{kind: agent, name: "rein-*"}]
    operations: [runtime.inject]
    environments: [development]
  # anything that writes or spends: a human decides, per operation
  - id: rein-docs-write
    effect: allow
    principals: [{kind: agent, name: "rein-*"}]
    operations: [service.invoke]
    services: [docs-api]
    service_operations: [summarize]
    environments: [development]
    require_approval: true
  - id: no-production-for-agents
    effect: deny
    principals: [{kind: agent}]
    operations: ["*"]
    environments: [production]
""")
human("policy", "apply", os.path.join(OUT, "policy.yaml"))
human("roots", "add", os.path.join(OUT, "code"))
human("scan")
human("profile", "approve", "test", "--manifest", os.path.join(REPO, "aegis.yaml"), "--yes")
gw = subprocess.Popen([BIN, "gateway", "serve"], env=base_env(), stdout=open(os.path.join(EV, "gateway.log"), "w"),
                      stderr=subprocess.STDOUT)
sock = os.path.join(HOME, "run", "gateway.sock")
for _ in range(100):
    if os.path.exists(sock):
        break
    time.sleep(0.05)
check(os.path.exists(sock), "gateway is serving")

# ------------------------------------------------------------------ the orchestrator
approvals_needed = []  # request ids the orchestrator surfaced to the human
approvals_lock = threading.Lock()
worktree_lock = threading.Lock()  # git takes a repository lock: concurrent `worktree add` can fail


def mcp(token, principal, tool, args):
    env = dict(base_env(), AEGIS_SESSION_TOKEN=token, AEGIS_AGENT=principal)
    p = subprocess.run(["python3", MCP_AGENT, BIN, os.path.join(EV, "mcp-transcript.jsonl"), tool, json.dumps(args)],
                       env=env, capture_output=True, text=True)
    try:
        out = json.loads(p.stdout) if p.stdout.strip() else {}
    except json.JSONDecodeError:
        out = {"raw": p.stdout[-300:]}
    return p.returncode == 0, out


def agent_cli(token, principal, *args):
    env = dict(base_env(), AEGIS_SESSION_TOKEN=token, AEGIS_AGENT=principal)
    return subprocess.run([BIN, *args], env=env, capture_output=True, text=True)


def run(task, behaviour):
    principal = f"rein-run-{task}"
    wt = os.path.join(WT, task)
    # 1. worktree
    with worktree_lock:
        git(REPO, "worktree", "add", "-q", "-b", f"task/{task}", wt)
    human("scan")  # the orchestrator's supervisor refreshes the inventory
    # 2. project and environment, from AEGIS's view of the worktree
    proj = next(p for p in human("projects") if any(w["path"] == os.path.realpath(wt) for w in p["worktrees"]))
    env_name = "development"
    check(proj["name"] == "shop", f"[{task}] 2. worktree resolves to project {proj['name']} ({env_name})")
    # 3. required configuration
    detail = human("projects", proj["name"], "--env", env_name)
    needed = sorted(r["name"] for r in detail["requirements"] if r.get("bound"))
    check(needed == ["DOCS_API_KEY", "STRIPE_SECRET_KEY"], f"[{task}] 3. requires {needed}")
    # 4. references validate
    v = human("validate", "--manifest", os.path.join(wt, "aegis.yaml"), "--env", env_name)
    check(v.get("ok") is True, f"[{task}] 4. aegis.yaml references validate")
    # 5. scoped session (issued outside the agent's environment)
    s = human("session", "create", "--agent", principal, "--ttl", "30m", "--project", proj["name"], "--env", env_name,
              "--note", f"synthetic orchestrator run {task}")
    token, sid = s["token"], s["session"]["id"]
    check(token.startswith("aegis_st_") and len(token) > 20, f"[{task}] 5. session {sid} scoped to {proj['name']}/{env_name}")
    # 6-8. the agent
    behaviour(task, principal, token, wt)
    # 9. revoke
    human("session", "revoke", sid)
    ok, _ = mcp(token, principal, "services_list", {})
    check(not ok, f"[{task}] 9. after revocation the token is refused")
    # 10. audit of this run
    trail = human("audit", "list", "--session", sid, "--limit", "200")
    actions = sorted({e["action"] for e in trail})
    check(len(trail) > 0, f"[{task}] 10. audit trail for the run: {actions}")
    with open(os.path.join(EV, f"audit-{task}.json"), "w") as f:
        json.dump(trail, f, indent=1)


def routine(task, principal, token, wt):
    ok, out = mcp(token, principal, "secrets_validate_env", {"project": "shop", "environment": "development"})
    check(ok, f"[{task}] 6. agent validates its environment over MCP")
    ok, out = mcp(token, principal, "services_invoke", {"service": "docs-api", "operation": "list_docs"})
    check(ok and "intro" in json.dumps(out), f"[{task}] 7. pre-authorized docs-api.list_docs succeeds with no human step")
    p = agent_cli(token, principal, "run", "--profile", "test", "--manifest", os.path.join(wt, "aegis.yaml"))
    check(p.returncode == 0 and "injected" in p.stdout, f"[{task}] 7. approved profile runs with injected configuration")
    p = agent_cli(token, principal, "run", "--profile", "test", "--manifest", os.path.join(wt, "aegis.yaml"), "--", "env")
    check(p.returncode != 0, f"[{task}] 6. any other command is refused")


def needs_approval(task, principal, token, wt):
    ok, out = mcp(token, principal, "services_invoke", {"service": "docs-api", "operation": "summarize", "body": {"ids": [1, 2]}})
    check(not ok, f"[{task}] 8. docs-api.summarize is held for a human (policy require_approval)")
    ok, out = mcp(token, principal, "secrets_request_access", {"target_kind": "service", "target": "docs-api", "operation": "service.invoke",
                                                                "service_operation": "summarize", "environment": "development",
                                                                "reason": f"summarize docs for {task}"})
    rid = out.get("request", {}).get("id")
    check(ok and rid, f"[{task}] 8. agent asked for access ({rid}); the orchestrator surfaces it")
    with approvals_lock:
        approvals_needed.append(rid)
    # the agent waits; only the human decides
    for _ in range(200):
        st = next((r for r in human("access", "list") if r["id"] == rid), {})
        if st.get("status") != "pending":
            break
        time.sleep(0.05)
    ok, out = mcp(token, principal, "services_invoke", {"service": "docs-api", "operation": "summarize", "body": {"ids": [1, 2]}})
    check(ok and "summary" in json.dumps(out), f"[{task}] 8. after the human approved, the same operation succeeds")
    ok, _ = mcp(token, principal, "services_invoke", {"service": "docs-api", "operation": "list_docs"})
    check(ok, f"[{task}] 7. routine reads still need no approval")


def out_of_bounds(task, principal, token, wt):
    ok, _ = mcp(token, principal, "secrets_search", {"query": "stripe"})
    check(ok, f"[{task}] 6. inventory search (metadata) is allowed")
    ok, out = mcp(token, principal, "secrets_request_access", {"target_kind": "secret", "target": "aegis://shop/production/stripe/secret-key",
                                                                "operation": "secret.describe", "environment": "production",
                                                                "reason": "out of scope"})
    check(not ok or out.get("request", {}).get("status") == "denied", f"[{task}] 6. production is out of bounds for agents (policy deny)")
    p = agent_cli(token, principal, "session", "create", "--agent", "escalate", "--ttl", "1h")
    check(p.returncode != 0, f"[{task}] 6. an agent cannot issue itself a session")
    p = agent_cli(token, principal, "access", "approve", "req_x", "--yes")
    check(p.returncode != 0, f"[{task}] 6. an agent cannot approve requests")


def the_human():
    """Approves exactly the requests the orchestrator surfaced, each for one operation and 10 minutes."""
    seen = set()
    deadline = time.time() + 60
    while time.time() < deadline and not stop.is_set():
        with approvals_lock:
            todo = [r for r in approvals_needed if r not in seen]
        for rid in todo:
            human("access", "approve", rid, "--ttl", "10m", "--yes")
            seen.add(rid)
            say(f"     human approved {rid} for 10 minutes")
        time.sleep(0.05)


stop = threading.Event()
say("== three agent runs in three worktrees, concurrently")
h = threading.Thread(target=the_human)
h.start()
threads = [threading.Thread(target=run, args=a) for a in
           [("a", routine), ("b", needs_approval), ("c", out_of_bounds)]]
for t in threads:
    t.start()
for t in threads:
    t.join()
stop.set()
h.join()
gw.terminate()

say("== whole-run checks")
check(len(approvals_needed) == 1, f"exactly {len(approvals_needed)} human approval for 3 runs (only where policy requires it)")
sessions = [s for s in human("session", "list", "--all") if s["principal"].startswith("rein-run-")]
check(len(sessions) == 3 and all(s["status"] == "revoked" for s in sessions), "every run's session is revoked")
human("audit", "verify")
check(True, "audit hash chain verifies")
leaks = []
for root, _, files in os.walk(OUT):
    if os.sep + "vault" in root:
        continue
    for fn in files:
        try:
            data = open(os.path.join(root, fn), "rb").read()
        except OSError:
            continue
        for c in CANARIES:
            if c.encode() in data:
                leaks.append(os.path.relpath(os.path.join(root, fn), OUT))
check(not leaks, f"no value in registry, audit, MCP transcript, gateway log or evidence ({len(CANARIES)} canaries) {leaks[:3]}")
say(f"== {results['pass']} passed, {results['fail']} failed")
sys.exit(0 if results["fail"] == 0 else 1)
