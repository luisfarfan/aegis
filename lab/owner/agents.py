#!/usr/bin/env python3
"""ADR 0024 end to end on macOS, without a human: an agent prepares a project and a secret,
its owner answers over a real owner plane, and the agent runs its program through a real
gateway. The presence helper is the TEST-ONLY one that signs with a software key.

    lab/owner/agents.py [path/to/aegis]

Everything lives in a temporary directory; `sudo` is replaced by a stub that fails, so
nothing here can reach this machine's own custodian. Values are synthetic.
"""

import json
import os
import pty
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BIN = str(Path(sys.argv[1] if len(sys.argv) > 1 else REPO / "target/debug/aegis").resolve())
DEFAULT_SOCKET = Path("/var/aegis-run/gateway.sock")
CANARY = f"AEGIS-CANARY-agents-{os.getpid()}"
SHARED = f"AEGIS-CANARY-shared-{os.getpid()}"

results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"\n     {detail}"))


W = Path(tempfile.mkdtemp(prefix="aegis-agents.", dir="/tmp"))
(W / "bin").mkdir()
(W / "bin/sudo").write_text(f"#!/bin/sh\necho sudo >> {W}/sudo.log\nexit 1\n")
(W / "bin/sudo").chmod(0o755)
(W / "run").mkdir(mode=0o700)
(W / "config/aegis").mkdir(parents=True)
(W / "user").mkdir()
BASE = {
    "PATH": f"{W}/bin:/usr/bin:/bin:/usr/sbin:/sbin",
    "HOME": str(W / "user"),
    "XDG_CONFIG_HOME": str(W / "config"),
    "NO_COLOR": "1",
}
CUSTODIAN = {**BASE, "AEGIS_HOME": str(W / "home")}
# The owner and the agent never name the custodian's home: they only have sockets.
OWNER = {
    **BASE,
    "AEGIS_HOME": str(W / "user/none"),
    "AEGIS_OWNER_SOCKET": str(W / "run/owner.sock"),
    "AEGIS_PRESENCE_HELPER": str(W / "fake-presence"),
    "FAKE_PRESENCE_LOG": str(W / "prompts.log"),
}
AGENT = {
    **BASE,
    "AEGIS_HOME": str(W / "user/none"),
    "AEGIS_GATEWAY_SOCKET": str(W / "run/gateway.sock"),
    "CLAUDECODE": "1",
}


def aegis(env, *args, cwd=None, stdin=""):
    p = subprocess.run([BIN, *args], env=env, cwd=cwd, input=stdin, text=True, capture_output=True, timeout=60)
    return p.returncode, p.stdout, p.stderr


def at_terminal(env, args, answers, cwd):
    """Run aegis at a terminal and type one answer per prompt."""
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(cwd)
        os.execve(BIN, [BIN, *args], env)
    out = ""
    pending = list(answers)
    end = time.time() + 30
    while time.time() < end:
        try:
            b = os.read(fd, 4096)
        except OSError:
            break
        if not b:
            break
        out += b.decode(errors="replace")
        if pending and out.rstrip(" ").endswith("):"):
            time.sleep(0.2)  # the prompt is printed just before the echo is turned off
            os.write(fd, (pending.pop(0) + "\n").encode())
            out += "\n"
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), out


def mcp(token_file, calls):
    """One MCP server process; `calls` yields (tool, arguments) and receives each result."""
    p = subprocess.Popen(
        [BIN, "mcp", "--connect", str(W / "run/gateway.sock"), "--token-file", str(token_file)],
        env=AGENT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
    )
    try:
        r = None
        while True:
            try:
                tool, args = calls.send(r)
            except StopIteration:
                return
            msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
                "name": tool, "arguments": args,
                "_meta": {"io.modelcontextprotocol/protocolVersion": MCP_VERSION}}}
            p.stdin.write(json.dumps(msg) + "\n")
            p.stdin.flush()
            r = json.loads(p.stdout.readline())
    finally:
        p.stdin.close()
        p.wait(timeout=10)


gateway = None
try:
    v = json.loads(aegis(BASE | {"AEGIS_HOME": str(W / "user/none")}, "--json", "version")[1])
    MCP_VERSION = max(v["mcp_protocols"])
    subprocess.run(["swiftc", "-O", str(REPO / "lab/owner/fake-presence.swift"), "-o", str(W / "fake-presence")],
                   check=True, capture_output=True)
    aegis(CUSTODIAN, "init", "--backend", "file")
    public = subprocess.run([W / "fake-presence", "create", W / "config/aegis/owner-presence.key"],
                            env=OWNER, capture_output=True, text=True, check=True).stdout.strip()
    aegis(CUSTODIAN, "owner", "register", "--public-key", public, "--kind", "software")
    gateway = subprocess.Popen(
        [BIN, "gateway", "serve", "--allow-weak-isolation", "--socket", str(W / "run/gateway.sock"),
         "--owner-socket", OWNER["AEGIS_OWNER_SOCKET"],
         "--owner-user", subprocess.check_output(["id", "-un"], text=True).strip()],
        env=CUSTODIAN, stdout=subprocess.DEVNULL, stderr=open(W / "gw.log", "w"))
    for _ in range(100):
        if (W / "run/owner.sock").exists():
            break
        time.sleep(0.05)
    policy = W / "policy.yaml"
    policy.write_text("version: 1\ndefault: deny\nrules:\n  - id: agents\n    effect: allow\n"
                      "    principals: [{kind: agent}]\n    operations: [inventory.read, secret.describe, access.request]\n"
                      "    environments: [development]\n")
    aegis(CUSTODIAN, "policy", "apply", str(policy))

    # ---- the client's session: Touch ID, never sudo
    token = W / "config/aegis/claude-code.token"
    if DEFAULT_SOCKET.exists():
        # `aegis client` picks separate-user mode by the default socket; it only looks at it.
        client = {k: v for k, v in OWNER.items() if k != "AEGIS_HOME"}
        code, out, err = aegis(client, "client", "add", "claude-code", "--no-register")
        check("client add goes through the owner plane", code == 0 and token.exists(), out + err)
        first = token.read_text()
        code, out, err = aegis(client, "--json", "client", "renew")
        check("client renew keeps the session and changes the token",
              code == 0 and json.loads(out)[0]["renewed"] and token.read_text() != first, out + err)
        check("neither asks for sudo", not (W / "sudo.log").exists())
        code, out, err = aegis(client, "init")
        check("init does not hide the custodian's vault behind a second one",
              code != 0 and "custodian" in err and not (W / "user/.aegis").exists(), err)
        code, out, err = aegis(client, "status")
        check("a command without a vault says where to go", code != 0 and "aegis owner" in err, err)
    else:
        made = json.loads(aegis(CUSTODIAN, "--json", "session", "renew", "--agent", "claude-code")[1])
        token.write_text(made[0]["token"])
        token.chmod(0o600)
        print("SKIP client add/renew over the owner plane (this machine has no separate-user mode)")

    # ---- the agent bootstraps the project
    app = W / "code/shop"
    app.mkdir(parents=True)
    (app / "package.json").write_text('{"name": "shop"}')
    (app / ".env.example").write_text("OPENAI_API_KEY=\nPORT=3000\n")
    (app / "main.js").write_text("module.exports = [process.env.OPENAI_API_KEY, process.env.SHARED_API_KEY];\n")
    code, out, err = aegis(AGENT, "project", "check", cwd=app)
    check("the check fails while there is no manifest", code == 1 and "OPENAI_API_KEY" in out, out + err)
    code, out, err = aegis(AGENT, "project", "init", "--ref", "SHARED_API_KEY=aegis://common/development/shared", cwd=app)
    check("an agent writes the first aegis.yaml", code == 0 and (app / "aegis.yaml").exists(), out + err)
    run = ("run", "--", "sh", "-c", 'printf "%s|%s" "$OPENAI_API_KEY" "$SHARED_API_KEY"')
    code, out, err = aegis(AGENT, *run, cwd=app)
    check("before the owner allows it, the run says who must do what", code == 5 and "aegis owner allow shop" in err, err)

    # ---- the agent prepares a secret, the owner types it
    wanted = "aegis://shop/development/mail-token"
    seen = {}

    def prepare():
        r = yield "secrets_request_access", {"target_kind": "secret", "target": wanted, "operation": "secret.write",
                                             "reason": "the signup tests send mail"}
        seen["asked"] = r["result"]

    mcp(token, prepare())
    asked = seen["asked"]["structuredContent"]
    check("the agent asks for a value without having it", "aegis owner fill" in asked["next"], asked)
    code, out, err = aegis(OWNER, "owner", "requests")
    check("the owner sees the request", wanted in out and "signup tests" in out, out + err)
    code, out, err = aegis(OWNER, "owner", "approve", asked["request"]["id"])
    check("it cannot be approved without a value", code != 0 and "aegis owner fill" in err, err)
    before = len((W / "prompts.log").read_text().splitlines())
    code, out = at_terminal(OWNER, ["owner", "fill"], ["synthetic-mail", CANARY, SHARED], app)
    prompts = (W / "prompts.log").read_text().splitlines()[before:]
    check("fill asks for the requested value and for what aegis.yaml lacks",
          code == 0 and out.count("stored aegis://") == 3 and CANARY not in out, out)
    check("three values, one confirmation (plus opening the session)", len(prompts) == 2, prompts)

    # ---- allowed once, runs anywhere
    code, out, err = aegis(AGENT, "owner", "allow", "--yes", cwd=app)
    check("an agent cannot allow itself", code == 5, err)
    code, out, err = aegis(OWNER, "owner", "allow", "--yes", cwd=app)
    check("the owner allows the project and the namespace it uses", code == 0 and "namespace common" in err, out + err)
    code, out, err = aegis(AGENT, *run, cwd=app)
    check("the agent's program gets the development values", out == f"{CANARY}|{SHARED}", err)
    tree = W / "code/shop-feature"
    shutil.copytree(app, tree)
    code, out, err = aegis(AGENT, *run, cwd=tree)
    check("another worktree needs nothing else", out == f"{CANARY}|{SHARED}", err)

    # ---- production stays out
    prod = "aegis://shop/production/openai-api-key"
    aegis(CUSTODIAN, "secret", "put", prod, stdin="synthetic-production")
    text = (tree / "aegis.yaml").read_text()
    (tree / "aegis.yaml").write_text(text.replace("aegis://shop/development/openai-api-key", prod))
    code, out, err = aegis(AGENT, *run, cwd=tree)
    check("a manifest that names production gets nothing", code != 0 and "synthetic" not in out, out + err)
    code, out, err = aegis(OWNER, "owner", "allow", "shop", "--env", "production", "--yes")
    check("production cannot be allowed", code != 0, out + err)

    # ---- a renewed session, seen by a running MCP server
    def survives():
        r = yield "secrets_access_status", {}
        seen["before"] = r["result"]["isError"]
        made = json.loads(aegis(CUSTODIAN, "--json", "session", "renew", "--agent", "claude-code")[1])
        token.write_text(made[0]["token"])
        r = yield "secrets_access_status", {"request_id": asked["request"]["id"]}
        seen["after"] = r["result"]

    mcp(token, survives())
    check("a running MCP server uses the renewed token, and the requests are still there",
          seen["before"] is False and seen["after"]["isError"] is False
          and seen["after"]["structuredContent"]["request"]["status"] == "approved", seen["after"])

    # As the vault's own user: the owner plane allows a few presence challenges a minute, and
    # this script has used them.
    code, out, err = aegis(CUSTODIAN, "owner", "disallow", "shop")
    check("the owner withdraws it", code == 0, out + err)
    code, out, err = aegis(AGENT, *run, cwd=app)
    check("withdrawn, the next run is refused", code == 5, f"exit {code}: {out} {err}")

    # ---- every project at once
    many = W / "code/many"
    for name, env in (("api", f"MAIL_API_KEY={CANARY}\nPAY_API_KEY=sk_live_synthetic\n"),
                      ("web", f"WEB_API_KEY={SHARED}\n"), ("infra", "CLOUD_API_KEY=synthetic-cloud\n")):
        (many / name / ".git").mkdir(parents=True)
        (many / name / ".env").write_text(env)
    setup = ("owner", "setup", str(many), "--skip", "infra")
    code, out, err = aegis(AGENT, *setup, "--yes")
    check("an agent cannot set the projects up", code == 5 and not (many / "api/aegis.yaml").exists(), err)
    code, out, err = aegis(CUSTODIAN, "owner", "setup", str(many), "--skip", "infr", "--yes")
    check("a project to leave out must exist", code != 0 and not (many / "api/aegis.yaml").exists(), err)
    code, out, err = aegis(CUSTODIAN, *setup, "--dry-run")
    check("the dry run shows names and changes nothing", code == 0 and "MAIL_API_KEY" in err
          and CANARY not in out + err and not (many / "api/aegis.yaml").exists(), out + err)
    # The owner plane allows a few challenges a minute, and this script has used them.
    time.sleep(max(0, 61 - (time.time() - (W / "prompts.log").stat().st_mtime)))
    before = len((W / "prompts.log").read_text().splitlines())
    code, out, err = aegis(OWNER, *setup, "--yes")
    prompts = (W / "prompts.log").read_text().splitlines()[before:]
    check("one command sets up the projects", code == 0 and "stored 2 value(s), wrote 2" in out, out + err)
    check("with one confirmation that says it (plus opening the session)",
          len(prompts) == 2 and "every project" in prompts[1], prompts)
    check("the project left out is untouched", not (many / "infra/aegis.yaml").exists())
    for name, var, want in (("api", "MAIL_API_KEY", CANARY), ("web", "WEB_API_KEY", SHARED), ("api", "PAY_API_KEY", "")):
        code, out, err = aegis(AGENT, "run", "--", "sh", "-c", f'printf "%s" "${var}"', cwd=many / name)
        check(f"{name} runs with {var}" if want else f"{var} says production and was not taken",
              code == 0 and out == want, f"exit {code}: {err}")
    code, out, err = aegis(CUSTODIAN, *setup, "--yes")
    check("again, nothing is new", code == 0 and "nothing is new" in err, out + err)
    code, out, err = aegis(CUSTODIAN, "owner", "disallow", "api")
    check("one project cannot seem withdrawn while all are allowed", code != 0 and "--all" in err, err)
    code, out, err = aegis(CUSTODIAN, "owner", "disallow", "--all")
    code2, _, err2 = aegis(AGENT, "run", "--", "true", cwd=many / "api")
    check("withdrawing all ends it", code == 0 and code2 == 5, err + err2)
    for name in ("api", "web"):
        (many / name / ".env").unlink()  # the inputs hold the values; the leak check is for the rest

    leaks = []
    for f in [*(W / "home").rglob("*"), W / "gw.log", W / "prompts.log", *(W / "code").rglob("*")]:
        if f.is_file():
            data = f.read_bytes()
            leaks += [str(f) for c in (CANARY, SHARED) if c.encode() in data]
    check("no value outside the vault's encrypted files", not leaks, leaks)
    code, out, err = aegis(CUSTODIAN, "--json", "audit", "verify")
    check("the audit chain verifies", json.loads(out)["valid"], out)
finally:
    if gateway:
        gateway.terminate()
        gateway.wait(timeout=10)
    if W.name.startswith("aegis-agents."):
        shutil.rmtree(W, ignore_errors=True)

print(f"agents e2e: {sum(results)} passed, {len(results) - sum(results)} failed")
sys.exit(0 if results and all(results) else 1)
