# Integration contract for agent orchestrators (REIN and similar)

This document specifies how an orchestrator that runs coding agents in isolated git worktrees
(REIN, or any similar tool) uses AEGIS. It is written only against AEGIS's public interfaces:
the CLI with `--json`, the MCP tools, the gateway socket and the policy file. The orchestrator
needs no AEGIS internals, and AEGIS needs no change to the orchestrator.

**Certification status.** The contract is certified by a synthetic orchestrator
([`lab/rein/orchestrator.py`](../lab/rein/orchestrator.py), `lab/rein/run.sh`). It runs three
agents concurrently in three git worktrees of one repository and checks every step below:
35 checks, run in CI. Certification against the real REIN is **pending externally**. REIN was
not modified during AEGIS 1.1.0, so wiring it to this contract is REIN's own change.

## Roles

| Role | Who | Can |
|---|---|---|
| Human | the person, or a supervisor process running as the person with **no agent markers** in its environment | create and revoke sessions, approve or deny requests, apply policy |
| Orchestrator | REIN | create worktrees, read metadata (`--json`), relay requests to the human, revoke at the end of a run. It **never approves** requests. |
| Agent | one process tree per run | hold its own session token and nothing else; use MCP, brokered services and approved profiles |
| AEGIS | vault, gateway, policy engine, audit | issue scoped tokens (it stores only their hash), broker credentials, enforce policy, record the audit trail |

Session creation and approval are human operations. The CLI refuses them when agent markers
are present (`AEGIS_SESSION_TOKEN`, `AEGIS_AGENT`, `CLAUDECODE`, `CODEX_SANDBOX`, …; exit code
5). In same-user mode this is a speed bump, not a boundary; see [Isolation](#isolation).

## Setup (once, by the human)

```bash
aegis init
aegis roots add ~/code && aegis scan
aegis policy apply rein-policy.yaml              # see "Pre-authorization by policy"
aegis service apply services/docs-api.yaml       # brokered APIs the agents may call
aegis profile approve test --manifest ~/code/shop/aegis.yaml --yes   # pinned command, e.g. `npm test`
aegis gateway serve                              # keep it running
```

## The flow of one run

Every step uses the JSON output (`aegis --json …`). Steps 1–5 and 9–10 run in the
orchestrator's context. The commands marked *human* run where agent markers are absent (the
human's terminal, or a supervisor running as the human).

### 1. Create the worktree

```bash
git -C "$REPO" worktree add -b "task/$TASK" "$WT"
aegis --json scan            # human/supervisor: the new worktree joins the inventory
```

### 2. Identify the project and environment

```bash
aegis --json projects
```

```json
[{"name": "shop", "path": "/…/shop", "worktrees": [{"path": "/…/worktrees/a", "branch": "task/a", "is_main": false, "missing": false}], …}]
```

The run's project is the entry whose `worktrees[].path` equals the worktree's real path. The
environment is the orchestrator's decision. Agents get `development` unless the human says
otherwise.

### 3. Detect the required configuration

```bash
aegis --json projects shop --env development
```

```json
{"name": "shop", "requirements": [{"name": "DOCS_API_KEY", "bound": "aegis://shop/development/docs/api-key", "status": "…", …}, …], …}
```

### 4. Validate the references

```bash
aegis --json validate --manifest "$WT/aegis.yaml" --env development   # exit 0 and {"ok": true, …}
```

Exit code 1 with `ok: false` lists what is missing. The orchestrator can report it before the
agent starts. The agent can run the same check through the MCP tool `secrets_validate_env`.

### 5. Open a scoped session (human)

```bash
aegis --json session create --agent "rein-run-$TASK" --ttl 30m \
  --project shop --env development [--service docs-api] --note "run $TASK"
```

```json
{"session": {"id": "ses_52dad1946c6f", "principal": "rein-run-a", "expires_at": "…", …}, "token": "aegis_st_…"}
```

Write the token to a file with mode 0600 (`umask 077`). Never put it in a prompt, a log or the
worktree. The principal name should identify the run, so policy globs (`rein-*`) and the
audit stay meaningful.

### 6. Run the agent

The agent's MCP configuration is local to the worktree:

```json
{"mcpServers": {"aegis": {"command": "aegis", "args": ["mcp", "--token-file", "/run-dir/aegis.token"]}}}
```

In separate-user mode, use `["mcp", "--connect", "<socket>", "--token-file", …]`. The socket
is `/var/aegis-run/gateway.sock` on macOS and `/run/aegis/gateway.sock` on Linux. The lab
orchestrator passes the token in `AEGIS_SESSION_TOKEN` instead of a file, in same-user mode;
`--token-file` and `--connect` are covered by the MCP and isolation certifications.

- **Metadata** comes from the MCP tools `secrets_search`, `secrets_describe`,
  `secrets_dependencies`, `secrets_validate_env`, `services_list` and `services_describe`. No tool returns a value. There is
  no `get_secret` or `exec` tool.
- **API calls** go through `services_invoke`. The gateway attaches the credential and scrubs
  the response.
- **Commands that need configuration** go through `aegis run --profile <approved>`. Only the
  pinned argv runs; any other command is refused.

### 7. Pre-authorized operations need no human

Low-risk, routine operations are allowed directly by policy (see below). An agent that calls
`services_invoke docs-api list_docs` gets the answer at once. No request is created and no
human is involved.

### 8. A human approves only what policy marks `require_approval`

1. The agent calls an operation whose rule has `require_approval: true`, and the call is
   denied until a human approves it.
2. The agent calls `secrets_request_access` with `target_kind: service`, `target: docs-api`,
   `operation: service.invoke`, `service_operation: summarize`, `environment` and `reason`.
   It receives `{"request": {"id": "req_…", "status": "pending", …}}`.
3. The orchestrator polls `aegis --json access list` and shows the pending request to the
   human, with principal, target, operation and reason.
4. The human decides:
   - `aegis access approve req_… --ttl 10m --yes`, which grants this one operation on this
     one service for 10 minutes; or
   - `aegis access deny req_…`.
5. The agent retries the call, and it now succeeds. Other operations of the same service
   still follow their own rules.

### 9. Revoke at the end of the run

On success, failure or timeout:

```bash
aegis session revoke "$SESSION_ID"     # human/supervisor; every later call with the token is refused
rm -f "$RUN_DIR/aegis.token"
```

Keep the TTL at or below the run's timeout, so a crashed orchestrator still leaves only a
short-lived token.

### 10. Collect the audit trail of the run

```bash
aegis --json audit list --session "$SESSION_ID" --limit 1000 > "$RUN_DIR/aegis-audit.json"
aegis audit verify                     # the hash chain is intact
```

```json
[{"id": 34, "ts": "…", "actor_kind": "agent", "actor": "rein-run-b", "session_id": "ses_…",
  "action": "mcp.services_invoke", "target": "docs-api.list_docs", "outcome": "ok", "details": {}, "hash": "…"}]
```

The audit holds metadata only: references, operations, outcomes. It never holds values.

## Pre-authorization by policy

Rules are evaluated deny-by-default. Any matching `deny` wins; otherwise any matching
`allow` applies, and one without `require_approval` is preferred ([policy-spec.md](policy-spec.md)). This is the policy the certification
uses:

```yaml
version: 1
default: deny
rules:
  - id: rein-read                      # metadata, and the right to ask
    effect: allow
    principals: [{kind: agent, name: "rein-*"}]
    operations: [inventory.read, secret.describe, access.request]
    environments: [development]
  - id: rein-docs-read                 # routine reads of one service: pre-authorized
    effect: allow
    principals: [{kind: agent, name: "rein-*"}]
    operations: [service.invoke]
    services: [docs-api]
    service_operations: [list_*]
    environments: [development]
  - id: rein-run-profiles              # human-approved, pinned commands
    effect: allow
    principals: [{kind: agent, name: "rein-*"}]
    operations: [runtime.inject]
    environments: [development]
  - id: rein-docs-write                # writes or spends: a human decides, per operation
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
```

Guidelines:

- Pre-authorize only operations that are read-only, cheap and reversible. `service_operations`
  globs name them precisely; prefer exact names or narrow prefixes such as `list_*` and `get_*`.
- Put `require_approval: true` on anything that writes, deletes, sends or spends.
- Deny production to agents explicitly, even under `default: deny`, so that a later broad
  `allow` cannot reach it.
- Use `aegis policy test` to check a decision before applying the policy.

## Isolation

| Mode | What separates the agent from the vault | Use |
|---|---|---|
| same-user (default) | the CLI's human guard, policy, and the absence of any value-returning tool. An agent running as you can still read files you can read. | development on a trusted workstation |
| separate-user | the kernel: the vault is owned by a custodian user, and agents reach AEGIS only through the gateway socket ([isolation.md](isolation.md)) | required whenever agents should not be able to read the vault at all |

In separate-user mode, the orchestrator runs agents as the agent user. Before starting a run
it checks the agent's view with:

```bash
aegis doctor --connect /var/aegis-run/gateway.sock   # Linux: /run/aegis/gateway.sock. Expect: isolation separate-user, home_unreachable ok, session ok
```

With `require_isolation: true` in the policy, the gateway refuses every agent request that
does not come from a separate user.

## Rules

1. **One session per run.** Never share tokens between runs or agents.
2. **Scope every session** to the worktree's project and environment. Add `--service` when the
   run needs only specific services.
3. **TTL at or below the run's timeout.** Revoke explicitly anyway.
4. **The orchestrator never approves.** Approval is a human decision. An orchestrator that
   auto-approves defeats `require_approval`. Pre-authorize in policy instead.
5. **No values to agents.** Do not pass them through prompts, environment or files. Use
   brokered services and approved profiles.
6. **Create sessions outside the agent's environment.** Do it in the human's terminal or in a
   supervisor without agent markers, or as the custodian in separate-user mode.
7. **Validate before the run** (step 4), so the agent starts with an accurate picture.

## Exit codes

From [cli.md](cli.md):

| Code | Meaning |
|---:|---|
| 0 | success |
| 1 | completed, but a check failed (for example `validate`) |
| 2 | invalid input |
| 3 | not found |
| 4 | conflict |
| 5 | denied by policy, scope, approval or the agent guard |
| 6 | not initialized |
| 7 | locked |
| 8 | cryptographic failure |
| 9 | I/O error |
| 10 | provider error |

`aegis run` returns the child's exit code.

## Stability

These interfaces follow semantic versioning ([CHANGELOG.md](../CHANGELOG.md)). Within 1.x
they change only by adding optional fields or new tools:

- the JSON output of `session create|list|revoke`, `access list|approve|deny`,
  `audit list|verify`, `validate`, `projects` and `doctor`;
- the MCP tool names and input schemas ([mcp.md](mcp.md));
- the gateway socket protocol ([ADR 0005](adr/0005-gateway-unix-socket-broker.md)): one JSON
  line in and one JSON line out per request;
- the policy schema ([policy-spec.md](policy-spec.md)).

## What the certification checks

`lab/rein/run.sh` produces evidence in `lab/out/rein/evidence/`: `rein.txt`, `audit-<run>.json`,
`mcp-transcript.jsonl` and `gateway.log`. It runs three concurrent runs:

| Run | Behaviour | Checked |
|---|---|---|
| a, routine | validates over MCP, calls `list_docs`, runs the approved profile, tries another command | runs with no human step; the other command is refused |
| b, needs approval | calls `summarize`, requests access, waits for the human, retries | held, then succeeds after a single approval with a 10-minute TTL; reads still need no approval |
| c, out of bounds | searches metadata, asks for production, tries to issue itself a session and to approve | search allowed; production denied; both escalations refused |

The whole run must also show:

- exactly one human approval across all three runs;
- every session revoked, and the revoked token refused;
- the audit hash chain verifies;
- no canary value in the registry, audit, MCP transcript, gateway log or evidence.

The certification found one defect, which is fixed in 1.1.0. A project-scoped session could
not request access to a service: the scope check compared the request's absent project with
the session's project.
