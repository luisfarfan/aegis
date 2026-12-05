# Integration contract for agent orchestrators (REIN and similar)

This document specifies how an orchestrator that runs coding agents in isolated git worktrees
(for example REIN) should use AEGIS. It is a **contract**, written against AEGIS's public
interfaces only. AEGIS does not modify the orchestrator, and the orchestrator does not need
AEGIS internals. The certification lab simulates this flow with `rein-sim` and the
`agent-run-42` worktree.

## Responsibilities

| Concern | Orchestrator | AEGIS |
|---|---|---|
| Start/stop agent runs, create worktrees | ✓ | |
| Know which project/env a run works on | ✓ | resolves it from the worktree (`aegis projects`, `project_for_path`) |
| Create a session per run | asks a **human-controlled** component to run `aegis session create` | issues the scoped, expiring token and stores only its hash |
| Give the token to the agent | writes a 0600 token file and points the agent's MCP config at it | |
| Approve access | surfaces pending requests to the human | stores requests; `aegis access approve/deny` |
| Broker credentials | | the gateway |
| Revoke at the end of the run | calls `aegis session revoke <id>` | denies every later call (tested in e2e step 17) |
| Audit | links run ids to session ids | hash-chained log, `aegis audit list --session <id> --json` |

## Lifecycle of one run

```bash
# 1. before starting the agent (human context or a supervisor running as the human, without agent markers)
SESSION_JSON=$(aegis --json session create --agent rein-run-42 --ttl 2h \
                 --project rein-sim --env development --note "rein run 42 / task T-118")
#    → {"session":{"id":"…","expires_at":"…",…},"token":"aegis_st_…"}
umask 077; jq -r .token <<<"$SESSION_JSON" > "$RUN_DIR/aegis.token"

# 2. agent MCP config for this run (worktree-local)
cat > "$WORKTREE/.mcp.json" <<JSON
{"mcpServers":{"aegis":{"command":"aegis","args":["mcp","--token-file","$RUN_DIR/aegis.token"]}}}
JSON

# 3. while running: poll pending requests and show them to the human
aegis --json access list

# 4. after the run (success, failure or timeout)
aegis session revoke "$(jq -r .session.id <<<"$SESSION_JSON")"
rm -f "$RUN_DIR/aegis.token"
aegis --json audit list --session "$(jq -r .session.id <<<"$SESSION_JSON")" > "$RUN_DIR/aegis-audit.json"
```

## Rules

1. **One session per run.** Never share tokens between runs or agents. The principal name
   should identify the run (`rein-run-42`), so policy globs (`rein-*`) and audit stay
   meaningful.
2. **Scope every session** to the worktree's project and the development environment. Add
   `--service` when the run needs only specific services.
3. **Keep the TTL at or below the run's timeout.** Revoke explicitly anyway.
4. **The orchestrator never approves requests on its own.** Approval is a human decision. An
   orchestrator that auto-approves defeats `require_approval`.
5. **Never pass secret values to agents** through prompts, env or files. Use brokered services.
   Runtime injection belongs only in pinned, `allow_agents` profiles (for example `npm test`).
6. **Session creation must happen outside the agent's environment.** `aegis session create`
   refuses to run when agent markers are present.
7. **Validate before the run:** `aegis --json validate --manifest "$WORKTREE/aegis.yaml"
   --env development` gives the agent an accurate picture of missing configuration, and the
   agent can run the same check through MCP `secrets_validate_env`.

## Stable interfaces used

- CLI with `--json`: `session create|list|revoke`, `access list|approve|deny`,
  `audit list --session`, `validate`, `projects`. Exit codes are documented in
  [cli.md](cli.md).
- MCP tool names and schemas ([mcp.md](mcp.md)).
- Gateway socket protocol (ADR 0005), for orchestrators that broker calls themselves:
  one JSON line `{session_token, service, operation, path_params, query, headers, body}` in,
  one JSON line `{ok, request_id, status, headers, body, json, error}` out.

All of these follow semantic versioning (CHANGELOG.md).
