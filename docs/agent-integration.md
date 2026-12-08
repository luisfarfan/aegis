# Integrating AI agents

AEGIS gives coding agents (Claude Code, Codex, Gemini CLI, Cursor, custom orchestrators) three
things:

1. **Understanding.** Where configuration lives, what a project needs, what is broken. This
   comes as metadata through MCP.
2. **Capability.** Call the APIs behind credentials, through the gateway, **without ever
   holding the credentials**.
3. **Governance.** Short sessions, scope, policy, human approval, audit, instant revocation.

## The model

```text
human (terminal)                                  agent (its own process tree)
  aegis policy apply / service apply                 MCP client
  aegis session create  ── token (0600 file) ──►     aegis mcp  (no vault access)
  aegis access approve <id>  ◄── request ──────────  secrets_request_access
  aegis gateway serve  ◄── unix socket ────────────  services_invoke
        │ attaches credential, scrubs response
        ▼
     upstream API
```

## Setup (once per machine)

```bash
aegis policy apply examples/policy.yaml           # deny by default; agents read metadata; services need approval
aegis service apply examples/services/openai.yaml
aegis secret put aegis://shared/any/openai/api-key   # paste the key at the prompt (no echo)
aegis gateway serve                               # keep running in its own terminal
```

## Per agent run

```bash
aegis client add claude-code --ttl 4h      # session, 0600 token file, MCP registration
```

That is the short form of the two steps below, which you still use for a session scoped to
projects or environments:

```bash
umask 077
aegis session create --agent claude-code --ttl 4h --env development --project payments-api \
  > ~/.config/aegis/claude-code.token
claude mcp add aegis -- aegis mcp --token-file ~/.config/aegis/claude-code.token
```

`aegis client renew` replaces the sessions of every client that has a token file, and
`aegis client remove <name>` revokes them and unregisters the client.

Inside the agent:

1. `secrets_search {"query":"openai"}` finds `OPENAI_API_KEY` and its ref. No value.
2. `services_list {}` shows `openai` as `approval_required`.
3. `secrets_request_access {"target_kind":"service","target":"openai","operation":"service.invoke","service_operation":"chat","environment":"development","reason":"summarize the changelog"}`
   returns a request id.
4. A human runs `aegis access list`, then `aegis access approve <id>`. They can also deny it in
   Studio or the CLI.
5. `services_invoke {"service":"openai","operation":"chat","body":{…}}` returns the upstream
   response, scrubbed of the key.

End the run with `aegis session revoke <id>`, or let the TTL expire. The session's activity is
in `aegis audit list --session <id>`.

## Choosing the access mode for each credential

| The agent needs to… | Use | Why |
|---|---|---|
| call an HTTP API (LLM providers, GitHub, SaaS) | **brokered** service | The key never enters the agent's process. Destination, operations and rate are fixed. |
| run the project's tests that need a DB URL | **runtime** + a profile with `allow_agents: true` and a pinned `command` | The child gets the value. Accept that the test process could read it (THREAT_MODEL T3). Use a dev-only credential. |
| know which variables exist and whether they resolve | MCP metadata tools | No values involved |
| read a production secret | **nothing** | Deny production to agents (example policy rule `no-production-for-agents`) |

## `aegis run` inside an agent session

When agent markers are present (`AEGIS_SESSION_TOKEN`, `AEGIS_AGENT`, `AI_AGENT`,
`CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CLAUDE_CODE_SESSION_ID`, `CLAUDE_PID`,
`CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED`, `GEMINI_CLI`, `CURSOR_AGENT`), `aegis run`
refuses unless both of these hold. Markers are a **speed bump, not a boundary**: a same-user
process can unset them. An agent that must not reach the vault runs as another OS user
(docs/isolation.md).

- the session is allowed `runtime.inject` for that project and environment;
- the run uses `--profile` with `allow_agents: true`, and argv equals the profile's pinned
  `command`.

Brokered entries are never injected, in any mode.

## Limits you must know

These limits come from THREAT_MODEL A1/T2/T3.

- **Same-user mode is not isolation.** An agent with a shell running as your user can do
  four things: read `keys/identity.txt` (file backend), read the keychain item once it is
  allowed, unset agent markers, and call human-only commands. The guards stop *careless*
  agents and prompt-injected tool calls, not a determined process running as you. For a
  real boundary, use **separate-user mode**
  ([isolation.md](isolation.md), ADR 0014):
  - a custodian user owns `AEGIS_HOME` and runs the gateway;
  - agents run as another user with `aegis mcp --connect <socket>` and
    `aegis run --connect <socket>`;
  - the policy sets `require_isolation: true`.
- **Approvals are only as good as the human reading them.** The request shows target,
  operation, environment and the agent's stated reason. Read it.
- **A brokered credential can still be misused within its allowlist.** Scope the upstream
  credential itself (read-only tokens, spend limits), and require approval for write
  operations.

## Orchestrators

For systems that start many agent runs (worktree-per-task orchestrators such as REIN), see
[rein-contract.md](rein-contract.md): one session per run, scoped to that worktree's project,
revoked when the run ends.
