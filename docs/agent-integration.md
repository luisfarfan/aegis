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

## Connect a client (once)

```bash
aegis client add claude-code      # session (7 days), 0600 token file, MCP registration
```

That is the short form of the two steps below, which you still use for a session scoped to
projects or environments:

```bash
umask 077
aegis session create --agent claude-code --ttl 4h --env development --project payments-api \
  > ~/.config/aegis/claude-code.token
claude mcp add aegis -- aegis mcp --token-file ~/.config/aegis/claude-code.token
```

`aegis client renew` gives every client that has a token file a new token for the same session:
its approvals stand, the old token stops working, and running agents pick the new one up. In
separate-user mode it asks for Touch ID. `aegis client remove <name>` revokes the session and
unregisters the client.

## Teach your agents

The MCP server tells every connected agent the essentials. The
[`aegis-secrets`](../skills/aegis-secrets/SKILL.md) skill has the whole flow: running with
credentials, asking for a new one, calling a service, and what to do with each refusal. Install
it once per machine, for every project, from a checkout of this repository:

```bash
mkdir -p ~/.claude/skills ~/.agents/skills
cp -R forjen-pack/skills/aegis-secrets ~/.claude/skills/     # Claude Code
cp -R forjen-pack/skills/aegis-secrets ~/.agents/skills/     # Codex
```

Copy it again after upgrading AEGIS. With FORJEN, `forjen pack add forjen-pack` distributes it to the
repositories that list the pack `aegis`.

## Development values: every project at once

```bash
aegis owner setup ~/code --dry-run    # the plan, by name; changes nothing
aegis owner setup ~/code              # one confirmation
```

Or "Set up projects…" under Projects in Studio. It finds the repositories under the folder,
writes the `aegis.yaml` of those that have none, stores the development values their `.env`,
`.env.local`, `.env.development` and `.env.development.local` hold and AEGIS does not, and
allows every project, those you create later included. Env files are not modified and nothing
is committed: review and commit each `aegis.yaml`. Run it again after adding projects.

**Leave out the projects whose `.env` holds production credentials** (`--skip <project>`,
or its checkbox). AEGIS leaves out values that say `live` or `prod`, but cannot recognize one
that does not. `--no-allow` stores and writes without allowing anything;
`aegis owner disallow --all` withdraws the access.

## Development values: one project

```bash
cd ~/code/payments-api
aegis project init       # first aegis.yaml: references, no values. The agent can run this
aegis owner fill         # type the values AEGIS does not have yet, or: --from .env
aegis owner allow        # agents may use this project's development values
```

From then on an agent runs `aegis run -- <any command>` in the project or in any worktree of
it. It finds its session and the gateway by itself. The rules (ADR 0024): only development,
local or test references; only of the project's namespace or one shared with it; never the
credential of a brokered service, nor a value that production also uses. A `deny` rule of the
policy still wins. `aegis owner disallow <project>` withdraws it.
With `aegis owner allow --all` every project is allowed and namespaces need no share; the other
rules stay.

**The agent can read what its commands receive.** Use development keys with spending limits,
different from production's.

When a variable is new, the agent prepares it: it binds the name and calls
`secrets_request_access` with `operation: secret.write`. You type the value with
`aegis owner fill` or in Studio; it never passes through the agent.

Put `aegis project check` in the gate of each repository: it fails when the code uses a
credential `aegis.yaml` does not declare. AEGIS owns the format and these commands; each
repository owns its file; requiring it across repositories belongs to whoever runs the fleet.

## Brokered services

Inside the agent:

1. `secrets_search {"query":"openai"}` finds `OPENAI_API_KEY` and its ref. No value.
2. `services_list {}` shows `openai` as `approval_required`.
3. `secrets_request_access {"target_kind":"service","target":"openai","operation":"service.invoke","service_operation":"chat","environment":"development","reason":"summarize the changelog"}`
   returns a request id.
4. A human runs `aegis owner requests`, then `aegis owner approve <id>`, or decides in Studio.
5. `services_invoke {"service":"openai","operation":"chat","body":{…}}` returns the upstream
   response, scrubbed of the key.

End the run with `aegis session revoke <id>`, or let the TTL expire. The session's activity is
in `aegis audit list --session <id>`.

## Choosing the access mode for each credential

| The agent needs to… | Use | Why |
|---|---|---|
| call an HTTP API (LLM providers, GitHub, SaaS) | **brokered** service | The key never enters the agent's process. Destination, operations and rate are fixed. |
| run and test the project in development | **runtime** + `aegis owner allow` | Any command, any worktree. The agent can read the values (THREAT_MODEL T41): use dev-only credentials. |
| run one command with values of another environment | **runtime** + a profile with `allow_agents: true` and a pinned `command` | Only that command gets the value. Accept that its process could read it (THREAT_MODEL T3). |
| know which variables exist and whether they resolve | MCP metadata tools | No values involved |
| read a production secret | **nothing** | Deny production to agents (example policy rule `no-production-for-agents`) |

## `aegis run` inside an agent session

When agent markers are present (`AEGIS_SESSION_TOKEN`, `AEGIS_AGENT`, `AI_AGENT`,
`CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`, `CLAUDE_CODE_SESSION_ID`, `CLAUDE_PID`,
`CODEX_SANDBOX`, `CODEX_SANDBOX_NETWORK_DISABLED`, `GEMINI_CLI`, `CURSOR_AGENT`), `aegis run`
refuses unless the project is allowed (above) or, with `--profile`, both of these hold. Markers are a **speed bump, not a boundary**: a same-user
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
