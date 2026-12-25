# MCP server

`aegis mcp` serves the [Model Context Protocol](https://modelcontextprotocol.io) over stdio. An
agent can search the inventory, understand dependencies, validate an environment, ask a human
for access, and call brokered services. **It cannot read a secret value.** There is no
`get_secret` tool, no command execution, and the MCP process never unlocks the vault.

## Protocol support

| Version | How it is negotiated |
|---|---|
| **2026-07-28** (current) | Stateless. Each request carries `_meta["io.modelcontextprotocol/protocolVersion"]`. `server/discover` returns capabilities. Results carry `resultType: "complete"`. `tools/list` includes `ttlMs` and `cacheScope`. An unsupported version gets error **-32022** with `data.supported` and `data.requested`. |
| 2025-11-25, 2025-06-18, 2025-03-26 | Legacy `initialize` / `notifications/initialized` handshake. An unknown client version is answered with 2025-11-25. |

`ping` is supported. Messages are newline-delimited JSON. Lines over 1 MiB are rejected, and
tool output is capped at 256 KiB.

## Identity

The agent's identity is a **session** created by a human:

```bash
aegis session create --agent claude-code --ttl 2h --env development [--project api] [--service openai]
# prints aegis_st_… once; only its SHA-256 is stored
```

The MCP server reads the token from `AEGIS_SESSION_TOKEN`, or from `--token-file <path>` (the
file must be mode 0600, or the server refuses to start). The file is read again on every call,
so `aegis client renew` takes effect without a restart. Without a token, every tool call is
denied. No tool accepts an identity argument. Sessions expire, and `aegis session revoke <id>`
(or Studio) ends them immediately.

## Tools

All tools have strict input schemas (`additionalProperties: false`). Unknown arguments produce
`isError: true` with "invalid arguments". Every call is checked against session scope and
policy, and audited as `mcp.<tool>`.

| Tool | Arguments (* required) | Returns | Policy operation |
|---|---|---|---|
| `secrets_search` | `query`*, `kind`, `project`, `environment`, `provider`, `limit` | Variable names, refs, projects, providers and services matching the query, filtered per hit by policy. Nothing says what was filtered (a count would reveal hidden names letter by letter) | `inventory.read` |
| `secrets_describe` | `ref`* | Provider, classification, versions, and the consumers, bindings and services **this session may see** (each project is checked). No value, no value group | `secret.describe` (directly, or through a project in scope that uses the ref) |
| `secrets_dependencies` | `ref` or `project` (+ `environment`) | Impact of a secret, or what a project needs | `secret.describe` (with `ref`) / `inventory.read` (with `project`) |
| `secrets_validate_env` | `project`*, `environment`* | Missing, broken and mismatched references from the project's `aegis.yaml`. Literal values are reported as set, never returned | `inventory.read` |
| `secrets_request_access` | `target_kind`*, `target`*, `operation`* (`service.invoke`, `secret.write`, `runtime.inject` or `secret.describe`), `reason`*, `environment`, `service_operation` (required for `service.invoke`) | A pending request id. A human approves it with `aegis owner approve <id> [--ttl 1h]` or in Studio. `secret.write` asks for a development reference to get a value: it takes no value, and the owner fulfils it with `aegis owner fill`. A request the policy could never allow is refused at once. A service approval covers that one operation, for the service manifest as applied now, until it expires | `access.request` |
| `secrets_access_status` | `request_id` | The status of this session's own requests | none |
| `services_list` | none | Services this session may invoke, each `invocable` or `approval_required`; others are not listed | `service.invoke` decision |
| `services_describe` | `service`* | Operations, parameters and limits. No credential. A service the session cannot reach answers "service not found" | `service.invoke` decision |
| `services_invoke` | `service`*, `operation`*, `path_params`, `query`, `headers`, `body` | Upstream status, allowlisted headers and the scrubbed body | `service.invoke`, via the gateway |

Tool annotations follow the spec. Everything is `readOnlyHint: true` except
`secrets_request_access` (it writes a request) and `services_invoke` (`openWorldHint: true`,
`destructiveHint: true`, because upstream operations may have side effects).

### Output guard

Every tool result passes through `guard_output`. Text matching any credential detector (AWS
keys, Stripe keys, GitHub tokens, private keys, JWTs, generic high-entropy assignments, …) is
withheld, so a mis-scoped result cannot carry a credential to the agent. This is
defense-in-depth on top of the design rule that no tool reads values at all.

### Per-object filtering

A reference can be shared by several projects. Every project, binding, copy and service
inside a result is checked on its own against the session scope and the policy, so a
session scoped to one project learns nothing about the others through a shared reference.
For a project the session may read, a binding to a reference it may not describe is
reported as `(hidden by policy)`.

## Connect mode (separate users)

`aegis mcp --connect <socket>` (or `AEGIS_GATEWAY_SOCKET`) does not open `AEGIS_HOME`. Every
tool call goes to the gateway, which runs as the custodian user. The gateway executes the
tool, applies the output guard, and audits the call. See [isolation.md](isolation.md).

## Why not the official Rust SDK

We evaluated `rmcp`, the official Rust SDK, for 1.1.0. It supports 2026-07-28 and the
legacy versions. We kept the hand-written server (ADR 0004) for three reasons:

- The server is small: about 1,200 lines, covered by conformance tests for both protocol
  eras.
- It is synchronous, so the agent-side process carries no async runtime and no
  proc-macro dependency tree.
- Its security properties (strict schemas, output guard, no value tools, connect mode)
  live in our code either way.

Switching would add supply-chain surface to the process the agent runs, for no security
gain. We will revisit the decision when we need a transport other than stdio.

## Brokered calls

`services_invoke` does not make the HTTP call itself. It forwards to the AEGIS gateway's unix
socket (`aegis gateway serve`, started by the human). The gateway attaches the credential and
scrubs it from the response; see [agent-integration.md](agent-integration.md) and
[service-spec.md](service-spec.md). If the gateway is not running, the tool returns an error
telling the agent to ask the human to start it.

## Client configuration

`aegis client add claude-code` (or `codex`) does everything below. By hand, create the session
token as a human, in a terminal the agent does not control, and store it in a 0600 file:

```bash
umask 077; aegis session create --agent claude-code --ttl 8h --env development > ~/.config/aegis/claude-code.token
```

**Claude Code**

```bash
claude mcp add aegis -- aegis mcp --token-file ~/.config/aegis/claude-code.token
```

or in a project `.mcp.json`:

```json
{
  "mcpServers": {
    "aegis": { "command": "aegis", "args": ["mcp", "--token-file", "/Users/you/.config/aegis/claude-code.token"] }
  }
}
```

**Codex CLI** (`~/.codex/config.toml`)

```toml
[mcp_servers.aegis]
command = "aegis"
args = ["mcp", "--token-file", "/Users/you/.config/aegis/codex.token"]
```

**Any MCP client:** run `aegis mcp` as a stdio server, with the token in `AEGIS_SESSION_TOKEN`
or `--token-file`.

Client configuration formats change between client versions. Certification ran the real
Claude Code 2.1.337 and Codex 0.172.0 against this server (`lab/mcp_clients.sh`,
[evidence/1.1.0/mcp-clients.txt](evidence/1.1.0/mcp-clients.txt)): each client listed the
tools and called `secrets_search`, with the server passed as a per-run override
(`--mcp-config`, `-c`). `claude mcp add`, `services_invoke` from a real client and
`--connect` mode were not part of that run. The rest of the lab uses its own minimal MCP
client (`lab/mcp_agent.py`) in both modern and legacy modes.

## What an agent cannot do

- Read a value. No tool can, and `secret.read` cannot be granted to agents. Policy validation
  rejects it.
- Approve its own access requests, apply policies, create sessions or start the gateway. Those
  are CLI commands guarded against agent environments; see the limits in THREAT_MODEL A1/T2.
- Choose a destination host. Services have fixed base URLs, and operations are allowlisted.
- See other sessions' requests, or objects outside its session scope.

## Example (2026-07-28)

```json
→ {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"secrets_search","arguments":{"query":"stripe"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}
← {"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","isError":false,"structuredContent":{"results":[{"kind":"variable","name":"STRIPE_SECRET_KEY", …}],"note":"metadata only; values are never returned; results are filtered by the session's policy"},"content":[…]}}
```
