# ADR 0014: separate-user isolation for agents

Status: accepted (1.1.0)

## Context

In 1.0, every AEGIS component ran as the developer's own OS user, including the CLI, MCP
server, gateway and Studio. An agent started by that user had the same file permissions.
It could read `AEGIS_HOME`, including the identity (file backend), the registry and the
policy. It could also run the admin CLI. The human guard (agent environment markers) only
stops agents that do not try to get around it. The keychain backend was reported as
"isolation", but a keychain item that the user's login keychain unlocks is readable by
other processes of that user once the user allows it. On macOS, a "Always Allow" click is
enough. So the keychain protects the identity at rest and from other users. It does not
protect it from the user's own agents.

## Options considered

| Option | Separation | Cost | Decision |
|---|---|---|---|
| Keychain ACLs only | none against same-user code | none | rejected as a boundary |
| macOS App Sandbox / Linux namespaces for the agent | strong, but AEGIS would have to launch and confine every agent | high, platform-specific, breaks agent tooling | out of scope |
| **Separate OS user (custodian) + unix socket with peer-UID check** | kernel-enforced file and process separation | one system user, one socket directory | **chosen** |
| Separate machine / VM | strongest | heavy for local-first | documented as an option |

The separate-user option uses only POSIX mechanisms that both platforms have: file modes,
`SO_PEERCRED`/`getpeereid`, and the rule that a process may not ptrace or read the memory
of another UID without privilege.

## Decision

- **Custodian.** A dedicated OS user (`aegis` on Linux, `_aegis` on macOS) owns
  `AEGIS_HOME` (0700) and runs `aegis gateway serve`.
- **Agent plane.** The gateway serves agents on a socket outside `AEGIS_HOME`
  (`--socket /run/aegis/gateway.sock`). The socket is mode 0666, inside a directory that
  only the custodian can write. Each connection's peer UID must be in `--allow-user` /
  `--allow-uid`, and each request carries a session token. The plane accepts four kinds
  of request:
  - `services.invoke`: a brokered call;
  - `tool`: an MCP tool call, run by the gateway with `aegis_mcp::execute_tool`, with the
    output guard applied on the custodian side;
  - `run`: an approved profile (ADR 0012), whose variables are returned only to a valid
    session;
  - `hello`: diagnostics.

  The plane has **no** administrative request. Sessions, approvals, policies, keys,
  backups and imports are only reachable by running the CLI as the custodian (for
  example `sudo -u _aegis aegis …`).
- **Agent side.**
  - `aegis mcp --connect <socket>` forwards every tool call and never opens
    `AEGIS_HOME`.
  - `aegis run --connect <socket>` (or `AEGIS_GATEWAY_SOCKET`) asks the gateway for the
    approved profile's variables and execs the pinned command as the agent user.
  - `aegis doctor --connect <socket>` reports what the agent can reach.
- **What counts as isolation.** The gateway counts only a caller with a different UID as
  isolated. The keychain no longer counts. `sensitivity: high` services are refused to
  same-user callers unless the gateway runs with `--allow-weak-isolation`.
- **Policy `require_isolation: true`.** When set, AEGIS refuses every agent request that
  does not come from another OS user: gateway calls from the custodian's UID, local-mode
  MCP servers, and local agent runs. This is the fail-safe setting for separate-user
  installations.
- **Brokered calls from a connected MCP server** are executed by the gateway under the
  caller's UID. The certification found that delegating them to the tool handler
  reconnected as the custodian and lost the caller's isolation (finding I3).

## Guarantees per mode

| | same-user (default) | separate-user (`--allow-user`, `require_isolation`) |
|---|---|---|
| Agent reads identity / vault / registry | **possible** (keychain: after a prompt) | denied by the kernel (EACCES) |
| Agent runs admin commands (approve, session, policy) | stopped only by the human guard (bypassable) | impossible: no access to `AEGIS_HOME`, no admin request on the socket |
| Agent reads gateway memory / environment | possible (same UID) | denied (different UID, no ptrace) |
| Agent calls a service | brokered, credential never returned | same |
| Agent runs an approved profile | yes; injected values reach the child process | same; values cross the socket only to an allowed UID with a valid session |
| Other local users | socket 0600 in a 0700 dir | allowlisted UIDs only (`forbidden_peer`) |

Residual risks in separate-user mode:

- **root.** root, or a user with `CAP_SYS_PTRACE` or with sudo to the custodian, can do
  anything.
- **Injected values.** Values injected into an approved run are, by design, visible to
  that run's process. The process belongs to the agent user. Approve only profiles whose
  command you trust, and prefer brokered services.
- **Custodian read access.** The custodian needs read access to the registered code roots
  so that it can scan them.
- **Studio.** Studio is an admin tool. It must run as the custodian (or connect to it).
  Studio running as the developer's own user puts the developer's session in the admin
  plane.

## Certification

`lab/isolation/run.sh` runs the scenario with real users in a Linux container: custodian
`aegis`, allowed `agent`, and a non-allowed `intruder`. It records 23 checks in
`docs/evidence/1.1.0/isolation-linux.txt`. CI runs it on every push (job `isolation`).
macOS uses the same mechanism. `lab/isolation/setup-macos.sh` creates `_aegis`, but it
needs an administrator and modifies the system, so its execution on macOS is **pending
external certification**.
