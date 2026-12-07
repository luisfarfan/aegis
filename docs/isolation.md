# Agent isolation (separate-user mode)

AEGIS separates agents from secrets only when the agent runs as a different OS user from
the one that owns the vault. This page explains how to set that up and what each mode
guarantees. Design: [ADR 0014](adr/0014-separate-user-isolation.md).

## The two modes

| | same-user (default) | separate-user |
|---|---|---|
| Who owns `AEGIS_HOME` | you | the custodian user (`_aegis` / `aegis`) |
| Where agents run | as you | as another user (or in a container without `AEGIS_HOME`) |
| MCP server | `aegis mcp` (opens `AEGIS_HOME`) | `aegis mcp --connect <socket>` (never opens it) |
| Agent runs | `aegis run --profile P` | `aegis run --connect <socket> --profile P` |
| Admin commands | `aegis …` as you | `sudo -u _aegis env AEGIS_HOME=… aegis …` |
| Agent can read identity / vault / registry | **yes** (keychain: after a prompt) | no (kernel: EACCES) |
| Agent can approve its own requests | only the human guard stops it | no: the socket has no admin requests |

The keychain backend protects the identity at rest and from other users. It does **not**
isolate agents that run as your user.

## Setting up separate-user mode

The paths differ by system:

| | macOS | Linux |
|---|---|---|
| Custodian user | `_aegis` (hidden) | `aegis` (system) |
| `AEGIS_HOME` | `/var/aegis/home` | `/var/lib/aegis/home` |
| Gateway socket | `/var/aegis-run/gateway.sock` | `/run/aegis/gateway.sock` |
| Service | LaunchDaemon `dev.aegis.gateway` | systemd unit `aegis-gateway` |
| Setup script | `setup-macos.sh` | `setup-linux.sh` |

The examples below use the macOS values.

1. **Install** `aegis` system-wide, for example in `/usr/local/bin`. The custodian must be
   able to execute it.
2. **Create the custodian and the gateway service** with the setup script for your system.
   It is in `isolation/` in a release archive and in `lab/isolation/` in the repository.
   Without `--apply` it only prints its plan; read it, then run it again under `sudo`:
   ```bash
   isolation/setup-macos.sh --agent-user <agent account>
   sudo isolation/setup-macos.sh --agent-user <agent account> --apply
   ```
   Running it again changes nothing that is already in place, and it restarts the gateway
   with the agent users you give (repeat `--agent-user` for several). `--remove` stops the
   service and deletes the custodian user; it keeps the custodian's home, which holds the
   vault, unless you add `--purge`.
3. **Administer AEGIS as the custodian.** Give the custodian read access to the code you
   register:
   ```bash
   sudo -u _aegis env AEGIS_HOME=/var/aegis/home aegis roots add /path/to/code
   sudo -u _aegis env AEGIS_HOME=/var/aegis/home aegis scan
   sudo -u _aegis env AEGIS_HOME=/var/aegis/home aegis policy apply policy.yaml
   sudo -u _aegis env AEGIS_HOME=/var/aegis/home aegis session create --agent claude-code --env development
   ```
   Put `require_isolation: true` at the top of the policy.
4. **Configure the agent**, running as the agent user. Point its MCP config at
   `aegis mcp --connect /var/aegis-run/gateway.sock` and give it the session token
   (`AEGIS_SESSION_TOKEN` or `--token-file`, mode 0600). For runs, set
   `AEGIS_GATEWAY_SOCKET=/var/aegis-run/gateway.sock`.
5. **Check the agent's view:**
   ```bash
   aegis doctor --connect /var/aegis-run/gateway.sock
   ```
   You should see `isolation separate-user`, `home_unreachable ok`, `require_isolation ok`
   and `session ok`.

## Guarantees and limits

- **Who can connect.** The gateway accepts a connection only from the UIDs given with
  `--allow-user` / `--allow-uid`. Other local users get `forbidden_peer`. Every request
  also needs a valid, unrevoked session.
- **What the socket offers.** It carries four kinds of request: brokered service calls, MCP
  tool calls (the output guard runs on the custodian side), approved-profile runs, and
  diagnostics. Sessions, approvals, policies, keys, backups and imports are not reachable
  through it.
- **Approved runs.** An approved profile's values cross the socket to the agent user's
  `aegis run`, which execs the pinned command. The values are then in that process, by
  design. Approve only commands you trust, and prefer brokered services, whose
  credentials never leave the custodian.
- **Out of scope.** root, users with sudo to the custodian, and `CAP_SYS_PTRACE` are
  outside the model.
- **Studio.** Studio is an admin tool. Run it as the custodian, not as the agent user.
- **Certification.** On Linux it uses real users in a container (`lab/isolation/run.sh`,
  23 checks, CI job `isolation`). On macOS the setup script exists, but running it
  requires an administrator, so macOS is **pending external certification**.
