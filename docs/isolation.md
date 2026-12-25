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
| Your own runs | `aegis run [--profile P] -- cmd` | `aegis owner run --profile P` (approved profile, Touch ID) |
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

The examples below use the macOS values.

1. **Install** `aegis` any supported way (`brew install luisfarfan/tools/aegis`, the
   standalone layout or a release archive: [install.md](install.md)). The gateway does not
   run that file. The service runs `/usr/local/libexec/aegis/aegis` (root:wheel, 0755, every
   parent root-owned, `aegis-presence` beside it), whose bytes setup obtains as root from a
   source you cannot write:
   - the binary you run, only if every directory of its path is root-owned (a system copy
     such as `/usr/local/bin/aegis`);
   - otherwise the release of the same version, downloaded as root into a directory under
     `/usr/local/libexec/aegis`, checked against the release's `SHA256SUMS` (always) and its
     attestation (when a root-owned `gh` is signed in for root), and unpacked there.

   That step uses none of your environment: aegis starts `/bin/bash` with a cleared one
   (system PATH, root's HOME), and the script resets PATH and HOME itself and runs
   `curl -q`, so a `~/.curlrc`, a proxy variable, a program early on your PATH or your
   `gh` login cannot steer what root downloads. A Homebrew `gh` (owned by you) is not used.

   A file you own (Homebrew's Cellar, `~/.local/lib/aegis`) is never copied: an agent
   running as you could swap it between sudo starting and the copy. Offline, setup refuses
   unless the binary you run is root-owned. `brew cleanup` cannot delete the copy.
2. **Create the custodian and the gateway service.** Without `--apply` the command only
   prints its plan; read it, then run it again under `sudo`:
   ```bash
   aegis isolation setup
   sudo "$(command -v aegis)" isolation setup --apply
   ```
   `sudo` runs the binary you name as root: check it is the one you installed (`brew` or
   `aegis self update` verified it) before you give it to sudo. Agent-environment checks
   cannot see through sudo (it drops the environment): your sudo password is the guard.

   **After every upgrade** (Homebrew, `aegis self update`, a new archive), refresh the
   service's copy and restart it; `aegis doctor` prints this command when the versions
   differ:
   ```bash
   sudo "$(command -v aegis)" isolation refresh --apply
   ```
   It is idempotent. An installation made before 2.3.0, whose service runs
   `/usr/local/bin/aegis` in place, keeps working; `refresh` moves it to the copy.
   The agent account defaults to the user who runs it (repeat `--agent-user` for others).
   Running it again changes nothing that is already in place and restarts the gateway.
   `sudo aegis isolation remove --apply` stops the service and deletes the custodian user;
   it keeps the custodian's home, which holds the vault, unless you add `--purge`. The
   command runs the script the release ships (`isolation/` in an archive, `lab/isolation/`
   in the repository), which you can also read and run directly.
3. **Administer AEGIS as the custodian** with `aegis admin`, which is
   `sudo -u _aegis env AEGIS_HOME=/var/aegis/home /usr/local/libexec/aegis/aegis …` spelled
   once (the service's root-owned copy, so the custodian runs the gateway's version). Give the custodian
   read access to the code you register:
   ```bash
   aegis admin roots add /path/to/code
   aegis admin scan
   aegis admin policy apply /path/the/custodian/can/read/policy.yaml
   ```
   Put `require_isolation: true` at the top of the policy. sudo drops your environment, so
   a provider credential the custodian needs for one command has to be passed on purpose
   (`sudo --preserve-env=NAME -u _aegis …`).
4. **Connect each agent client**, as the agent user:
   ```bash
   aegis client add claude-code        # also: codex
   aegis client renew                  # when the sessions expire (7 days by default)
   ```
   `add` asks the custodian for a session: with Touch ID over the owner plane, or with sudo
   if you have no presence key. A process without either cannot mint one. It writes the token to `~/.config/aegis/<client>.token` (0600) and
   registers `aegis mcp --connect /var/aegis-run/gateway.sock --token-file …` in the client.
   The token is never printed. For any other client, `aegis client add <name>
   --no-register` and point its MCP config at that command yourself. `aegis run` finds the
   token and the socket by itself.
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
- **What the socket offers.** It carries five kinds of request: brokered service calls, MCP
  tool calls (the output guard runs on the custodian side), approved-profile runs,
  development runs of allowed projects, and diagnostics. Sessions, approvals, policies, keys, backups and imports are not reachable
  through it.
- **Approved runs.** An approved profile's values cross the socket to the agent user's
  `aegis run`, which execs the pinned command. The values are then in that process, by
  design. Approve only commands you trust, and prefer brokered services, whose
  credentials never leave the custodian.
- **Allowed projects (ADR 0024).** After `aegis owner allow` (or `--all`, or `aegis owner setup`), a project's development values
  cross the socket for any command its agents choose, so those agents can read them. The
  custodian checks every reference on every run; what is stored as production never crosses this way.
- **Out of scope.** root, users with sudo to the custodian, and `CAP_SYS_PTRACE` are
  outside the model.
- **Studio and the owner plane (ADR 0019).** Studio runs as you and talks to the
  custodian's owner socket (`/var/aegis-run/owner.sock`, Linux `/run/aegis/owner.sock`),
  set up by `aegis isolation setup --owner-user <you>` (the default is the invoking user).
  Run `aegis owner init` once: it creates a Secure Enclave key that needs Touch ID and
  enrolls it with the custodian (one `sudo`).
  - Your UID being on the owner list grants nothing by itself. Touch ID opens a 10-minute
    session for metadata.
  - Each request to show, copy or change a value, or to widen access, needs its own Touch ID
    confirmation. That signature is bound to that exact request and used once.
  - The prompt reads "AEGIS: <what the custodian is about to do>". **Refuse any prompt you
    did not ask for.** An agent running as you can make the helper show a genuine prompt;
    your refusal is what stops it. Every presence check is audited as `owner.presence`.
  - Without a Secure Enclave there is no owner plane: use `aegis admin …` (sudo to the
    custodian).
- **Certification.** On Linux it uses real users in a container (`lab/isolation/run.sh`,
  23 checks, CI job `isolation`). On macOS the setup script exists, but running it
  requires an administrator, so macOS is **pending external certification**.
