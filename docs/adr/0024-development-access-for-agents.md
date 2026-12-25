# ADR 0024: development access for agents, and who writes `aegis.yaml`

Status: accepted (unreleased)

## Context

In daily use, agents almost never got the variables they needed, and storing one was manual
work. Four causes:

- **Sessions died.** A client session lasted 12 hours, renewing it needed sudo, a new session
  lost the approvals of the old one, and the MCP server read its token once, at start.
- **Running with values needed too many steps.** An agent could only run an approved profile:
  one pinned command per approval, snapshotted from one directory. Every worktree and every
  other command needed another one, and the policy had to allow `runtime.inject` as well.
- **A new secret was the owner's work from start to end**: name, namespace, value, binding.
- **Projects had no `aegis.yaml`.** Everything above starts from that file, and nothing
  created it or noticed it was missing.

## Decision

1. **Project grants.** The owner allows a project once: `aegis owner allow`, or "Allow
   agents…" in Studio, confirmed with Touch ID over the owner plane. From then on its agents
   run **any** command with the project's development values: `aegis run -- <command>`, in any
   directory with its `aegis.yaml`. The custodian decides on every run:
   - only `development`, `local` and `test` can be granted, and each reference must be of
     exactly the granted environment (an `any` reference is refused);
   - each reference is in the project's namespace, or in one shared with it (ADR 0016);
   - a reference used by an applied brokered service is refused: that credential was meant
     never to reach an agent;
   - a reference whose value equals that of a production credential is refused;
   - the session's scope applies, a `deny` rule of the policy wins, and so do
     `max_session_ttl` and `require_isolation`.

   The grant is itself the authorization: it holds where the policy is silent (default deny).
   A rule that says `deny` is a decision; an absent rule is not. Each run is audited as
   `runtime.inject` with its references.
2. **Sessions that last.** A client session lasts 7 days by default. `aegis client renew`
   goes through the owner plane (one Touch ID for every client, no sudo) and keeps the
   session's id, scope and approvals while its token changes; the old token stops working at
   once. The MCP server reads its token file on every call, so running agents pick it up.
3. **Secrets an agent prepares.** `secrets_request_access` accepts `secret.write` for a
   development reference. The request carries a name and a reason, never a value. The owner
   types it with `aegis owner fill`, which also asks for whatever the project's `aegis.yaml`
   names and the vault lacks, and confirms once for all of them. `--from .env` takes them from a
   local file instead (never one named as production). Such a request cannot be
   approved without a value: storing it is what fulfils it.
4. **`aegis project init` and `aegis project check`.** `init` writes a first `aegis.yaml` from
   the credentials the project's files name; `check` fails when one is not declared. Neither
   needs a vault, a gateway or a session, so agents and CI can run them. No value is written.
   What `init` finds is a guess by name, so its entries are optional: a run goes on without
   those that have no value, and names them. A name that says production gets no reference.

5. **Every project at once.** Nobody repeats four steps in fifty repositories.
   `aegis owner setup <folder>` ("Set up projects…" in Studio) finds the repositories, shows a
   plan by name, and with one confirmation stores the development values their local `.env`
   files hold, writes the missing `aegis.yaml` files and allows every project. It never
   replaces a stored value or a manifest, never modifies an env file, never commits, and can
   be repeated. It runs as the owner, whose files they are; the custodian only receives the
   values. It leaves out what it can see is production's (`.env.production`, a value that says
   `live` or `prod`) and what has two different values. **It cannot recognize a production
   credential that does not say so**, so the owner leaves those projects out (`--skip`, or
   their checkbox).
6. **A grant for every project** (`aegis owner allow --all`), those created later included. It
   drops the namespace check and nothing else: the project name is a claim of the client, so
   once every project is allowed, asking for shares would only look like a limit. While it
   stands, one project cannot be withdrawn alone; `aegis owner disallow --all` withdraws
   everything.

### Who does the bootstrap

| | Owns |
|---|---|
| **AEGIS** | the format, and the commands that create it and check it |
| **each project's repository** | its `aegis.yaml`, committed and reviewed like code |
| **the organization's engineering repository** | the rule that every repository has one: it runs `check` in its gate. The first files come from `aegis owner setup` or `init` |
| **FORJEN** (or any distributor) | delivering the `aegis-secrets` skill and running the check. It knows nothing about secrets |

AEGIS does not write the file by itself during a scan: it would edit repositories nobody
asked it to touch, and in separate-user mode the custodian cannot. FORJEN does not own it
either: it would have to learn what a credential is.

## Consequences

- **Agents can read granted development values.** A command an agent chooses can print its
  environment. That is the point of the grant, and the prompt says so. Use development keys
  that are not production's, with spending limits.
- **A grant names a project, not a directory.** The project name is a claim of the client. A
  grant really means: agents on this machine may use the development values in the namespaces
  that project owns or was shared.
- Approved profiles remain for everything else: other environments, and pinned commands.
- Leases (ADR 0016) stay unavailable through the gateway.
- Registry schema 5. A restored backup carries no live grant: allow projects again.
- An older gateway refuses the new requests; the client then says to run
  `sudo aegis isolation refresh --apply`.

## Rejected

- **Editing the policy to allow `runtime.inject` in development.** It opens every project at
  once, and still needs a profile per command.
- **A session without expiry.** Seven days renewed with a fingerprint is as convenient, and a
  copied token still dies.
- **An MCP tool that runs commands or returns values.** The output guard and the "no values in
  MCP" rule would no longer mean anything.
