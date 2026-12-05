# ADR 0012: approved run profiles and per-reference authorization

Status: accepted (1.1.0)

## Context

The 1.0 review found that an agent's access was partly decided by files the agent can edit.

1. **The manifest was the authority.** `aegis run` from an agent session read `aegis.yaml`
   from the working tree and injected whatever it mapped. An agent that can edit the
   repository could add a key, point it at another reference or another environment, or
   swap the command for `env`.
2. **A missing attribute widened a restricted scope.** A session scoped to
   `environments: [development]` was allowed a request that carried no environment,
   because the scope check treated "absent" as "in scope".
3. **`default: allow` was too broad.** It also allowed `provider.read`, `secret.import` and
   `session.create`.
4. **A service could carry another environment's credential.** A `development` service
   manifest could name a `production` credential reference.

## Decision

- **Approved run profiles are the only authority for agent runs.**
  - A human runs `aegis profile approve <name> [--env E]` (human guard + confirmation).
  - AEGIS stores a **snapshot**: the verified project, the environment, the pinned command,
    the inherited variable list and the exact `KEY → aegis://ref` mapping, with a SHA-256
    over all of it.
  - The project is the one **discovery** bound to that manifest path. If the manifest names
    another project, approval is refused. A file outside every registered root cannot be
    approved.
  - The profile must set `allow_agents: true` and pin a `command`.
  - Every mapped reference must belong to the profile's environment, or to `any`.
    Brokered entries are never injected.
  - Later edits to `aegis.yaml` change nothing until a human approves again. Re-approval
    replaces the snapshot, and `aegis profile revoke` withdraws it.
- **Agent runs.**
  - An agent run (agent markers or `AEGIS_SESSION_TOKEN` present) must name `--profile`.
  - It runs only the pinned command. Any other argv is refused.
  - Each reference is authorized individually: session scope ∩ policy, operation
    `runtime.inject`, with project, environment and `secret` set. A deny rule on one
    reference therefore blocks the run and names the key.
  - Restore revokes every approved profile (ADR 0013).
- **Session scope.** When a scope restricts a dimension, a request without that attribute
  is denied. Environment patterns and values are compared after normalization (`dev` ≡
  `development`). The project dimension does not apply to `service.invoke`, because a
  service is not bound to a project.
- **Policy.**
  - Allow rules never match a missing attribute. Deny rules do match it.
  - `default: allow` covers only `inventory.read`, `secret.describe` and `access.request`.
- **Services.**
  - `services::validate` rejects a credential reference from another environment, unless
    that reference's environment is `any`.
  - The gateway now passes the credential reference as `secret` when it authorizes
    `service.invoke`, so per-reference rules apply to brokered calls too.

## Consequences

- Agents can no longer escalate by editing `aegis.yaml`. Humans keep the 1.0 behaviour:
  `aegis run` without an agent context still uses the manifest.
- The human guard and the agent markers are not a security boundary against a same-user
  process that deliberately strips them. That boundary is separate-user isolation
  (ADR 0014). This ADR fixes authority and scope; it does not replace isolation.
- Tests: `crates/aegis-core/tests/authz_matrix.rs` holds 13 positive and negative cases. The
  e2e flow (step 12) shows an unapproved run being refused, then approval, the snapshot run,
  a refused foreign command, and an unchanged result after a manifest edit.
