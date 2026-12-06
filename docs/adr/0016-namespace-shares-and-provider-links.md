# ADR 0016: namespace shares, provider links and OpenBao leases

Status: accepted (1.1.0)

## Context

An independent review of 1.1.0 found three gaps in how references reach values.

- **Any manifest could reach any secret.** A manifest is data from a working tree. A cloned
  repository, or an agent that edits files, can write `ref: aegis://bank/production/key`
  into a project's `aegis.yaml`. A human `aegis run` in that tree injected the value: refs
  were not tied to the project that declared them. The same consumer relationship (read
  from working trees) also widened what MCP showed about a ref.
- **Provider values were unreachable.** Adapters could read values (SOPS, OpenBao, AWS,
  GitHub variables), but nothing linked an `aegis://` ref to a provider item. The capability
  matrix listed a read that no command could use.
- **OpenBao dynamic credentials existed only as library calls.** No command obtained or
  revoked a lease.

## Decision

1. **Namespace shares.** A ref is usable by project `P` when its namespace is `P`, or when a
   human shared the namespace: `aegis secret share <namespace> --with <P>` (human-only,
   audited; `unshare`, `shares`). The rule is checked when a human runs `aegis run`, when a
   profile is approved, and again on every agent run of an approved profile, so withdrawing a
   share also withdraws approved snapshots. At a terminal `aegis run` asks once and records
   the share; without a terminal it refuses with the command to run. MCP counts a consuming
   project toward a ref's visibility only when the project owns or was shared the namespace.
2. **Provider links.** `aegis secret link <ref> --provider <name> --id <item>` (human-only)
   points a ref at a provider item. It refuses:
   - write-only items: GitHub Actions secrets and Cloudflare Worker secrets, with authorized
     alternatives (keep the source value in the AEGIS vault or a readable provider; treat the
     write-only provider as a deployment target);
   - items whose environment differs from the ref's (taken from the last sync, the item path,
     or a dotenv/SOPS file name);
   - refs that already hold a vault value.
   `providers add` no longer replaces an existing provider. A replaced endpoint or token
   variable would silently change what linked refs resolve to.
3. **OpenBao leases.** An id `lease:<engine path>#<field>` (OpenBao only) resolves to a
   credential issued for one run. Every field of a run shares one lease per path. `aegis run`
   then stays alive as a supervisor and does not `exec`:
   - it ignores terminal signals, which reach the child through the process group;
   - it forwards SIGTERM and SIGHUP to the child;
   - it revokes every lease when the child exits.
   Lease ids are stored in `leases`, never credentials. A run killed with SIGKILL leaves its
   leases outstanding until they expire. `aegis providers leases --revoke` revokes them.
   Leases are not available through the gateway or to separate-user agent runs. The gateway
   cannot know when the agent's process ends, so it could not revoke them.

## Consequences

- One `aegis secret share` per (namespace, project) pair that legitimately crosses
  namespaces, typically `shared`-style namespaces.
- A dry run never obtains a lease, because that would create a credential upstream.
- SOPS values are decrypted by the `sops` binary (standard mechanism, no AEGIS
  cryptography); plaintext travels through a pipe to `aegis` only.
