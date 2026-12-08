# ADR 0021: destinations and sync

Status: accepted (2.0)

## Context

Up to 1.2, AEGIS read from providers: it listed metadata and resolved linked refs at run
time. Deployment stores were filled by hand, and nothing recorded what they held:
- SSM and Secrets Manager for services;
- GitHub Actions secrets for CI;
- Cloudflare Worker secrets for the edge.

A value rotated in one place went stale in the others, and the owner had no way to tell
which copies were current.

Two of those stores are write-only. GitHub and Cloudflare never return a secret's value, so
AEGIS cannot verify what they hold. It also cannot import a value from them, and it must not
pretend otherwise.

## Decision

- **A destination is a declared copy.** `aegis dest add <ref> --provider P --item I` records
  that the value of `<ref>` is deployed to item `I` of `P` (the `destinations` table).
  Nothing is pushed until `aegis sync apply`.
- **One source of truth per ref.** The source is the vault, or the one provider item the ref
  is linked to.
  - A destination is never that source: the item a ref reads from cannot also be pushed to.
  - An item is the destination of at most one ref (`UNIQUE(provider, item)`).
  - Dynamic credentials (OpenBao leases) are issued per run and cannot be synced.
- **Environments stay apart.** When the item's id names an environment (SSM paths, GitHub
  `environments/ENV/...`), it must match the ref's. A production value cannot be declared
  for a development item, and the reverse is also refused.
- **Writers:**
  - SSM `PutParameter`: `SecureString`, overwrite. The new parameter version is recorded.
  - Secrets Manager `PutSecretValue`, or `CreateSecret` when the secret does not exist.
    Binary values go to `SecretBinary`.
  - GitHub repository and environment secrets. The value is encrypted with a libsodium
    sealed box (`crypto_box`) to the repository or environment public key. AEGIS does not
    manage organization secrets, because their visibility lists are outside its model.
  - Cloudflare Worker secrets (`secret_text`).
  - Text-only destinations refuse binary values with a clear error.
- **`sync plan` is read-only.** For each destination, it compares keyed fingerprints of the
  source value and of the destination's value. Fingerprints are HMAC with the vault's
  fingerprint key; no value is stored.

  | State | Meaning |
  | --- | --- |
  | `in_sync` | the destination holds the source's current value |
  | `drift` | the destination holds what AEGIS pushed last, and the source has changed since |
  | `missing` | the item does not exist yet |
  | `unknown` | write-only provider: AEGIS pushed the current value, but the provider cannot confirm it |
  | `conflict` | the destination holds a value AEGIS did not push: it was edited upstream, or it was there before AEGIS |
  | `error` | the state could not be read; the message never quotes a value |

  For write-only providers, `drift` and `conflict` come from what AEGIS last pushed and
  from whether the item exists. `in_sync` is never claimed for them.
- **`sync apply` is human-only**, and needs confirmation: `--yes` in the CLI, a step-up
  signature on the owner plane. It does the following:
  - pushes destinations in `drift` or `missing`;
  - pushes `conflict` destinations only with `--overwrite-conflicts`;
  - re-reads each destination's state just before writing;
  - records the pushed fingerprint, the version (SSM) and the time;
  - audits each item as `destination.push`, with its outcome.

  Values go from the source to the destination inside the AEGIS process, never through
  logs, the audit log, MCP or the agent's context.
- **Nothing is deleted.**
  - `aegis dest remove` stops tracking an item and leaves its value where it is.
  - Deleting at a destination is not in 2.0.
  - Deleting a ref removes its destinations' tracking (`ON DELETE CASCADE`), and
    `aegis secret delete` names how many there were.
- **Agents.** Neither MCP nor the agent gateway can reach destinations or sync.

## Consequences

- A rotation becomes three steps: put the new value, `aegis sync plan`, then
  `aegis sync apply`. Every copy AEGIS knows about is then current, or flagged.
- A store that someone edits by hand shows up as `conflict` instead of being silently
  reverted.
- Write-only stores stay honest: AEGIS reports what it pushed and when, never that the
  store holds the value.
- The provider credentials used for writing come from the environment of the human who runs
  `sync apply`, or of the custodian in separate-user mode. In separate-user mode those
  credentials are therefore the custodian's.
