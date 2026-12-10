# AEGIS 2.0 specification

Status: draft for implementation · 2026-12-08 · Base: 1.2.0 (`5ff9820`)

AEGIS 2.0 turns the 1.x inventory, vault and broker into a complete secrets and configuration
manager for one owner and their agents. The 1.x core is kept. 2.0 adds only what the audit
below found missing. Agents still never receive a secret value through MCP, logs, errors or
the audit log.

## 1. Starting point (audit of 1.2.0)

| Area | 1.2.0 | 2.0 work |
|---|---|---|
| Vault | age PQ, one file per version, crash-safe rotation | typed values, files up to 1 MiB, history, rollback, delete |
| Owner values | `secret put`, `import dotenv`; no way to see a value | `secret reveal`, `secret copy` (clipboard marked concealed, cleared), `secret edit`, `import file` |
| Agents | 9 metadata/broker MCP tools; separate-user plane | unchanged contract; new tools are metadata-only |
| Studio | typed IPC over the local core; **cannot work in separate-user mode** (opens the caller's own `AEGIS_HOME`) | owner plane on the custodian (ADR 0019); reveal/copy behind presence |
| Search, projects, envs, shares, consumers | present | DEV/PROD shared-value notice; vault-to-vault duplicates |
| Discovery | dotenv, compose, MCP configs, TF, workflows, wrangler… | credential files (`*.pem`, `*.p8`, `*.p12`, SA JSON) as file kinds; MCP config import |
| Providers | read: dotenv, sops, ssm, secrets manager, openbao, github variables; write: none | destinations: write to SSM, Secrets Manager, GitHub Actions, Cloudflare Workers (ADR 0021) |
| Distribution | `aegis run` (env only), OpenBao leases | inject as file; controlled `.env` export; sync plan/apply |
| Identities | agent clients (`client add`) | machine identities for CI/apps with scoped, expiring tokens |
| Backup, devices | present | unchanged; covers new tables |

## 2. Principles

1. **One source of truth per credential.** Every `aegis://` ref has exactly one source: the
   vault, or one readable provider item (`link`). Everything else is a **destination**: a
   copy AEGIS writes and tracks by fingerprint. A destination can never be a source of the
   same ref, and two refs cannot write the same destination item.
2. **Native stores stay.** Production keeps reading AWS SSM and Secrets Manager, and Workers keep
   their secrets. AEGIS administers them and pushes to them. Production never calls a laptop.
3. **Nothing is faked.** A write-only item (GitHub Actions secret, Cloudflare Worker secret)
   is reported as `write_only`: AEGIS can push to it and verify the last push, never read it
   or import it. An import that did not read a value records no value.
4. **Values move only between authorized components.** The paths are: vault ↔ provider API,
   vault → child process, and vault → owner presence-verified client. Never MCP, logs,
   errors, audit, SQLite, transcripts.
5. **Notices, not automation.** Duplicates and DEV/PROD shared values are informational
   findings. AEGIS never splits, rotates or rewrites a credential on its own.
6. **Reversible.** Every mutation is versioned or journaled. Sync keeps the previous
   destination fingerprint, and `secret rollback` restores a version.

## 3. Features

### 3.1 Typed secrets (ADR 0020)

- `kind`: `generic`, `api_key`, `token`, `password`, `connection_string`,
  `service_account_json`, `certificate`, `private_key`, `file`.
- Format checks when a value is put. Each check reports the failing rule, never the value:
  - JSON parses for SA JSON;
  - PEM blocks for certificates and keys;
  - a URL with a scheme for connection strings.
- Values are bytes. Text kinds keep the 64 KiB cap; `file`, `certificate`, `private_key` and
  `service_account_json` may be up to 1 MiB. Multiline values come from `--from-file` or
  stdin as-is (no newline trimming for file kinds).
- `aegis run` injects text kinds as variables. A manifest entry with `as: file` writes the
  value to a 0600 file in a 0700 run directory, sets the variable to the path, and removes it
  when the child exits. The run stays as a supervisor, the same mechanism as leases.
- Binary values are never injected as variables; refusing replaces the 1.x empty-string bug.

### 3.2 Owner value operations (CLI)

All of them are human-only (`require_human`), audited and value-free in the audit log.
- `secret set <ref> [--kind] [--from-file|--stdin]` adds a version.
- `secret history <ref>` lists each version with its fingerprint, source and time.
- `secret rollback <ref> --to N` creates version N+1 with N's bytes.
- `secret delete <ref>` tombstones the ref and destroys its files after confirmation. It
  refuses while the ref has consumers or destinations, unless `--force`.
- `secret reveal <ref>` needs an interactive TTY on stdout. It prints the value once and
  audits `secret.reveal`.
- `secret copy <ref> [--clear-after 30]` writes to the clipboard with the concealed and
  transient pasteboard types on macOS (excluded from clipboard history). It clears the
  clipboard after the timeout only if the clipboard still holds the copied value, and
  audits `secret.copy`.
- `import file <path> --ref … --kind …` imports one credential file. It records the path and a
  digest as provenance.
- `import mcp <config>` imports literal values from MCP server `env`/`headers` blocks. It can
  also rewrite the config to `aegis run`, with `--rewrite` and a backup.

### 3.3 Owner plane and Studio in separate-user mode (ADR 0019)

The custodian gateway serves a second socket, `owner.sock`, alongside the agent plane.
- **Who may connect.** The owner UID only. Same-UID agents can connect too, so the UID is
  not the authenticator.
- **Presence.** The authenticator is a key that needs a human:
  - macOS: a Secure Enclave P-256 key created with `userPresence`. Every signature needs
    Touch ID or the login password. Its encrypted blob lives in the owner's home and is
    useless without the Secure Enclave and a human.
  - Linux: a passphrase verified by the custodian (Argon2id). On a host where the owner has
    passwordless sudo, the plane is labelled `presence: none (sudo)`, as `doctor` does today.
- **Enrollment.** `sudo aegis admin owner enroll --public-key <file>` runs as the custodian
  and registers the public key.
- **Session.** A challenge-response gives an owner session with a 10-minute TTL that cannot
  be renewed without a fresh signature. It allows metadata reads and non-widening writes.
- **Step-up.** Reveal, copy, approve, policy apply, share, sync apply and env export each
  need a fresh signature over a challenge that binds the operation and its arguments.
- **Studio.** `AEGIS_OWNER_SOCKET`, or auto-detection of the installed custodian, switches
  Studio from local mode to owner-plane mode. The same `Req` enum is forwarded, and the
  custodian runs the same `aegis_core::admin` functions (`via: studio`).
- **Residual risk, documented.** A same-UID agent can ask the human for Touch ID under a
  misleading reason. Mitigations:
  - one signature buys one operation;
  - the operation name and target are part of the signed challenge, and Studio shows them
    from the custodian's reply;
  - presence is rate-limited;
  - every step-up is audited and shown in Studio's live activity.
  
  Separate machines remain the strongest option.

### 3.4 Findings

- `shared_across_environments` (informational): one fingerprint seen in a production-tier
  location and a non-production location. The fingerprint can come from vault refs and
  scanned occurrences alike.
- `duplicate_vault_values` (informational): two or more vault refs with the same value.
- Both appear in `aegis security` and Studio Security, which are owner tools. MCP does not
  report them: even a boolean would tell an agent scoped to development that a production
  ref exists, which the 1.1 scope rule forbids. MCP `secrets_describe` gains only `type`.

### 3.5 Destinations and sync (ADR 0021)

- `aegis dest add <ref> --provider <p> --item <id>` declares a destination. The environment
  must match the ref's.
- `aegis sync plan [--ref|--provider]` is read-only. Per destination it reports
  `in_sync | drift | missing | unknown (write-only, last push X) | conflict`.
- `aegis sync apply` is human-only, with a step-up. It pushes values, records the pushed
  fingerprint and audits each item.
- Writers, each tested against local equivalents (moto, a GitHub mock, a Cloudflare mock):
  - SSM `PutParameter` (SecureString, overwrite with version check);
  - Secrets Manager `PutSecretValue`;
  - GitHub Actions secret (sealed box with the repository public key);
  - Cloudflare Worker secret (`PUT /workers/scripts/{s}/secrets`).
- No delete at a destination in 2.0.

### 3.6 Controlled `.env` generation

`aegis env export --project P --env E --out FILE` is human-only with a step-up. It:
- refuses production-tier environments unless `--allow-production`;
- refuses a path git would track;
- writes the file with mode 0600;
- registers the file as a generated artifact (fingerprint per key) so that `aegis env status`
  reports drift and `aegis env clean` removes it.

Agents cannot export.

### 3.7 Machine identities

`aegis identity add <name> --kind ci|app --scope …` creates a session for a machine (TTL up
to 90 days), stores only its hash, and writes the token to a 0600 file or prints it once to
a TTY. `identity rotate` and `identity remove` complete the set. Agents remain
`client add`. Identities use the existing policy (`principal_kind: ci|app`).

### 3.8 Unchanged and verified

Search, projects, shares, impact, backup/restore v2 and device transfer stay as they are.
Backup and restore cover the new tables (destinations, generated artifacts, owner keys and
identities without tokens), with tests.

## 4. Interfaces

- The CLI gains the commands above. MCP gains no tool. `secrets_describe` gains `type`.
- The schema migrates in place (migration test from a 1.2.0 database).
- Gateway protocol: the agent plane is unchanged; the owner plane is a new socket with its
  own request type. Additions only, so 2.0 is a major version because of the typed-value
  semantics and the refusal to inject binary values.

## 5. Certification (2.0 definition of done)

- Unit, integration, migration and abuse tests for each feature. No value in SQLite, audit,
  MCP output, errors (canary sweep extended to reveal, copy, sync, export and owner plane).
- Sync writers against local equivalents; real providers only with the owner's
  authorization.
- Owner plane:
  - Linux, real users: owner, agent and intruder;
  - macOS: the Secure Enclave signature with a human Touch ID, recorded as manual evidence.
- Studio:
  - Playwright on the lab;
  - native WebDriver in owner-plane mode on Linux.
- An independent review by a separate agent that did not write the code.
- `cargo fmt`, `clippy -D warnings`, `cargo deny`, gitleaks, fuzz smoke for the new parsers
  (PEM and SA JSON checks).

## 6. Adoption in a downstream product (after 2.0 is certified)

Tracked in that product's repository, not here. The coverage matrix classifies every credential
as `discovered | imported | linked | synced | pending` with its reason. Rules:
- production values move only provider → vault or vault → provider;
- each production credential needs the owner's per-secret authorization (D74 gates P1–P6);
- no source is deleted until its consumers are certified and the owner authorizes it.
