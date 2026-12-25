# Changelog

All notable changes to AEGIS are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html):

- the CLI's command names, flags, `--json` output fields and exit codes;
- the `aegis.yaml`, policy and service manifest formats (schema `version: 1`);
- the MCP tool names and input schemas;
- the gateway socket protocol

are the public interface. A breaking change to any of them requires a new major version.

## [Unreleased]

### Added

- **Development access for agents** (ADR 0024). `aegis owner allow` (or "Allow agents…" in
  Studio) lets agents run any command with a project's development values, in every worktree:
  `aegis run -- <command>`. Never production, nor a value that is also production's, nor the
  credential of a brokered service. `aegis owner disallow` withdraws it, `aegis owner allowed`
  lists it.
- **Every project at once**: `aegis owner setup <folder>`, or "Set up projects…" in Studio, writes
  the missing `aegis.yaml` files, stores the development values that local `.env` files hold and
  allows every project, with one confirmation. `--dry-run` shows the plan and `--skip` leaves a
  project out. `aegis owner allow --all` and `aegis owner disallow --all` do only the grant.
- **`aegis project init` and `aegis project check`**: create a project's first `aegis.yaml`
  from the credentials its files name, and fail when one is not declared. No vault needed.
- **Secrets an agent prepares**: `secrets_request_access` accepts `secret.write` (a name and a
  reason, never a value), and `aegis owner fill` asks for every missing value, or takes them from
  a local file (`--from .env`), and stores them with one confirmation. Studio offers "Store value…" on such a request.
- `aegis owner requests|approve|deny`, over the owner plane or on your own vault.
- `aegis session renew`, and `aegis run --token-file`.
- An `aegis-secrets` skill: how agents use all of this.

### Changed

- AEGIS Studio is built on PRISM UI 0.5.0.
- A reference with `required: false` and no value yet no longer stops `aegis run`; `validate`
  reports it as a warning.
- **Client sessions last 7 days by default** (12 hours before). `aegis client add|renew|remove`
  use Touch ID in separate-user mode when you have a presence key, not sudo. Renewing keeps
  the session's id and approvals and changes its token.
- **The MCP server reads its token file on every call**: a renewed session works without
  restarting the agent. A missing file no longer stops the server from starting.
- An agent's `aegis run` finds its session and the machine's gateway by itself.
- A request no approval could satisfy is refused when it is made, with what to do instead.
- `aegis bind` works without a vault of your own. Studio, in owner mode, writes `aegis.yaml` as
  you: the custodian could not.
- In separate-user mode, commands that found no vault point to `aegis owner` and
  `aegis admin`, not to `aegis init`, which now refuses unless you name a directory
  (`--home`). `aegis doctor` examines the gateway there.
- Registry schema 5 (`self rollback` to 2.3.0 or earlier needs a backup made before).

### Fixed

- **`aegis isolation refresh` on macOS 27**: moving a service installed before 2.3.0 to the
  root-owned copy left the old program as an extra argument, and the gateway did not start
  (exit 2). A service already left like that is repaired by running it again.

### Security
- `p521` 0.14.0 → 0.14.1 (RUSTSEC-2026-0662; 0.14.0 was yanked). AEGIS was not exposed: `age` pulls the crate in
  through `hpke`, and the affected ECDSA signer (`ecdsa`) was never in the build. No key needs rotation.

## [2.3.0] - 2026-12-10

### Added

- **`aegis self check|update|rollback`**, the binary's life cycle (ADR 0023,
  docs/install.md). `self check` reports the latest release, how this copy is installed
  (`homebrew`, `cargo`, `standalone`, `system`, `unknown`) and the command that updates it
  (`--json`: schema `aegis.self-check.v1`; cached for an hour; exit 2 when offline).
  `self update` hands Homebrew and cargo their own command (run with `--yes`); a standalone
  install (`~/.local/lib/aegis/<version>/` linked from `~/.local/bin`) is downloaded,
  checked against `SHA256SUMS`, attestation-verified when `gh` is signed in, smoke-tested
  and swapped atomically, keeping the previous version for `self rollback`. Both refuse
  (exit 3) while an `aegis run` is active or the home is locked, and refuse a version whose
  registry schema is older than this machine's. They never touch `AEGIS_HOME`, never use
  sudo, and are human-only.
- **`aegis isolation refresh`**: after an upgrade, copies the new binary to the gateway
  service's root-owned path and restarts the service (idempotent).
- **`aegis doctor` installation section** (`install.*`): CLI version and registry schema,
  install method and path, the gateway service's binary and whether its version agrees
  (with the exact refresh command), the presence helper and its version, AEGIS Studio's
  version. No network.
- `aegis --json version` reports `registry_schema`; `aegis-presence --version`.
- An `aegis-maintain` skill (`skills/`), also packaged for FORJEN (`forjen-pack/`): how
  agents install, check, update, roll back and diagnose AEGIS with these commands.
- Release: a disabled Developer ID signing and notarization hook for Studio
  (`scripts/notarize-studio.sh`), active only if `APPLE_*` secrets ever exist. The release
  job now also checks the presence helper's version and the Studio zip's name.

### Changed

- **Separate-user mode runs a root-owned copy of aegis** in `/usr/local/libexec/aegis`
  (with `aegis-presence`), installed by `aegis isolation setup|refresh`, instead of the
  installed file in place. Its bytes come from the running binary only when its whole path
  is root-owned; otherwise from the release of the same version, downloaded and checked
  against `SHA256SUMS` as root, with none of the caller's environment (fixed system PATH,
  root's HOME, `curl -q`, `gh` only from a root-owned path). A user-owned file is never
  copied; offline without a root-owned binary, setup refuses. Homebrew and standalone installs, owned by the user and replaced
  by upgrades, now work with isolation. Services set up before 2.3.0 keep running
  `/usr/local/bin/aegis` until `refresh` moves them. `aegis admin`, `aegis client` and
  `aegis owner init` run that copy as the custodian, and client registrations name the
  bin link (`/opt/homebrew/bin/aegis`, `~/.local/bin/aegis`) instead of a versioned path
  an upgrade removes.
- The presence helper is also looked for in `/usr/local/libexec/aegis` and
  `/opt/homebrew/bin`, so AEGIS Studio finds it without bundling a copy; a helper not next
  to the running binary is used only when its whole path is root-owned.
- Install docs and README: Homebrew (`brew install luisfarfan/tools/aegis`,
  `brew install --cask luisfarfan/tools/aegis-studio`), the standalone layout, isolation
  with Homebrew, and an uninstall that says what is kept (the vault, keys, owner key) and
  how to remove the gateway service.
- Fixtures, lab data and the Studio search hint use neutral names (`acme`).

### Fixed

- A scan replaces manifest bindings, edges and the search index in one transaction, and
  `projects <name>` reads them from one snapshot. Before, another process reading during a
  scan (an orchestrator in a second worktree) could see a project with none or only some of
  its bindings, and a scan failing midway left them that way. This was the intermittent
  REIN lab failure `[b] 3. requires ['DOCS_API_KEY']`.

## [2.2.0] - 2026-12-09

### Changed

- **AEGIS Studio is a native app** (ADR 0022), written in Rust on GPUI Kit and PRISM UI.
  It has no WebView, no JavaScript and no Node. It covers the same 37 operations as 2.1.0
  through the same core requests, and the security behaviour is unchanged:
  - values stay sealed;
  - Show reveals a value for 30 s, audited, and hides it on Escape and when the window loses
    focus;
  - Copy goes to the clipboard concealed and is cleared after a set time;
  - profiles never run in Studio.
- New in this app:
  - a command palette (⌘K);
  - four visual languages, Light/Dark/System modes, density and a performance policy, all
    persisted;
  - a GPU dependency graph with zoom, pan, node drag and keyboard focus;
  - an audit filter by action;
  - a "Machines & devices" page with the CLI commands for identities, devices and env export;
  - a configurable clipboard clear time.
- Fixed: applying a policy file now works in owner mode (Studio sends the file's content).
  Long lists of consumers and copies are capped and point to the graph.
- Removed: the Tauri/React app, its Node toolchain, Playwright and WebDriver suites and their
  CI jobs. Parity is checked by `studio/crates/aegis-studio/tests/parity.rs` and the native
  tests; the 2.1.0 app for the before/after benchmark is built from the `v2.1.0` tag.
- Releases now attach `AEGIS Studio.app` to the macOS archive, ad hoc signed and not
  notarized; until 2.1.0, Studio was built from source only. `THIRD_PARTY_NOTICES.md` now
  lists the Studio crates instead of npm packages.

## [2.1.0] - 2026-12-08

### Added

- `aegis owner run --profile P`: in separate-user mode the owner runs an approved profile's
  pinned command with its values, after a Touch ID prompt that names the profile. The
  custodian returns the values only for an approved, unrevoked snapshot, and the command
  runs in the directory of the manifest it was approved from. Audited as `runtime.inject`
  with `via: owner-plane`. Studio refuses the request: the values never reach the webview.
  Before this, a person had no way to run a profile with its values once the vault moved to
  the custodian.

## [2.0.0] - 2026-12-08

### Added

- Typed values (ADR 0020): `generic`, `api_key`, `token`, `password`, `connection_string`,
  `service_account_json`, `certificate`, `private_key`, `file`, each with a format check
  that never quotes the value. Values of file-like types may be up to 1 MiB.
- `as: file` in `aegis.yaml`. `aegis run` writes the value to a 0600 file in a 0700
  directory, passes its path, and removes it when the process exits. Agent profiles refuse
  it.
- `aegis secret history|rollback|delete`, and `secret put --type --from-file`.
- `aegis secret reveal`, TTY only.
- `aegis secret copy`, which conceals the value from clipboard history and clears it after
  30 s if it is still there.
- Security notices (informational, never blocking):
  - values shared between production and another environment;
  - references holding the same value.
- The owner plane (ADR 0019). A second gateway socket for the owner. Secure Enclave presence
  keys sign Touch ID challenges. Owner sessions last 10 minutes. Value reads, value changes
  and access widening each need a step-up signature bound to that request.
  - `aegis owner init|register|keys|revoke|status|reveal|copy|put`.
  - The `aegis-presence` helper on macOS.
  - `aegis isolation setup --owner-user`.
- Destinations and sync (ADR 0021):
  - `aegis dest add|list|remove` declares where a ref's value is deployed: SSM, Secrets
    Manager, GitHub repository or environment secrets (sealed box), Cloudflare Worker
    secrets.
  - `aegis sync plan` reports `in_sync`, `drift`, `missing`, `unknown` (write-only) or
    `conflict` from keyed fingerprints.
  - `aegis sync apply` pushes values from their one source. Values changed upstream are
    replaced only with `--overwrite-conflicts`. Nothing is deleted at a destination.
  - Studio adds a Destinations section to each secret.
- `aegis env export|status|clean`: controlled `.env` files for tools that only read a
  file.
  - Human-only. Production environments are refused without `--allow-production`, and so
    is any path git would track.
  - Mode 0600, written without following symlinks. A file AEGIS did not write is never
    overwritten.
  - Registered with a keyed fingerprint and the source ref per key. `status` reports
    `current`, `drift`, `edited` or `missing`; `clean` overwrites and removes the file.
- `aegis identity add|rotate|remove|list`: machine identities for CI pipelines and
  applications.
  - They are sessions of kind `ci` or `app`, live up to 90 days, and are authorized by the
    same policy as agents (`principal_kind`).
  - The token goes to a 0600 file, or to a terminal once.
  - `rotate` revokes the old token at once.
- `aegis import mcp`: credentials from MCP client configurations (JSON, JSONC, TOML).
  Interpolated and empty fields are reported, never imported.
- `aegis import file`: credential files byte for byte, typed from their content. Originals
  are never modified.
- Discovery reports credential files (`credential_file`: private keys, service account
  JSON, keystores) by type, never their content.
- Studio:
  - works in separate-user mode through the owner plane;
  - new secret, new value, show, copy (clipboard only), restore a version, delete;
  - a type column.

### Changed

- Registry schema v4: `secret_type`, `destinations`, `generated_files`, `owner_keys`,
  `owner_challenges`, `owner_sessions`. Existing registries migrate on open.
- A restore also revokes owner presence keys and owner sessions.
- The MCP `describe` tool adds `type`. It does not expose DEV/PROD notices, because they
  would reveal to a development-scoped agent that a production value exists.


### Security

These changes come from the independent review of 2.0 before release.

- Owner presence: the Touch ID prompt is part of the signed message (`AEGIS-OWNER-V2`).
  The helper builds the prompt from the message alone, so a caller can no longer show one
  action and have another signed.
- `env export` and `env clean` touch only files that still hold what AEGIS wrote.
  - Edited or replaced files are refused; `clean --force` removes them anyway.
  - Hard-linked files and symbolic links are never touched.
  - Restore forgets generated files.
- One source of truth in both directions: `secret link` refuses an item that is already a
  destination.
- GitHub secret names are canonicalized to upper case. Write-only items changed at the
  provider after a push are conflicts.
- SSM path authorization compares by path segment.
- Machine identities:
  - the token is delivered before anything is final, and a failed delivery keeps the
    old token working;
  - an identity needs a scope, or the explicit `--unscoped`.
- Studio refuses `secret_value` with `purpose: copy` over the webview IPC.
- MCP import refuses fields that map to the same ref.

## [1.2.0] - 2026-12-07

### Added

- `aegis isolation setup|remove`: separate-user mode from the binary itself. It runs the
  setup script the release already ships; without `--apply` it prints the plan.
- `aegis admin <command>`: run a command as the custodian without spelling
  `sudo -u … env AEGIS_HOME=… aegis`.
- `aegis client add|renew|remove`: one live session per agent client, its token in a 0600
  file that is never printed, and the MCP server registered in Claude Code and Codex.

## [1.1.1] - 2026-12-07

### Fixed

- `isolation/setup-macos.sh --apply` failed when writing the LaunchDaemon (`install` cannot
  read `/dev/stdin` on macOS), leaving the custodian user without a gateway. Running the
  1.1.1 script again completes the setup. Found on the first real macOS install; 1.1.0 had
  only been applied on Linux.

## [1.1.0] - 2026-12-07

Security hardening, reliability and product completion. It was reviewed by independent agents
and certified on the synthetic lab. **It has not been audited by an outside professional**;
see docs/certification.md. Every finding, with its regression test, is in
docs/audit/1.1.0-findings.md.

### Security
- **Key rotation is crash-safe and resumable** (ADR 0011). It is journaled with identity slots
  in the configured backend, and retired identities are no longer written in plaintext. A
  running gateway follows a rotation, and a stale vault handle cannot write for a retired
  identity.
- **Backup format `aegis-backup/2`** (ADR 0013):
  - recovery recipients restore everything on their own;
  - every entry is hashed in the manifest, and hostile archives are refused;
  - restore is staged, then renamed into place;
  - restore never brings back sessions, approvals, run profiles or devices;
  - backups are refused during an unfinished rotation.
- **Authorization:**
  - agents run only human-approved, pinned run profiles (ADR 0012);
  - a missing attribute never widens a restricted scope;
  - `default: allow` covers metadata reads only;
  - services cannot use another environment's credential;
  - every reference is checked individually.
- **Separate-user isolation** (ADR 0014):
  - an agent plane on the gateway socket, with `aegis mcp --connect`, `aegis run --connect`,
    `gateway serve --allow-user` and policy `require_isolation`;
  - the keychain backend is no longer reported as agent isolation.
- **Gateway** (ADR 0015):
  - approvals are per operation, expire, and are bound to the service manifest;
  - policy `service_operations` and `methods` tell reads from writes;
  - the request is validated before the credential is read;
  - the whole request is re-authorized after the call;
  - `Basic`, JSON-escaped, HTML-entity, compressed and partial reflections are scrubbed or the
    response is withheld;
  - special IPv6 ranges count as private.
- **MCP:**
  - no tool reveals out-of-scope projects, references or services, whether by listing,
    counting, error type or path;
  - manifests are opened without following symlinks;
  - parse errors never quote their input;
  - the output guard scans payloads of any length.
- **Audit:** concurrent writers no longer fork the hash chain (`BEGIN IMMEDIATE`). On 1.0,
  `lab/bench.py` reproduces a chain that does not verify after 16 concurrent gateway
  clients.
- **CLI:**
  - agents cannot add, replace or link providers, or bind other namespaces without a human
    share (ADR 0016);
  - more agent markers are detected, and the refusal message is generic.

### Added
- **Device transfer** (`aegis device`, ADR 0018). Explicit, encrypted, signed packages of
  granted references between a developer's own machines, with:
  - replay protection and conflict planning (`--prefer local|incoming`, `--dry-run`);
  - revocation that lists what the device already knows.

  There is no automatic sync and no shared private keys.
- **AEGIS Studio operations** (ADR 0017):
  - a single typed IPC command over the shared `aegis_core::admin` layer, with `via: studio`
    in the audit;
  - onboarding, a command bar and global search;
  - discovery triage, encrypted import, project binding and validation, namespace shares;
  - run-profile review, providers, agent sessions and access requests;
  - policy, backup and health.
- **Providers:**
  - links from provider values to references;
  - OpenBao dynamic credentials with leases (revoked on exit, `providers leases --revoke`
    after a crash);
  - certification against real SOPS/age, an OpenBao dev server with PostgreSQL, and moto.
- **REIN contract** (docs/rein-contract.md). The ten-step orchestrator flow, certified by a
  synthetic orchestrator running three concurrent worktrees (`lab/rein/run.sh`).
- **Certification:**
  - `lab/isolation/run.sh` with real Linux users;
  - `lab/devices.sh`;
  - `lab/providers/run.sh`;
  - the fuzz target `redact_forms`;
  - native Studio WebDriver certification on Linux;
  - gateway concurrency, audit growth and Studio startup in `lab/bench.py`.

### Performance
- The gateway reuses registry connections instead of opening the registry up to three times
  per call. Every call still reads the current sessions, approvals and policy. At 16
  concurrent clients on loopback it handles 4,078 calls/s, against 1,019 for 1.0.0. The
  sequential overhead per call drops from 1.36 ms to 1.15 ms. See docs/benchmarks.md.

### Fixed
- A project-scoped session could not request access to a service. Found by the REIN
  certification.
- The CLI panicked on a closed stdout (`aegis … | head`).
- A secret overlapping the redaction marker could survive scrubbing.

### Changed
- Registry schema 3, migrated automatically from 1 and 2: devices and transfer records.
  Migration never touches values.
- CI pins actions to SHAs and runs:
  - gitleaks over the full history;
  - fuzz smoke tests;
  - the Linux isolation, provider, device, REIN and Studio jobs.

### Distribution

- **Published releases.** A version tag runs `.github/workflows/release.yml`, which publishes
  archives for macOS arm64, Linux x86_64 and Linux aarch64 with `SHA256SUMS` and a build
  provenance attestation. The archives are deterministic, and the Linux ones can be rebuilt
  with `scripts/build-linux.sh package` (container pinned by digest). See docs/install.md.
- The archive includes the separate-user setup scripts (`isolation/`). They are now safe to
  run again, accept several `--agent-user`, and have `--remove [--purge]`.
- `serde_json` 1.0.157, for RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (published 2026-12-07):
  a deeply nested untrusted JSON value could overflow the stack.
- `session create --app` is removed: it was listed in the help and could never succeed.
- Documentation corrected against the code: README walkthrough, MCP tool names, policy
  evaluation order, isolation paths on Linux, manifest issue codes, service sensitivity.

## [1.0.0] - 2026-12-05

First release. Built and certified on a synthetic lab; **not independently audited** (see
docs/certification.md).

### Added
- **Discovery engine.** Incremental scans of authorized roots: 13 file kinds, git repositories
  and worktrees, symlink-safe walking, size limits, excluded sensitive directories, keyed
  value fingerprints, findings, optional gitleaks integration.
- **Secret registry.** SQLite + FTS5 for inventory, graph, providers, sessions, policies and
  audit. No values stored.
- **Vault.** age (post-quantum hybrid) encrypted, versioned and atomic. Identity in the macOS
  Keychain or a 0600 file. Key rotation and retirement, passphrase-wrapped identity export.
- **Provider adapters.** dotenv, SOPS (metadata), AWS SSM Parameter Store, AWS Secrets
  Manager, GitHub Actions, Cloudflare Workers and OpenBao (KV v2), with a capability matrix.
  Remote adapters are read-only.
- **Configuration resolver.** `aegis.yaml` v1 with `aegis://` references, per-environment
  overrides, imports and exports, aliases, types and profiles. Strict precedence, no
  cross-environment fallback, detection of ambiguity and cycles.
- **Dependency graph.** Impact, duplicates, conflicts, collisions and export.
- **Policy engine.** Deny by default; deny overrides allow; approvals, TTL caps, policy test
  suites and tamper detection.
- **Runtime injector.** `aegis run`: no shell, cleared environment, pinned profiles, guard for
  agent environments.
- **Agent gateway.** Unix-socket credential broker with operation allowlists, anti-SSRF and
  anti-rebinding resolver, no redirects, response scrubbing, rate and concurrency limits,
  audit.
- **MCP server.** Nine metadata-only or brokered tools. MCP 2026-07-28 stateless plus
  2025-11-25/06-18/03-26 legacy handshakes. Output guard.
- **Sessions and access requests.** Hashed tokens, scope, expiry, revocation, human approval.
- **Audit.** Hash-chained, append-only, `aegis audit verify`.
- **Backup and restore.** Encrypted backups without the identity; restore into an empty home.
- **CLI.** `--json` on every command, typed exit codes, shell completions.
- **AEGIS Studio.** Tauri 2 desktop app: overview, search, projects, secrets, dependency graph,
  providers, sessions (revoke/deny), security audit, settings.
- **Certification lab.** Synthetic projects, loopback mocks, a 20-step e2e flow, canary sweep,
  benchmarks, fuzz targets.
