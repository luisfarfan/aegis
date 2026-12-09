# Architecture

AEGIS is a **modular monolith in Rust** (ADR 0001). It has one core library and three thin
front-ends, plus a desktop app that links the same core. Everything runs locally as the
invoking user. There is no daemon running as root and no cloud service.

```text
crates/
  aegis-core      library: discovery, registry, vault, providers, manifest resolver, graph,
                  policy, sessions, runtime injector, services, audit, backup, redaction
  aegis-gateway   credential broker (tokio): unix-socket server + client
  aegis-mcp       MCP server over stdio (no async runtime; one request per line)
  aegis-cli       `aegis` binary (clap); every command has --json
studio/
  crates/aegis-studio-core/   UI-free backend: typed requests, owner plane, values
  crates/aegis-studio/        native window (GPUI Kit + PRISM UI)
lab/              synthetic certification lab, mocks, e2e and benchmarks
fuzz/             cargo-fuzz targets for every parser
```

## Data on disk (`AEGIS_HOME`, 0700)

| Path | Content | Protection |
|---|---|---|
| `registry.db` (+ WAL) | SQLite: inventory, graph, FTS5 index, providers, secrets metadata, services, policies, sessions (token SHA-256 only), access requests, audit | 0600. **No secret values**, checked by `canary_not_in_sqlite` and the e2e canary sweep |
| `vault/<id>/<n>.age` | one age file per secret version | age, hybrid post-quantum recipient (`age::pq`); 0600; atomic temp+fsync+rename under a lock |
| `keys/identity.txt` or the OS keychain | vault identity (`AGE-SECRET-KEY-PQ-…`) | 0600 file, or the macOS Keychain (`--backend keychain`); `keys/backend` records which |
| `keys/recipient.txt` | public recipient | public |
| `keys/retired/` | identities kept after `aegis key rotate` until `aegis key retire` | 0600 |
| `vault/_system/fingerprint.age` | HMAC key for value fingerprints (dedup) | age-encrypted; only available when the vault is unlocked |
| `keys/scan.key` | HMAC key for whole-file change-detection digests | 0600, **not** encrypted (scans must work without unlocking the vault); see THREAT_MODEL T38 |
| `run/gateway.sock` | gateway socket | 0600; peer UID checked on every connection |

## Core modules and how data flows

```text
roots ──► discovery::scan ──► files, occurrences, findings ──► graph::rebuild_edges ──► FTS5
                │                       ▲
                │ (values only exist    │ keyed HMAC fingerprint (dedup without storing values)
                │  in memory while      │
                ▼  being classified)    │
          vault (age) ◄── import / secret put        providers::sync ──► remote metadata only
                │
aegis.yaml ─► manifest::resolve ─► runtime::plan ─► execvp(child, cleared env + resolved vars)
                                 └► gateway (brokered entries) ─► upstream (credential attached)
```

- **Discovery** (`discovery/`) walks only registered roots. It never follows symlinks: walker
  `follow_links(false)`, plus `O_NOFOLLOW` on open. It skips excluded directories (`.git`,
  `node_modules`, `.ssh`, `.aws`, keychains, …) and enforces a 1 MiB size limit on the open fd.
  Incremental scans skip unchanged files by size, mtime and inode. Parsers are pure functions
  (`parsers::analyze`); none executes config, sources shells or runs tools. Values are
  classified and HMAC-fingerprinted in memory (`Item` zeroizes on drop). Only names, positions,
  value kind, length class and keyed fingerprints are stored. Git repositories and worktrees are
  read from `.git` metadata files directly, without spawning git.
- **Registry** (`registry/`) holds the SQLite schema and migrations, plus the FTS5 index over
  names, refs, projects, providers and services. FTS queries are sanitized before MATCH.
- **Vault** (`vault.rs`) stores append-only versions, re-encrypts on rotation, and holds retired
  identities until explicitly retired.
- **Providers** (`providers/`) share one trait-like dispatch with an honest capability matrix
  (`aegis providers caps`). Remote adapters list metadata only. They read a value only on an
  authorized path (the gateway, `aegis run`). Connectors never write, rotate or delete remotely
  in v1.
- **Manifest resolver** (`manifest.rs`) parses `aegis.yaml` (strict, unknown fields rejected),
  resolves imports and exports across projects and aliases, and type-checks values. It detects
  cycles, broken and ambiguous refs, and refuses cross-environment fallback.
- **Graph** (`graph.rs`) stores edges project→variable→secret→provider/service and answers
  impact, duplicate, conflict and collision queries.
- **Policy** (`policy.rs`) is deny by default; deny overrides allow. It supports approvals and
  TTL caps, and agents can never get `secret.read` or wildcard grants. A policy takes effect only
  after `apply`; the active policy's hash is pinned in `meta` and verified on load.
- **Sessions** (`session.rs`) issue 256-bit tokens (`aegis_st_…`) and store only their SHA-256.
  Sessions are scoped by projects, environments and services, expire, and can be revoked.
  `authorize()` combines session scope with policy.
- **Runtime** (`runtime.rs`) runs `aegis run` with `std::process::Command` (argv straight to exec, no shell). The child gets only the
  allowlisted parent variables plus resolved `value`/`runtime` entries. Brokered entries are
  never injected. `RLIMIT_CORE=0` is set. Inside an agent environment, `aegis run` needs a
  session allowed for `runtime.inject`, and a profile that pins the exact command.
- **Services** (`services.rs`) validate service manifests: https only, a fixed base URL, an
  operation allowlist with path templates, parameter regexes, query/header allowlists,
  forbidden headers and limits.
- **Audit** (`audit.rs`) is append-only. Each entry stores `prev_hash` and `hash` over a
  canonical JSON form. Details come from whitelisted fields, never values. `aegis audit verify`
  recomputes the chain.
- **Redaction** (`redact.rs`) scrubs raw, base64, base64url, URL-encoded and hex forms of every
  secret that went into a response. It also strips userinfo from URLs.

## Agent gateway (`aegis-gateway`, ADR 0005)

The gateway is a foreground process started by a human (`aegis gateway serve`). It unlocks the
vault once and serves a unix socket, taking **one NDJSON request per connection**
(`{session_token, service, operation, path_params, query, headers, body}`).

For each request it:

1. checks the peer UID, applies a 10 s read timeout and caps the request line;
2. authenticates the session (hash lookup, expiry, revocation) and authorizes `service.invoke`
   under session scope and policy;
3. refuses `sensitivity: high` services when isolation is weak, unless the human started the
   gateway with `--allow-weak-isolation`;
4. applies a per-session token bucket and a per-service concurrency semaphore;
5. builds the URL from the applied manifest only. Path parameters must match
   `^[A-Za-z0-9._~-]{1,128}$` plus any operation regex. Query parameters and headers must be on
   the operation's allowlist. CR/LF/NUL is rejected, and forbidden headers (`Host`,
   `Authorization`, `Cookie`, hop-by-hop, `Content-Length`, `Transfer-Encoding`, …) are always
   refused;
6. attaches the credential (bearer, header, basic or query), read from the vault or an
   authorized provider read;
7. sends through `reqwest` with redirects disabled. A guarded DNS resolver rejects private,
   loopback, link-local, CGNAT, multicast and unspecified addresses unless the manifest sets
   `allow_private_network` (test-only). IP-literal hosts get the same check;
8. streams the response up to `max_response_bytes`, keeps only allowlisted response headers,
   and scrubs every encoding of the credential from headers and body;
9. writes an audit entry without bodies, then zeroizes the credential buffer.

## MCP server (`aegis-mcp`, ADR 0004)

`aegis mcp` is a hand-written JSON-RPC server over stdio.

- **Protocols:** MCP 2026-07-28 stateless requests (`server/discover`, per-request `_meta`
  protocol version, `resultType`, tool-list caching hints, error -32022 for unsupported
  versions). It also handles legacy `initialize` for 2025-11-25, 2025-06-18 and 2025-03-26.
- **Identity:** the session token in `AEGIS_SESSION_TOKEN` (or `--token-file`). The process
  **never unlocks the vault**.
- **Tools:** nine, all metadata-only or brokered. There is no `get_secret` and no command
  execution. Inputs use strict JSON Schemas (`additionalProperties: false`, plus serde
  `deny_unknown_fields`).
- **Output guard:** every tool output passes through `guard_output`. Output matching a
  credential detector is withheld, and output is capped at 256 KiB.
- **Invocation:** `services_invoke` is forwarded to the gateway socket. Every call is audited
  as `mcp.<tool>`.

## CLI (`aegis-cli`)

The CLI is a thin layer over aegis-core.

- **Exit codes** are typed: 2 invalid input, 3 not found, 4 conflict, 5 denied, 6 not
  initialized, 7 locked, 8 crypto, 9 I/O, 10 provider, 11 unsupported, 70 internal; validation
  failures exit 1.
- **Agent guard:** commands that grant or reveal access (`session create`, `secret put`,
  `import`, `access approve`, `policy apply`, `service apply/remove`, `key *`, `backup`,
  `restore`, `gateway serve`) refuse to run when an agent marker is present in the environment
  (`human_guard`). This is a speed bump against careless agents, not a boundary.
- **Error reporting:** the error reporter withholds any message that matches a credential
  pattern.

## Studio (`studio/`, ADR 0022)

A native Rust app on GPUI Kit and PRISM UI: no webview, JavaScript or Node.

- **`aegis-studio-core`** (no UI): the `Backend` trait, its typed request enum
  `aegis_core::owner_api::Req` and the two planes. Local mode dispatches in process on the
  user's own vault, audited "via studio". Separate-user mode talks to the custodian's owner
  plane (ADR 0019): a Touch ID signature opens a 10-minute session, and each value read, value
  change or access widening needs one more signature bound to that request, audited "via
  owner-plane". `send` refuses value and profile-run requests; only the `values` module may
  ask for a value, and Studio never runs a profile.
- **`aegis-studio`** (the window): views, sheets and the dependency graph. Values are sealed
  everywhere by default. The owner can store (typed or from a file), restore a version,
  delete, copy and show. Copy goes from the core to the clipboard, concealed from history and
  cleared after 1–300 s; it never reaches a view. Show is the one place a value is painted:
  for 30 s, and hidden on Escape, Hide, navigation or when the window loses focus.
- **Testing:** a contract test runs every value path against a throwaway vault with a canary,
  a headless walk renders every route in every visual language, and the value surface is
  checked on the source (`studio/crates/*/tests`).

## Key decisions

See [docs/adr/](docs/adr/): Rust modular monolith (0001), the age library instead of shelling
out to SOPS (0002), SQLite for metadata and the graph (0003), a hand-written MCP stdio server
(0004), the gateway as an explicit broker on a unix socket (0005), identity and key storage
(0006), the policy model (0007), Studio on Tauri + React (0008, superseded by 0022: native
Rust on GPUI Kit and PRISM UI), and the YAML parser (0009).
