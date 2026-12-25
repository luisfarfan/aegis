# AEGIS Threat Model

Status: v1.2 · Last reviewed: 2026-12-10 · Owners: AEGIS maintainers

This document was written **before** the sensitive components (vault, policy engine,
gateway, MCP server) were implemented, and was revised during the Phase 8 hardening pass.
Every mitigation listed as "mitigated" points to a control that exists in code and to the
test that exercises it. "Zero Trust" is used in AEGIS marketing only as a design stance;
the controls below are what we actually claim.

## 1. System summary

AEGIS is a single-user, local-first tool. Components and trust boundaries:

```
 ┌──────────── Human admin (TTY) ─────────────┐
 │ aegis CLI / AEGIS Studio (native)          │  holds: vault identity (keychain or 0600 file)
 └──────┬──────────────────────────┬──────────┘
        │ SQLite metadata (0600)   │ age-encrypted vault blobs (0600)
        ▼                          ▼
   registry.db               vault/<secret>/<n>.age
        ▲                          ▲
        │ read metadata            │ decrypt (only the gateway / aegis run)
 ┌──────┴───────┐   unix socket   ┌┴───────────────────────┐   HTTPS   ┌──────────────┐
 │ aegis mcp    │ ──────────────► │ aegis gateway serve    │ ────────► │ upstream API │
 │ (spawned by  │  session token  │ (started by the human) │ fixed     │ (Gemini,...) │
 │  the agent)  │  + service op   │ policy + broker        │ host      └──────────────┘
 └──────▲───────┘                 └────────────────────────┘
        │ stdio JSON-RPC (MCP)
 ┌──────┴───────┐
 │ AI agent     │  untrusted: model output, tool use, generated code
 └──────────────┘
```

Assets, in order of value:

1. Secret values (vault blobs, values transiting the gateway or `aegis run`).
2. The vault identity (age X25519 private key) and the fingerprint HMAC key.
3. Session tokens (capabilities to invoke brokered services).
4. Metadata: paths, variable names, project names, provider identifiers (can reveal infrastructure).
5. Policy and audit log integrity.

## 2. Security model assumptions (read this first)

* **A1 — Same-user processes are not a boundary.** Any process running as the same OS user
  as the vault owner can, in principle, read the identity file, attach a debugger to the
  gateway, or read `registry.db`. AEGIS cannot protect secrets from a compromised account
  or from an agent that runs with the same permissions as the store. We say so loudly
  (`aegis doctor`, gateway startup banner, this document).
* **A2 — Agent isolation means another OS user (ADR 0014).** AEGIS isolates an agent only
  when the agent runs as a different OS user than the custodian that owns `AEGIS_HOME`. In
  that setup the agent uses the gateway's agent plane (`aegis mcp --connect`,
  `aegis run --connect`), and the kernel denies it the vault, the identity, the registry
  and the gateway's memory. A sandbox or container that cannot see `AEGIS_HOME` is
  equivalent. The keychain backend is **not** isolation from same-user agents: it
  protects the identity at rest and from other users. `aegis doctor` and
  `aegis doctor --connect` report the mode in effect. Two settings refuse anything that
  does not come from another UID: the gateway refuses `sensitivity: high` services, and
  `require_isolation: true` in the policy refuses every agent request (override for the
  first: `--allow-weak-isolation`, audited). Certified on Linux with real users
  (`docs/evidence/1.1.0/isolation-linux.txt`); the macOS run is pending external
  certification.
* **A3 — The OS, kernel, root and the human administrator are trusted.** A compromised
  admin or root is out of scope.
* **A4 — Crypto primitives are not ours.** age (hybrid ML-KEM-768 + X25519 recipients via
  `age::pq`, ChaCha20-Poly1305, scrypt for passphrases), HMAC-SHA256, SHA-256 and the OS keychain are used as provided.
* **A5 — Upstream providers are trusted to enforce their own authorization.** Expiry of an
  AEGIS session does **not** revoke an upstream static API key.

## 3. Threats

Legend: **M** = mitigated (control + test), **P** = partially mitigated, **O** = out of model.

| # | Threat | Status | Controls | Evidence |
|---|--------|--------|----------|----------|
| T1 | **Prompt injection** convinces the agent to exfiltrate credentials | M (for brokered secrets) / P (runtime secrets) | MCP exposes no `get_secret`; brokered secrets never leave the gateway; responses scrubbed for secret values; gateway destinations are fixed in validated manifests; deny-by-default policy; human approval for access requests | `aegis-mcp` `no_value_or_exec_tools_and_strict_schemas`, gateway `brokered_call_attaches_credential_and_scrubs_reflection`, e2e step 14 |
| T2 | **Compromised agent** with shell access as the same user | P | Session tokens are scoped, short-lived, revocable, hashed at rest; `aegis run` refuses to run when it detects an agent environment unless a pinned run profile allows the exact command; brokered secrets are never injectable. **Not** a boundary if the agent can read the vault identity file (A1/A2). | `run_refuses_agent_env`, doctor isolation report |
| T3 | **Malicious generated code** run via `aegis run` reads the injected env | O (by design) / P | Env injection is *not* isolation. Only `access: runtime` entries for the resolved project+environment are injected, and only refs of the project's own namespace or of a namespace a human shared with it (ADR 0016: a cloned repo's `aegis.yaml` cannot pull other secrets); inherited env filtered to an allowlist; profiles pin the command. Documented in docs/agent-integration.md. | `run_injects_only_authorized` (also asserts the parent env is cleared) |
| T4 | **Compromised dependency** (supply chain) | P | Small dependency set, `cargo deny` (advisories, licenses, sources), lockfile committed, Studio is Rust only (no npm), `cargo deny` on both workspaces in CI | `deny.toml`, `studio/deny.toml` |
| T5 | **Credential theft from disk** (vault, backups) | M | Values only stored age-encrypted (0600 files, 0700 dirs); identity in keychain or 0600 file; SQLite stores no plaintext values (canary scan of the DB in tests) | `vault_roundtrip_and_versions`, `canary_not_in_sqlite` |
| T6 | **Same-user process reads the store** | M (separate-user) / O (same-user) | Separate-user mode: custodian-owned 0700 home, agent plane on an allowlisted socket, no admin requests on the socket, `require_isolation` (ADR 0014). Same-user mode stays open (A1). | `lab/isolation/run.sh` (23 checks, CI job `isolation`), `require_isolation_refuses_every_same_user_request` |
| T7 | **Reading environment variables** of a process launched with secrets (`/proc/<pid>/environ`, `ps eww`) | P | Secrets are never passed in argv; `aegis run` uses `execve` env only for the child; values never in shell history (no secret CLI args: `aegis import` reads from files or stdin). Same-user env reading remains possible (A1). | design rule; CLI `secret_put_from_stdin_and_list` |
| T8 | **Leaks via logs / tracing** | M | No `Debug`/`Display` for secret types (`SecretValue` prints `[REDACTED]`); tracing never receives values; audit `details` built from whitelisted fields; canary scan over logs/audit/db/artifacts | `secret_value_debug_redacted`, e2e canary sweep |
| T9 | **Leaks via crash dumps / core files** | P | `aegis run`/gateway set `RLIMIT_CORE=0` on Unix; buffers holding values use `zeroize` on drop where we own them. We do **not** claim memory is guaranteed wiped (allocator copies, OS swap, HTTP client buffers). | `set_no_core_dumps` |
| T10 | **Exposure via error messages** | M | Errors carry identifiers, never values; provider errors are mapped to typed codes and upstream bodies are truncated + scrubbed before surfacing; MCP errors use fixed messages; parser errors (manifests, policies, service manifests, provider configs) never quote input, and manifests are never read through a symlink (`m5_…`, `c4_…`) | `errors_do_not_contain_canary`, gateway `response_headers_filtered_and_scrubbed` |
| T11 | **Scanning unauthorized paths** | M | Discovery only walks registered roots; `$HOME` itself and `/` are refused as roots unless `roots add --force`; default excludes (`.ssh`, `.gnupg`, `Library`, keychains, browser profiles) | `refuses_home_root`, `excluded_dirs_skipped` |
| T12 | **Symlink escapes / cycles** | M | Walker does not follow symlinks; each file is opened with `O_NOFOLLOW` and its canonical path re-checked against the root | `symlink_escape_ignored`, `symlink_loop_terminates` |
| T13 | **TOCTOU** between check and use | P | Discovery: `open` then `fstat` on the same fd (size limit applied to the fd, not the path); vault writes: temp file in same dir + `fsync` + atomic `rename` under an exclusive lock; gateway resolves DNS once and connects to the vetted IP | `concurrent_vault_writes`; gateway `private_destination_blocked_without_test_flag` (GuardedResolver) |
| T14 | **Policy manipulation** (agent edits policy to grant itself access) | P | Policies are only effective after `aegis policy apply` (validation + SHA-256 recorded + audit event); the gateway loads the applied copy from the registry and refuses if the active policy hash does not match; `aegis policy apply` refuses to run in an environment carrying agent markers (`human_guard`); this is a speed bump, not a boundary, since a same-user process can unset the markers. A same-user attacker can still edit the DB (A1). | `policy_tamper_detected`; CLI `sessions_policy_access_and_audit` (asserts the `policy.apply` audit event) |
| T15 | **Backup theft** | M | Backups are age-encrypted to explicit recipients; the identity is never included in a backup; it is exported separately with `aegis key export`, wrapped with an age scrypt passphrase | `backup_restore_roundtrip`, `backup_without_identity_is_useless`, `identity_export_roundtrip` |
| T16 | **Encryption key compromise** | P | `aegis key rotate` generates a new identity, re-encrypts every blob atomically, keeps the previous identity in `keys/retired/` until `aegis key retire`. Rotation does not rotate the *secrets* themselves: compromised identity ⇒ rotate upstream credentials (documented). | `key_rotation_reencrypts_all` |
| T17 | **Privilege escalation** through AEGIS | M | No setuid, no daemon running as root, no shell interpolation (`aegis run` uses `execvp` directly), Studio starts no processes | `run_no_shell`, `studio/crates/aegis-studio/tests/surface.rs` |
| T18 | **Compromised connector / provider API** returns hostile data | P | Provider responses are parsed into typed structs with size limits; names are length-limited and sanitized before indexing; connectors are read-only in v1 (no remote writes/rotations/deletes) | provider contract tests |
| T19 | **Gateway: SSRF** | M | Agent never supplies a host or full URL; only `service` + `operation` + validated path params; base URL comes from the applied service manifest | `path_traversal_and_injection_rejected`, `header_and_query_allowlists_enforced` (absolute URL in a query param) |
| T20 | **Gateway: host spoofing / Host header** | M | `Host` derived from manifest base URL; agent-supplied headers limited to a per-operation allowlist; `Host`, `Authorization`, `Cookie`, `Proxy-*`, hop-by-hop headers always rejected | `header_and_query_allowlists_enforced` |
| T21 | **Gateway: redirects to unauthorized destinations** | M | Redirects disabled; 3xx returned to the agent as status only with `Location` stripped | `redirects_not_followed_and_location_dropped` |
| T22 | **Gateway: DNS rebinding** | M | Custom resolver rejects loopback/private/link-local/CGNAT/multicast/unspecified addresses unless the manifest sets `allow_private_network: true`; the connection uses the IP that was checked | `private_destination_blocked_without_test_flag` |
| T23 | **Gateway: header injection / request smuggling** | M | Header values validated (no CR/LF/NUL), names against RFC 7230 token grammar; the agent⇄gateway channel is newline-delimited JSON on a unix socket (no HTTP parsing on the inbound side); outbound requests built by `reqwest`/`hyper` (no manual framing); `Transfer-Encoding`/`Content-Length` from the agent rejected | `header_and_query_allowlists_enforced` (CR/LF value, `Transfer-Encoding`) |
| T24 | **Gateway: exfiltration through URLs** (encoding the secret into a path/query) | M | The agent never sees the secret, so it cannot place it; additionally path params match `^[A-Za-z0-9._~-]{1,128}$` and query params are allowlisted per operation | `header_and_query_allowlists_enforced` |
| T25 | **Gateway: secret echoed in response** (upstream reflects the key) | M | Response bodies and headers are scrubbed for the secret and the `user:secret` pair the gateway encoded (raw, base64 at every alignment, percent, hex), parsed JSON scrubbed after decoding; responses still carrying it under escapes/entities, or compressed, are withheld; `Accept-Encoding`/`Range` cannot be sent; `Set-Cookie`/`WWW-Authenticate` dropped. **Residual:** this covers accidental reflection. An upstream that deliberately transforms the key (partial echoes, escape chains, any reversible encoding) can always hand it to the agent; broker only services you would trust with the key itself | `brokered_call_attaches_credential_and_scrubs_reflection`, `scrubs_raw_and_encodings`, `g9_…`, `g10_…`, `g11_…` |
| T26 | **Gateway: credential used outside its destination** | M | A service manifest binds exactly one secret ref to exactly one base URL; refs cannot be used by other services unless the manifest declares it | services `parses_and_rejects`, gateway `undeclared_operation_and_unknown_service_denied` |
| T27 | **Gateway: expired / revoked session abuse** | M | Every request re-validates the session (expiry, revocation) against the registry; tokens are 256-bit random, stored as SHA-256 | `expired_session_denied`, `invalid_expired_and_revoked_sessions_denied` |
| T28 | **Gateway: internal endpoint access** | M | Same as T22 + operations allowlist + methods allowlist | `undeclared_operation_and_unknown_service_denied` |
| T29 | **Gateway: resource exhaustion** | M | Request body ≤ 1 MiB (configurable lower), response ≤ 4 MiB, 30 s timeout, per-session token bucket, global concurrency semaphore | `rate_limit_applies_per_session`, `size_limits_enforced` |
| T30 | **MCP: identity spoofing** (agent claims to be "admin") | M | MCP never accepts an identity argument; identity comes from the session token in the server process environment, validated against the registry; no token ⇒ `unknown` principal ⇒ denied | `unauthenticated_and_revoked_sessions_denied` |
| T31 | **MCP: metadata over-exposure** | M | Search/describe results filtered to the session's project/environment scope; paths shown relative to roots; hard result limits | `scoped_session_sees_less`, `search_is_metadata_only_and_policy_filtered` |
| T32 | **Studio abuse** (injected content drives the app) | M | Native app: no webview, scripts or IPC bridge; requests are the typed `Req` enum; value and profile-run requests are refused outside the `values` module | `studio/crates/aegis-studio-core/tests/contract.rs`, `tests/surface.rs` |
| T33 | **Metadata disclosure** (paths/names reveal infra) | P | `registry.db` 0600 inside 0700 `AEGIS_HOME`; remote URLs stored with credentials stripped; MCP filtering (T31) | `home_permissions` |
| T34 | **Discovery executes config** | M | Parsers are pure; no `source`, no shell, no `docker compose config`, no `terraform` invocation | code review, parser tests |
| T35 | **Predictable-value dedup leaks** (hash of a weak secret) | M | Dedup fingerprints are HMAC-SHA256 with a random 256-bit key stored encrypted in the vault; plain hashes of values are never stored | `fingerprint_is_keyed` |
| T36 | **Implicit dev→prod fallback** sends prod creds to dev (or vice versa) | M | Resolver never falls back across environments; refs carry their environment; mismatch is a hard error | `no_cross_env_fallback` |
| T37 | **Ambiguous credential selection** | M | Resolver errors when a name matches several candidates without an explicit ref | `imports_shared_and_ambiguity` |
| T38 | **Offline guessing against file digests** (registry.db stores a keyed digest of each scanned file for change detection) | P | Digests are HMAC-SHA256 with a random 256-bit key in `keys/scan.key` (0600). The key is not encrypted, so that scans work without unlocking the vault: an attacker holding **both** `registry.db` and `scan.key` could confirm a guess of an entire file's contents. Backups contain neither the scan key nor the identity. Value-level dedup uses the separate, vault-encrypted fingerprint key (T35). | `fingerprint_is_keyed`, design note |
| T39 | **Tampered or replaced binary** through an update, a mirror, or an install the user owns | M (standalone update, isolation service) / P (managers, `sudo` on a user-owned file) | `aegis self update` installs only an archive whose SHA-256 is listed in the release's `SHA256SUMS`, verifies the build provenance attestation when `gh` is signed in (mandatory with `AEGIS_REQUIRE_ATTESTATION=1`), smoke-tests it and swaps atomically; it is human-only and never uses sudo. The isolation gateway runs a root-owned copy in `/usr/local/libexec/aegis` whose every parent is root-owned (ADR 0023), never the user-owned install; its bytes come from a binary whose whole path is root-owned, or from the release of the same version downloaded as root into a root-only directory and checked against `SHA256SUMS` (and the attestation when `gh` works for root), never from a user-writable file. That root step takes nothing from the caller's environment (macOS sudo keeps HOME and PATH): aegis starts `/bin/bash` with a cleared environment (fixed system PATH, root's HOME, TMPDIR=/tmp), and the scripts themselves reset PATH, drop exported functions and the curl/gh/proxy/CA variables, force root's HOME, call `curl -q` (no `~/.curlrc`), download into a directory under the already-checked root-owned `/usr/local/libexec/aegis`, use `gh` only from a root-owned non-link path with root's own login (else the attestation is skipped; SHA256SUMS stays mandatory), and accept `--version` only as X.Y.Z. Presence helpers outside the running binary's directory, and the custodian's copy for `aegis admin`, are used only with a root-owned path. Rollback re-checks the SHA-256 recorded at install time. Homebrew and cargo are trusted for what they install | CLI `a_corrupt_checksum_is_refused`, `agents_cannot_swap_the_binary`, `rollback_refuses_a_previous_version_that_changed`, `an_archive_whose_top_directory_is_a_symlink_is_refused`, `setup_never_copies_a_binary_the_caller_owns`, `the_setup_script_gets_none_of_the_callers_environment`, `the_scripts_ignore_a_poisoned_path_home_and_curlrc`; core `presence_helpers_elsewhere_must_be_root_owned` |
| T40 | **Downgrade** to a binary that cannot read (or mis-reads) the registry | M | Registry migrations are forward-only and a newer schema is refused on open; `self update --version` and `self rollback` refuse a target whose `registry_schema` is older than the registry's | CLI `a_downgrade_below_the_registry_schema_is_refused` |
| T41 | **Agent reads development values** of an allowed project (ADR 0024) | O (by design) / M (for everything else) | The owner allows each project, or all of them, with presence; only development/local/test references of the project's own or shared namespaces; never a brokered service's credential nor a value equal to a production credential; policy denies, session scope and `require_isolation` apply; every run is audited by reference. The project name is the client's claim: a grant opens those namespaces to every agent on the machine. `owner setup` takes values from local `.env` files: it leaves out those that say production, and cannot recognize one that does not, so the plan is shown by name first and projects can be left out. With every project allowed, any development reference can be used. Use development keys with spending limits | `an_agent_runs_a_project_with_its_development_values`, `agents_of_an_allowed_project_get_its_development_values`, `lab/owner/agents.py` |
| T42 | **Agent-written text in the owner's prompts** (a `secret.write` request that names a misleading reference or reason) | P | Development references only; the reference is normalized and shown in full in the terminal, in Studio and, for up to four, in the Touch ID prompt; reasons are stripped of control characters in `owner fill`; the value goes only to that reference and is never returned | `an_agent_prepares_a_secret_without_its_value` |

## 4. Explicitly out of the security model

* Compromised OS, root, kernel, or the human administrator (A3).
* An agent running with the same permissions as the vault **and** a file-based identity (A1).
  AEGIS reports this condition; it does not prevent it.
* Code that legitimately receives a secret via `aegis run` (T3): once a process has the
  value, AEGIS cannot control what it does with it.
* Hardware attacks, cold-boot, side channels.
* Guaranteed secure deletion on SSDs / copy-on-write filesystems. AEGIS never deletes
  original files on import and never claims secure erasure.
* Upstream revocation of static credentials when an AEGIS session ends (A5).

## 5. Residual risks we accept for v1

* Bash / CDK / Terraform reference extraction is heuristic (structured where a mature
  parser exists, pattern-based otherwise); false negatives are possible. AEGIS therefore
  never declares a secret "unused" — only "no references found by scan".
* The gateway supports HTTP header credentials (bearer, API key header, basic). Query
  string credentials (e.g. `?key=` for some Google APIs) are supported but discouraged
  because upstream access logs may record them.
* **Owner-plane prompt spoofing (ADR 0019).** In separate-user mode an agent running as
  the owner's UID can start the presence helper and make the owner see a genuine Touch ID
  prompt.
  - The custodian writes the prompt text. It is part of the signed message
    (`AEGIS-OWNER-V2`), and the helper builds the prompt from it alone.
  - The signature is bound to one exact request.
  - So the agent cannot change what the owner approves, only ask.
  - Every check is audited. The owner must refuse prompts they did not trigger, including
    "Open an AEGIS owner session" when they did not just open Studio or run `aegis owner`.
* **Owner-plane challenge exhaustion.** Challenges are limited to 12 per minute, all
  purposes together, and session challenges need no authentication. A process running as
  the owner's UID can keep the owner from logging in for as long as it runs. It cannot
  obtain anything this way, and the audit log shows the challenges.
* **Destinations without an environment in their name.** A production ref can be
  deployed to an item whose id names no environment, such as a repository-level GitHub
  secret or an SSM path without `prod`/`dev`. The environment check cannot apply there.
  `dest add` is human-only, and with step-up on the owner plane; the summary names the
  item.
* **Step-up binds a path, not its content, for `Import` and `PolicyApply`.** The file can
  change between the signature and the custodian reading it. Studio sends policy content
  (`PolicyApplyContent`, bound to its hash), so this applies only to clients that send a
  path.
* **Compare-then-write in `sync apply`.** Providers offer no compare-and-set. A change at
  the destination between `plan` and `push` is overwritten; the audit log records the
  push.
* **Revealed values are on screen.** Studio's Show paints a value for 30 s because
  the owner asked to see it, and drops it on Escape, navigation or when the window loses
  focus; a value that arrives while Studio is in the background is never shown. Copy never does: the value goes from the custodian to
  the clipboard, concealed from history and cleared after 1–300 s if still there. Screen
  recording and clipboard managers that ignore the concealed type are outside the model.
* **`sudo` runs the file you name.** `sudo aegis isolation setup|refresh --apply` with a
  Homebrew or standalone install runs a user-writable binary as root. A process running as
  the administrator could replace that file beforehand. The gateway's copy does not come
  from it (T39), but the command itself runs as root: check the file (`brew`,
  `aegis self update` verify on install) before handing it to sudo (ADR 0023). Agent
  markers do not survive sudo, so `require_human` cannot refuse there: the sudo password is
  the guard.
* **The presence key is bound to the user's presence, not to the helper.** The Secure
  Enclave key is created with `.userPresence` only: any process of the owner's account that
  holds the key handle can ask for a signature, with a genuine Touch ID prompt whose text
  is the signed summary (ADR 0019). A replaced helper cannot change what is signed, but the
  owner must still refuse prompts they did not trigger.
* **Release source overrides.** `AEGIS_RELEASES_API` / `AEGIS_RELEASES_URL` point
  `aegis self` elsewhere; the checksum then comes from that source too, so only the
  attestation (with `gh`) ties the archive to this repository. aegis prints a note when
  they are set.
* No independent third-party audit has been performed. **AEGIS v1.0 is not certified for
  custody of critical production secrets** until such an audit happens.

## 6. Review triggers

Update this document when: a new provider gains write/rotate capability, the gateway gains
a new auth scheme or transport, Studio gains a reveal operation, or the MCP surface changes.
