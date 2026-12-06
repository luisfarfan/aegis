# Certification report (v1.0.0, 2026-12-05)

This report records what was verified for AEGIS 1.0.0, how, and what was **not** verified. It
was run by the development team (an AI agent working under the owner's instructions) on the
synthetic lab. **It is not an independent security audit.**

Environment: macOS 27.2.1 on Apple M5 Pro (arm64), Rust 1.99.1 stable (MSRV 1.94), Node 22,
Docker 29.8 (Linux runs: `rust:1.94-bookworm` aarch64 image).

## Summary

| Check | Result | Evidence |
|---|---|---|
| Unit and integration tests, macOS | **109 passed, 0 failed** (core 61 + hardening 4 + examples 5; CLI 13; gateway 14; MCP 12) | `cargo test --workspace --features aegis-cli/aws` |
| Unit and integration tests, Linux aarch64 | **104 passed, 0 failed** (run before the examples tests existed) | [evidence/linux-tests-2026-12-05.txt](evidence/linux-tests-2026-12-05.txt) |
| Studio UI tests (Playwright) | **10 passed**, with a canary check on every view's text and DOM | `lab/e2e.sh` step 20 |
| End-to-end flow (spec §28, 20 steps) | **E2E PASSED (20 steps)** | [evidence/e2e/](evidence/e2e/) |
| Canary sweep | **624 canaries, 0 found** in registry, vault, audit, MCP transcript, gateway log, evidence, backup and identity export | [evidence/e2e/canary-sweep.txt](evidence/e2e/canary-sweep.txt) |
| `cargo fmt --check`, `cargo clippy -D warnings` (all targets; also `--no-default-features`; Studio crate) | clean | |
| `cargo deny check` (workspace and Studio crate) | advisories ok, bans ok, licenses ok, sources ok (5 unmaintained-only notices ignored with reasons; ADR 0010) | `deny.toml` |
| `npm audit` (Studio) | 0 vulnerabilities | |
| `gitleaks git` and `gitleaks dir` | no leaks (allowlist limited to synthetic canaries and fixtures) | `.gitleaks.toml` |
| Fuzzing (cargo-fuzz, libFuzzer) | 5 targets × 120 s, **4.49 M executions, 0 crashes** | [evidence/fuzz-2026-12-05.txt](evidence/fuzz-2026-12-05.txt) |
| Property tests (proptest) | dotenv and manifest parsers never panic | `cargo test` |
| Benchmarks | see [benchmarks.md](benchmarks.md) | [evidence/bench-2026-12-05.json](evidence/bench-2026-12-05.json) |
| Builds | macOS arm64 CLI, Linux aarch64 CLI (runs in a clean `debian:bookworm-slim`), `AEGIS Studio.app` | `dist/SHA256SUMS` |

## Providers (1.1.0)

Three levels, recorded separately. A "yes" at one level says nothing about the next.

| Provider | Contract tests (loopback mocks) | Local equivalent (`lab/providers/run.sh`, CI job `providers`) | Real service |
|---|---|---|---|
| `sops` | metadata without decrypting | **real `sops` v3.13.3 + `age` v1.4.0** (pinned SHA-256): encrypt, link, `aegis run` injects the value | n/a (local tool) |
| `openbao` KV v2 | list, read, namespace header | **OpenBao 2.7.3 dev server**: check, sync, link, `aegis run` | pendiente externa |
| `openbao` dynamic credentials | lease, revoke | **OpenBao database engine + PostgreSQL 17**: one lease per run; role removed on exit, on SIGTERM; after SIGKILL listed as outstanding and removed by `providers leases --revoke`; dry run obtains none | pendiente externa |
| `aws-ssm` | describe, get | **moto 5.1.18**: SecureString check, sync, link, `aegis run` | pendiente externa (no account was contacted; none may be created) |
| `aws-secrets-manager` | list, get | **moto 5.1.18**: check, sync, link, `aegis run` | pendiente externa |
| `github` (Actions) | list; secrets write-only | link refused with alternatives | pendiente externa |
| `cloudflare` (Workers) | list; secrets write-only | link refused with alternatives | pendiente externa |

Evidence: [evidence/1.1.0/providers-local.txt](evidence/1.1.0/providers-local.txt) — 44
checks, 0 failures. Values are compared by SHA-256 only. Four canaries and the leased
PostgreSQL password were searched for in the evidence, the registry, the audit log and the
vault files afterwards: none was found. The child process did not inherit `BAO_TOKEN` or
the AWS credentials of `aegis`.

"Pendiente externa" means the contract, tests and documentation are complete, but no real
account was used: the 1.1.0 work was limited to synthetic environments and did not request
credentials or create paid resources.

## The 20-step flow

`lab/e2e.sh` regenerates the lab (seed 20261205), starts loopback mocks (LLM API, OpenBao,
GitHub, AWS) and runs every step as the human or as an MCP agent, writing one evidence file per
step.

| # | Step | Verified result |
|---|---|---|
| 1 | Initialize AEGIS | vault, identity (file backend), registry; `doctor` reports isolation `none` with a warning |
| 2 | Register roots | the lab root accepted; `/` refused |
| 3 | Discover | 690 files seen, 567 indexed, 5 repositories, 9 worktrees, 110 projects, 3,419 occurrences in 0.10 s; rescan: 567 unchanged; after touching one file: 1 updated |
| 4 | Inventory | 6 providers synced (OpenBao, GitHub, SSM, Secrets Manager, SOPS, vault) through mocks; metadata only |
| 5 | Search | `STRIPE_SECRET_KEY` found across fleet services and providers |
| 6 | Provenance | locations, value groups and providers, without values |
| 7 | Dependencies | impact graph of the Stripe reference |
| 8 | Import encrypted | dotenv imported into the vault; the source file's hash is unchanged |
| 9 | Reference for another project | `bind` from a second project to the same ref |
| 10 | Validate | broken ref and alias cycle in `rein-sim` reported; no cross-environment fallback |
| 11 | Run a trusted app | child receives the value; parent env not leaked; `run` refuses an agent environment |
| 12 | Agent requests access | MCP search (legacy handshake) and services_list (2026-07-28); invoke before approval denied; request created; human approves |
| 13 | Invoke via gateway | `list_models` and `summarize` succeed; a redirect to `169.254.169.254` is not followed, and `Location` is stripped |
| 14 | Agent never received the credential | 13 authenticated upstream requests; 43 MCP messages contain no canary; the upstream's echo of `Authorization` arrived as `Bearer [REDACTED:aegis]` |
| 15 | Audit | hash chain valid (32 events at this point) |
| 16 | Revoke session | revoked |
| 17 | New request denied | MCP call denied: "session … has been revoked" |
| 18 | Encrypted backup | backup and passphrase-wrapped identity export created; no canary in either |
| 19 | Restore in a clean environment | restored into an empty home; `run --dry-run` injects `STRIPE_SECRET_KEY`; audit chain valid (37 events) |
| 20 | Studio | 10 Playwright tests over all views, including a revoke from Studio; no canary on any page; 13 screenshots in `lab/out/evidence/screenshots/` (git-ignored, because they show local paths) |

## Mandatory test cases from the specification

| Case | Where |
|---|---|
| Hundreds of dotenv files; same names, different values | Lab: 421 dotenv files (bench: 4,057). Tests: `graph conflicts/collisions`, e2e 3–7 |
| Cross-project refs; nonexistent refs; cycles | `imports_shared_and_ambiguity`, `detects_cycles_and_broken_refs`, e2e 9–10 |
| Multiple environments; no dev/prod fallback | `no_cross_env_fallback`, `rejects_undeclared_env_and_secret_values` |
| Block unauthorized access | `default_deny`, `scope_restricts`, `session_scope_restricts_services`, `scoped_session_sees_less` |
| Expire and revoke sessions | `expired_session_denied`, `invalid_expired_and_revoked_sessions_denied`, e2e 16–17 |
| Block unauthorized HTTP destinations | `private_destination_blocked_without_test_flag`, `redirects_not_followed_and_location_dropped`, `path_traversal_and_injection_rejected` |
| The agent never receives the credential | `invoke_goes_through_gateway_and_never_returns_credential`, `brokered_call_attaches_credential_and_scrubs_reflection`, e2e 14 |
| No leaks via errors or logs | `errors_do_not_contain_canary`, `secret_value_debug_redacted`, `socket_is_private_and_audit_has_no_secret`, canary sweep |
| Encrypted import and restore | `import_and_versions_never_delete_original`, `backup_restore_roundtrip`, `key_export_backup_restore_roundtrip`, e2e 8, 18–19 |
| Incremental changes | e2e 3; benchmark incremental rows |
| Multiple worktrees | `main_and_linked_worktree`; lab: 4 PROXIMA-like + 1 REIN-like worktrees |
| Write-only detection | `capabilities_are_honest`, provider contract tests (GitHub, Cloudflare), `write_only` validation issue |
| Full CLI + MCP + Studio flow | `lab/e2e.sh` |
| Canaries absent from logs, MCP responses, audit, DBs, artifacts | `canary_not_in_sqlite`, MCP `send()` asserts on every response, e2e canary sweep, Playwright `noCanary` |
| Fuzzing / proptest on parsers | `fuzz/` (5 targets), proptest in dotenv and manifest |
| fmt, lint, clippy, tests, dependency analysis, vulnerability audit, licenses, secret scanning | table above |

## Not verified, and known limitations

1. **No independent audit.** Every test was written by the same team that wrote the code.
   Shared blind spots are likely. **Do not use AEGIS as the only protection for critical
   production secrets** until an external review has happened.
2. **Same-user isolation (THREAT_MODEL A1/A2).** With the file backend, any process running as
   the user can read the identity. The guards against agents (markers, `human_guard`) are speed
   bumps. Separate-user gateway mode exists in the library but **is not exposed by the v1 CLI**.
3. **The Keychain backend is not exercised by automated tests** (CI and the lab use
   `--backend file`). Its code path calls the `keyring` crate.
4. **Cloud providers were tested against loopback mocks and local equivalents only**
   (OpenBao dev server, moto; see "Providers (1.1.0)"). No real AWS, GitHub, Cloudflare or
   OpenBao account was contacted. Remote writes, rotation and deletion are not implemented.
5. **SOPS:** values are decrypted by the `sops` binary, top-level keys only.
6. **MCP client configuration snippets** (Claude Code, Codex) follow the clients' documented
   formats, but were not run against those clients. Protocol behavior was verified with the
   lab's own client in modern and legacy modes and with unit tests.
7. **Studio:** the native window's time to first paint was not measured. UI tests drive the
   frontend through the dev bridge (`aegis --json`), not the Tauri IPC path. The Tauri `api`
   command was compiled and smoke-launched only. The app is not signed or notarized.
8. **Platforms:** macOS arm64 and Linux aarch64 only. x86_64, Windows and Linux Secret Service
   (keyring) were not tested.
9. **The CI workflow** (`.github/workflows/ci.yml`) was written but **never executed**: no
   remote repository exists, and nothing was published.
10. **Memory hygiene** is best effort (`zeroize` where we own buffers, `RLIMIT_CORE=0`).
    Allocator copies, swap and HTTP client buffers are outside our control.
11. **Incremental scans rebuild the graph and FTS index in full** (about 0.4 s for 6,000
    files).
12. The file-digest key `keys/scan.key` is stored unencrypted (THREAT_MODEL T38).

## Reproducing

```bash
cargo test --workspace --features aegis-cli/aws
lab/e2e.sh                         # add --skip-studio without Node/Playwright
python3 lab/bench.py --services 1000
scripts/build-linux.sh test
cargo deny check && gitleaks git --redact . && (cd studio && npm audit)
(cd fuzz && cargo +nightly fuzz run dotenv -- -max_total_time=120)
scripts/package.sh                 # dist/ + SHA256SUMS
```
