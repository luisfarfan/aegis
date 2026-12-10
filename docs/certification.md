# Certification report (v1.1.0, 2026-12-05)

This report records what was verified for AEGIS 1.1.0, how, and what was **not** verified. The
development team ran it: an AI agent working under the owner's instructions, on synthetic data.

Part of the security review was done by independent reviewer agents, kept separate from the
implementer ([audit/1.1.0-findings.md](audit/1.1.0-findings.md)). **Neither the review nor
this report is a professional external audit**, and AEGIS has not had one.

Environment:

- macOS 27.2.1 on Apple M5 Pro (arm64), Rust 1.99.1 stable (MSRV 1.94), Node 22;
- GitHub Actions: `ubuntu-24.04` and `macos-15` runners.

## Summary

| Check | Result | Evidence |
|---|---|---|
| Rust tests, macOS | **191 passed, 0 failed**: core 115, CLI 19, gateway 36, MCP 21 | `cargo test --workspace --features aegis-cli/aws` |
| Rust tests, Linux | all passed (CI `rust (ubuntu-24.04, aws)`, run 47596861151) | CI |
| Studio IPC tests (Tauri crate) | passed: typed requests, unknown fields and commands refused | `cargo test --manifest-path studio/src-tauri/Cargo.toml` |
| Studio UI flows (Playwright) | **20 passed**: 19 operational flows on the lab and 1 onboarding on an empty home; canary check on every view | `lab/e2e.sh` step 20 |
| Studio native app (Linux, WebDriver) | every route through the real Tauri IPC; a scan audited `via=studio`; `exec`, extra fields and `plugin:shell` refused | CI `studio (linux, UI flows + native WebDriver)`, artifact `studio-evidence` |
| End-to-end flow (20 steps) | **E2E PASSED (20 steps)** | `lab/e2e.sh` |
| Canary sweep | **624 canaries, 0 found** in registry, vault, audit, MCP transcript, gateway log, evidence, backup and identity export | `lab/out/evidence/canary-sweep.txt` (written by `lab/e2e.sh`; not committed) |
| Separate-user isolation (real Linux users) | **23/23** | [evidence/1.1.0/isolation-linux.txt](evidence/1.1.0/isolation-linux.txt), CI `isolation` |
| Providers against local equivalents | **44/44** | [evidence/1.1.0/providers-local.txt](evidence/1.1.0/providers-local.txt), CI `providers` |
| Device transfer (three independent local vaults) | **34/34** | `lab/devices.sh`, CI |
| REIN contract (synthetic orchestrator, three concurrent worktrees) | **35/35** | `lab/rein/run.sh`, CI |
| Real MCP clients (Claude Code 2.1.337, Codex 0.172.0) | **13/13** | [evidence/1.1.0/mcp-clients.txt](evidence/1.1.0/mcp-clients.txt) (manual: `lab/mcp_clients.sh`) |
| Rotation crash safety | survives a real crash at every stage | [evidence/1.1.0/rotation-crash-after-fix.txt](evidence/1.1.0/rotation-crash-after-fix.txt) |
| Backup reproductions | both 1.0 defects reproduced, then fixed | [evidence/1.1.0/repro-backup.txt](evidence/1.1.0/repro-backup.txt) |
| Fuzzing | 6 targets, 60 s each on every CI push; `redact_forms`: 618,961 runs, 0 crashes | [evidence/1.1.0/fuzz-redact-forms.txt](evidence/1.1.0/fuzz-redact-forms.txt), CI `fuzz-smoke` |
| `cargo fmt --check`, `cargo clippy -D warnings` (all targets, also `--no-default-features`, Studio crate) | clean | CI |
| `cargo deny`, `npm audit` | clean (unmaintained-only notices ignored with reasons, ADR 0010) | CI `supply-chain` |
| gitleaks (full history, checksum-verified binary) | no leaks; one reviewed finding accepted by exact fingerprint | CI, `.gitleaksignore` |
| Benchmarks 1.0.0 vs 1.1.0 | no material regression; gateway 4× faster at 16 clients; 1.0 audit chain breaks under concurrency | [benchmarks.md](benchmarks.md) |

## Definition of Done (spec §17)

| Requirement | Status | Where |
|---|---|---|
| P0 findings fixed or discarded with evidence | done: R1–R4, B1–B5, A1–A5, I1–I4 fixed. B6 and I5 are partial, with the limit stated | [audit/1.1.0-findings.md](audit/1.1.0-findings.md) |
| Rotation survives interruptions | done | ADR 0011; crash tests at every stage |
| Effective, tested isolation for sensitive operations | done in separate-user mode, verified with real Linux users. macOS setup is not executed (pending externally) | ADR 0014, [isolation.md](isolation.md) |
| Each secret reference authorized individually | done | A5 |
| No implicit access across environments | done | A4; no cross-environment fallback |
| Approvals distinguish operations | done | ADR 0015, G1/G2/G7 |
| Restore does not reactivate old sessions | done | B2 |
| Backups recoverable with independent identities | done | B1 |
| MCP filters each object by policy | done | M1, M6–M9 |
| Adversarial tests | done: four independent reviewer agents, every finding reproduced before it was fixed | findings register |
| Final CI green | done: run 47596861151, 8/8 jobs | "CI" below |
| gitleaks scans effectively | done | C3 |
| Studio works as a native app | done: Tauri build on macOS and Linux; native WebDriver run on Linux | ADR 0017 |
| Studio operational flows implemented and certified | done | Playwright 20, native WebDriver |
| Visual evidence | done: screenshots from the native Linux run (synthetic data) and the Playwright run | [evidence/1.1.0/studio/](evidence/1.1.0/studio/), CI artifacts |
| Real MCP clients reviewed | done: Claude Code and Codex | mcp-clients.txt |
| Multi-device certified with fixtures | done | ADR 0018, `lab/devices.sh` |
| Stable, reproducible REIN contract | done with the synthetic orchestrator. Certification with the real REIN is pending externally | [rein-contract.md](rein-contract.md) |
| No major performance regression | done | [benchmarks.md](benchmarks.md) |
| Documentation matches behavior | done: CLI reference regenerated from `--help`; guides updated | |
| No scaffold declared complete | done: the remote-write limits of each provider and the pending real certifications are stated | |

## Providers

Three levels, recorded separately. A "yes" at one level says nothing about the next.

| Provider | Contract tests (loopback mocks) | Local equivalent (`lab/providers/run.sh`, CI job `providers`) | Real service |
|---|---|---|---|
| `sops` | metadata without decrypting | **real `sops` v3.13.3 + `age` v1.4.0** (pinned SHA-256): encrypt, link, `aegis run` injects the value | n/a (local tool) |
| `openbao` KV v2 | list, read, namespace header | **OpenBao 2.7.3 dev server**: check, sync, link, `aegis run` | pending externally |
| `openbao` dynamic credentials | lease, revoke | **OpenBao database engine + PostgreSQL 17**: one lease per run; role removed on exit and on SIGTERM; after SIGKILL listed as outstanding and removed by `providers leases --revoke`; dry run obtains none | pending externally |
| `aws-ssm` | describe, get | **moto 5.1.18**: SecureString check, sync, link, `aegis run` | pending externally (no account contacted or created) |
| `aws-secrets-manager` | list, get | **moto 5.1.18**: check, sync, link, `aegis run` | pending externally |
| `github` (Actions) | list; secrets are write-only | link refused, with alternatives | pending externally |
| `cloudflare` (Workers) | list; secrets are write-only | link refused, with alternatives | pending externally |

"Pending externally" means the contract, tests and documentation are complete, but no real
account was used. The 1.1.0 work was limited to synthetic environments, and requested no
credentials and created no paid resources.

## Integrations

| Integration | Certified against | Real environment |
|---|---|---|
| MCP: Claude Code | the real client, 2.1.337, on a synthetic home | done |
| MCP: Codex | the real client, 0.172.0, on a synthetic home | done |
| MCP: Gemini CLI, Cursor | protocol tests only (not installed on the certification machine) | pending externally |
| REIN | synthetic orchestrator, three concurrent worktrees, public interfaces only | pending externally (REIN not modified) |
| A downstream product monorepo | adoption guide only (final report §16) | pending externally (the product was not modified) |
| Device transfer, Mac ↔ Lenovo | three independent local vaults on one machine | pending: two physical machines |
| Separate-user isolation | real Linux users in CI | macOS setup script not executed (needs an administrator) |

## The 20-step flow

`lab/e2e.sh` regenerates the lab (seed 20261205) and starts loopback mocks: LLM API, OpenBao,
GitHub, AWS. It runs every step as the human or as an MCP agent, and writes one evidence file
per step.

| # | Step | Verified result |
|---|---|---|
| 1 | Initialize AEGIS | vault, identity (file backend), registry |
| 2 | Register roots | the lab root accepted; `/` refused |
| 3 | Discover | 690 files seen, 567 indexed, 5 repositories, 9 worktrees, 110 projects, 3,419 occurrences in 0.10 s. Rescan: 567 unchanged. After touching one file: 1 updated |
| 4 | Inventory | 6 providers synced through mocks; metadata only |
| 5–7 | Search, provenance, dependencies | found across fleet services and providers, without values |
| 8 | Import encrypted | the source file's hash is unchanged |
| 9 | Reference for another project | `bind` from a second project to the same ref; impact graph shows the binding and the copies |
| 10 | Validate | broken ref and alias cycle reported; no cross-environment fallback |
| 11 | Run a trusted app | refused until a human shares the namespace (ADR 0016); then the child receives the value; the parent environment is not leaked; an agent environment is refused |
| 12 | Agent requests access | invoke denied before approval; request created; human approves one operation with a TTL |
| 13 | Invoke via gateway | succeeds; a redirect to `169.254.169.254` is not followed |
| 14 | The agent never received the credential | 13 authenticated upstream requests; 55 MCP messages without a canary; the upstream's echo arrived as `Bearer [REDACTED:aegis]` |
| 15 | Audit | hash chain valid (50 events) |
| 16–17 | Revoke; new request denied | revoked; the next call is refused |
| 18 | Encrypted backup (`aegis-backup/2`) | no canary in the backup or the identity export |
| 19 | Restore in a clean environment | 2 secrets / 2 versions verified under a new identity; access requests expired and run profiles revoked; the restored vault injects the value; audit chain valid |
| 20 | Studio | 20 Playwright tests; no canary on any page; 26 screenshots in the run, 22 of them committed |

## Not verified, and known limitations

1. **No professional external audit.** The reviewers were AI agents, independent of the
   implementer but not of the project. Shared blind spots are likely. **Do not use AEGIS as the
   only protection for critical production secrets** until a professional audit has happened.
2. **Same-user mode is not isolation.** An agent running as your user can read anything your
   user can, including the vault identity, unless separate-user mode is used. The agent
   markers in the CLI are a speed bump. Studio cannot stop a same-user agent from driving its
   GUI.
3. **macOS separate-user setup** (`lab/isolation/setup-macos.sh`) was not executed. It changes
   the system and needs an administrator. Linux was certified with real users in CI.
4. **The Keychain backend** is not exercised by automated tests: CI and the lab use the file
   backend.
5. **Cloud providers:** loopback mocks and local equivalents only. Remote writes are not
   implemented. GitHub and Cloudflare secrets are write-only by design of those services.
6. **SOPS:** top-level keys only.
7. **OpenBao leases:** a run killed with SIGKILL leaves its lease outstanding until
   `providers leases --revoke` or the lease TTL.
8. **Response scrubbing** covers accidental reflection. An upstream that deliberately
   transforms the key can always deliver it (THREAT_MODEL T25).
9. **Backups are encrypted, not signed.** Anyone holding a public recipient can build a
   backup that decrypts (ADR 0013).
10. **Devices:**
    - revoking a device cannot make it forget secrets it already received; rotate them
      upstream (docs/devices.md);
    - a restored home keeps the device identity it was backed up with.
11. **The agent plane's `hello`** reports the custodian's home path, so the agent-side doctor
    can check that it is unreachable.
12. **Studio:**
    - time to first paint is not instrumented;
    - the dev bridge used by Playwright maps requests to the CLI, so Studio-only checks are
      certified by the native WebDriver run;
    - the app is not signed or notarized.
13. **Platforms:** macOS arm64, Linux x86_64 (CI) and Linux aarch64 (the 1.0 container run).
    Windows and the Linux Secret Service backend were not tested.
14. **Incremental scans rebuild the graph and FTS index in full** (about 0.35 s for 6,000
    files).
15. **Memory hygiene is best effort:** `zeroize` where we own buffers, and `RLIMIT_CORE=0`.

## CI

Every job of `.github/workflows/ci.yml` runs on each push to `main` and on every pull request:

- `rust` on two OSes;
- `isolation`;
- `providers`;
- `supply-chain`;
- `studio`;
- `studio (linux, UI flows + native WebDriver)`;
- `fuzz-smoke`.

No check was disabled or marked optional to get a green run.

Final run: [47596861151](https://github.com/luisfarfan/aegis/actions/runs/47596861151) on `d7c7cd3`, with 8/8 jobs
successful.

## Reproducing

```bash
cargo test --workspace --features aegis-cli/aws
lab/e2e.sh                          # add --skip-studio without Node/Playwright
lab/devices.sh && lab/rein/run.sh   # after a release build
lab/providers/run.sh                # needs Docker, or the pinned binaries
lab/isolation/run.sh                # Linux: custodian, agent and intruder users in a container
lab/mcp_clients.sh                  # manual: uses your Claude Code / Codex login
python3 lab/bench.py --services 1000
cargo deny check && gitleaks git --redact . && (cd studio && npm audit)
(cd fuzz && cargo +nightly fuzz run redact_forms -- -max_total_time=120)
```
