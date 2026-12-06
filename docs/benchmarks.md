# Benchmarks

AEGIS 1.1.0 compared with 1.0.0, both measured on 2026-12-05 on the same machine and the same
synthetic lab, one after the other. Raw output:

- [evidence/1.1.0/bench-1.0.0.json](evidence/1.1.0/bench-1.0.0.json)
- [evidence/1.1.0/bench-1.1.0.json](evidence/1.1.0/bench-1.1.0.json)

The 1.0.0 release numbers are in [evidence/bench-2026-12-05.json](evidence/bench-2026-12-05.json).

To reproduce:

```bash
cargo build --release -p aegis-cli --features aws
python3 lab/bench.py --services 1000                       # current build → lab/out-bench/bench.json
git worktree add ../aegis-1.0 f0060d5 && (cd ../aegis-1.0 && cargo build --release -p aegis-cli --features aws)
python3 lab/bench.py --services 1000 --bin ../aegis-1.0/target/release/aegis --out /tmp/bench-1.0 --no-studio
```

**Machine:** Apple M5 Pro (18 cores), 48 GiB RAM, macOS 27.2.1 (arm64), APFS SSD. Release
builds, file identity backend. Expect differences of 10–25% between runs of the same build on
this laptop: compare orders of magnitude, not single digits.

**Dataset (synthetic):**

- 1,000 fleet services, plus PROXIMA-, REIN- and FORMA-like projects and their worktrees;
- 6,298 files, of which 4,057 are dotenv files;
- a scan sees 6,092 files, indexes 5,069 and records 32,603 variable occurrences;
- `registry.db` ends at 13 MiB.

**Method:** every row times a real process, wall-clock from spawn to exit, so CLI rows include
process start. Each row is the median (and p95) of 20 runs unless noted. Memory is the max RSS
from `wait4(2)`.

## CLI

| Operation | 1.0.0 median | 1.1.0 median | 1.1.0 p95 | 1.1.0 max RSS |
|---|---:|---:|---:|---:|
| `aegis version` (CLI start) | 5.1 ms | 5.4 ms | 6.6 ms | 8.2 MiB |
| `aegis scan`, initial (1 run) | 928 ms | 973 ms | n/a | n/a |
| `aegis scan`, incremental, no changes | 343 ms | 377 ms | 379 ms | 23.8 MiB |
| `aegis scan`, incremental, 1 file changed | 345 ms | 364 ms | n/a | n/a |
| `aegis search STRIPE_SECRET_KEY` (FTS5) | 6.7 ms | 6.7 ms | 7.3 ms | 10.8 MiB |
| `aegis describe STRIPE_SECRET_KEY` (1,000+ occurrences) | 7.3 ms | 8.1 ms | 8.9 ms | 13.0 MiB |
| `aegis validate` | 8.3 ms | 10.0 ms | 10.5 ms | 15.1 MiB |
| `aegis run --dry-run` | 10.6 ms | 11.5 ms | 11.9 ms | 15.8 MiB |
| `aegis graph impact <ref>` | 8.3 ms | 8.3 ms | 13.8 ms | 12.5 MiB |
| `aegis graph duplicates` | 29.7 ms | 33.4 ms | 34.6 ms | 17.4 MiB |
| `aegis status` | 26.3 ms | 31.8 ms | 36.9 ms | 12.8 MiB |
| `aegis audit verify` (≈2,660 events) | 7.4 ms, **chain broken** | 10.9 ms, chain valid | 11.1 ms | 11.3 MiB |

Concurrent readers: 1, 8 and 32 `aegis search` processes started at once. This is the wall
time until all of them finish, median of 5.

| Processes | 1.0.0 | 1.1.0 |
|---:|---:|---:|
| 1 | 6.5 ms | 7.7 ms |
| 8 | 16.7 ms | 22.0 ms |
| 32 | 56.5 ms | 73.4 ms |

## Agent paths

| Operation | 1.0.0 | 1.1.0 | Notes |
|---|---:|---:|---|
| `aegis mcp`: spawn to first response | 5.9 ms | 7.3 ms | 1 run |
| MCP `secrets_search`, persistent session (median / p95) | 5.5 / 5.9 ms | 6.4 / 7.8 ms | 200 calls; per-object scope filtering in 1.1 |
| Gateway brokered call (median / p95) | 1.84 / 2.30 ms | 2.68 / 3.25 ms | 300 sequential calls, unix socket to a loopback upstream |
| Same upstream, called directly | 0.47 ms | 0.60 ms | baseline |
| Gateway overhead per call | 1.4 ms | 2.1 ms | session, policy, approval, audit, scrubbing, re-authorization after the call |
| Gateway RSS after 2,400 calls | 26.0 MiB | 27.0 MiB | |

### Gateway under concurrency

Each client makes 100 brokered calls on its own connections.

| Clients | 1.0.0 calls/s | 1.0.0 p95 | 1.1.0 calls/s | 1.1.0 p95 | Errors (1.0 / 1.1) |
|---:|---:|---:|---:|---:|---:|
| 1 | 540 | 2.2 ms | 343 | 3.4 ms | 0 / 0 |
| 4 | 1,150 | 5.4 ms | 611 | 9.0 ms | 0 / 0 |
| 16 | 1,019 | 19.0 ms | 543 | 36.1 ms | 3 / 2 |

The errors at 16 clients are `upstream_error` / `upstream_unreachable`: the single-process
Python mock upstream refused connections under that load. They occur on both versions.

**After this traffic, the 1.0.0 audit chain does not verify.** Concurrent writers (gateway
tasks) forked the hash chain. This is finding V2, fixed in 1.1.0 by writing audit events in
`BEGIN IMMEDIATE` transactions. That fix, and the full re-authorization after each call (G13),
serialize part of every brokered call. As a result, 1.1.0 handles about half the 1.0.0
throughput on loopback. Against a real API, network latency of tens of milliseconds dominates
either figure.

## Storage growth

| Metric | 1.0.0 | 1.1.0 |
|---|---:|---:|
| Audit events per brokered call | 1 | 1 |
| Audit storage per event (table + index, SQLite `dbstat`) | 392 bytes | 392 bytes |
| Projected audit size per 100,000 events | 37 MiB | 37 MiB |
| `registry.db` after the scan | 13.0 MiB | 13.1 MiB |

The WAL grows by about 9 KiB per call while calls are in flight, and is checkpointed back.
Nothing in AEGIS prunes the audit log, because it is append-only by design. At a few thousand
brokered calls a day, it grows by a few MiB a month.

## Studio

| Metric | 1.0.0 | 1.1.0 | Notes |
|---|---:|---:|---|
| `AEGIS Studio.app` bundle | 7.51 MiB | 11.46 MiB | Studio now links the shared core with provider clients, so it can run every human operation itself |
| App binary | 7.46 MiB | 11.41 MiB | |
| Frontend bundle (`studio/dist`) | 271 KiB | 329 KiB | operational views, command bar, onboarding |
| Main process RSS 3 s after launch | 109.5 MiB | 111.7 MiB | median of 3 |
| Main process + WebKit processes | not measured | 189.5 MiB | the WebKit processes started by the launch |
| Spawn to WebKit content process | not measured | 260 ms | proxy for window creation, median of 3 |

The 1.0.0 Studio figures are from the 1.0.0 release run. Studio was not rebuilt at 1.0.0 for
this comparison.

## Reading the numbers

- **Interactive queries take single-digit milliseconds** on a 6,000-file, 32,000-occurrence
  inventory, mostly process start. 1.1.0 adds a millisecond or two where it now checks more:
  - `validate` and `run` check namespace shares and authorize each reference;
  - `status` counts more tables.
- **An incremental scan costs about 0.35 s whatever changed.** The dependency graph and FTS5
  index are still rebuilt in full after every scan. An incremental index update remains the
  obvious next optimization.
- **The gateway is slower and correct.** In 1.0.0, concurrent brokered calls could corrupt the
  audit chain. In 1.1.0 they cannot, at a cost of about 0.7 ms per call and half the loopback
  throughput. Batching audit writes, or caching the policy between calls, could recover part of
  it. Neither was attempted in 1.1.0: correctness came first.

## Not measured

- **Studio time to first paint.** It is not instrumented. The startup row measures until the
  WebKit content process exists.
- **Linux performance.** CI runs on Linux, but these numbers are from macOS arm64.
- **Real upstream APIs.** All calls went to loopback mocks.
- **The Keychain identity backend.** It adds a system call per process. Every row uses the
  file backend.
- **Files over 1 MiB.** Discovery skips them by design (`DEFAULT_MAX_FILE_SIZE`).
