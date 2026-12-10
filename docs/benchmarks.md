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

- 1,000 fleet services, plus a product monorepo, an agent orchestrator and an infrastructure repo and their worktrees;
- 6,298 files, of which 4,057 are dotenv files;
- a scan sees 6,092 files, indexes 5,069 and records 32,603 variable occurrences;
- `registry.db` ends at 13 MiB.

**Method:** every row times a real process, wall-clock from spawn to exit, so CLI rows include
process start. Each row is the median (and p95) of 20 runs unless noted. Memory is the max RSS
from `wait4(2)`.

## CLI

| Operation | 1.0.0 median | 1.1.0 median | 1.1.0 p95 | 1.1.0 max RSS |
|---|---:|---:|---:|---:|
| `aegis version` (CLI start) | 5.1 ms | 5.3 ms | 6.2 ms | 8.2 MiB |
| `aegis scan`, initial (1 run) | 928 ms | 896 ms | n/a | n/a |
| `aegis scan`, incremental, no changes | 343 ms | 336 ms | 343 ms | 23.8 MiB |
| `aegis scan`, incremental, 1 file changed | 345 ms | 366 ms | n/a | n/a |
| `aegis search STRIPE_SECRET_KEY` (FTS5) | 6.7 ms | 7.0 ms | 7.5 ms | 10.6 MiB |
| `aegis describe STRIPE_SECRET_KEY` (1,000+ occurrences) | 7.3 ms | 7.9 ms | 8.8 ms | 13.0 MiB |
| `aegis validate` | 8.3 ms | 9.3 ms | 10.7 ms | 15.0 MiB |
| `aegis run --dry-run` | 10.6 ms | 11.4 ms | 13.6 ms | 15.6 MiB |
| `aegis graph impact <ref>` | 8.3 ms | 8.6 ms | 9.8 ms | 12.6 MiB |
| `aegis graph duplicates` | 29.7 ms | 28.6 ms | 29.3 ms | 17.7 MiB |
| `aegis status` | 26.3 ms | 26.6 ms | 27.4 ms | 12.8 MiB |
| `aegis audit verify` (≈2,660 events) | 7.4 ms, **chain broken** | 10.2 ms, chain valid | 10.3 ms | 11.3 MiB |

Concurrent readers: 1, 8 and 32 `aegis search` processes started at once. This is the wall
time until all of them finish, median of 5.

| Processes | 1.0.0 | 1.1.0 |
|---:|---:|---:|
| 1 | 6.5 ms | 6.7 ms |
| 8 | 16.7 ms | 19.2 ms |
| 32 | 56.5 ms | 57.1 ms |

## Agent paths

| Operation | 1.0.0 | 1.1.0 | Notes |
|---|---:|---:|---|
| `aegis mcp`: spawn to first response | 5.9 ms | 7.2 ms | 1 run |
| MCP `secrets_search`, persistent session (median / p95) | 5.5 / 5.9 ms | 5.7 / 6.4 ms | 200 calls; per-object scope filtering in 1.1 |
| Gateway brokered call (median / p95) | 1.84 / 2.30 ms | 1.58 / 2.06 ms | 300 sequential calls, unix socket to a loopback upstream |
| Same upstream, called directly | 0.47 ms | 0.44 ms | baseline |
| Gateway overhead per call | 1.36 ms | 1.15 ms | session, policy, approval, audit, scrubbing, and in 1.1 re-authorization after the call |
| Gateway RSS after 2,400 calls | 26.0 MiB | 24.2 MiB | |

### Gateway under concurrency

Each client makes 100 brokered calls on its own connections.

| Clients | 1.0.0 calls/s | 1.0.0 p95 | 1.1.0 calls/s | 1.1.0 p95 | Errors (1.0 / 1.1) |
|---:|---:|---:|---:|---:|---:|
| 1 | 540 | 2.2 ms | 691 | 1.7 ms | 0 / 0 |
| 4 | 1,150 | 5.4 ms | 2,014 | 2.9 ms | 0 / 0 |
| 16 | 1,019 | 19.0 ms | 4,078 | 5.1 ms | 3 / 2 |

The errors at 16 clients are `upstream_error` / `upstream_unreachable`: the single-process
Python mock upstream refused connections under that load. They occur on both versions.

**After this traffic, the 1.0.0 audit chain does not verify.** Concurrent writers (gateway
tasks) forked the hash chain. This is finding V2, fixed in 1.1.0 by writing audit events in
`BEGIN IMMEDIATE` transactions. The 1.1.0 chain verifies.

**How the benchmark changed the gateway.** The first 1.1.0 run handled about half the 1.0.0
throughput: 543 calls/s at 16 clients, p95 36 ms. Profiling showed why. Opening a registry
connection costs about 0.6 ms, because SQLite parses the whole schema, and a 1.1.0 call opened
three: preparation, re-authorization after the call (G13), and audit. The gateway now reuses
connections. It keeps up to 16 idle connections, each tagged with the database file's device
and inode, so a replaced file is never served from a stale connection. Nothing is cached above
SQLite: every call still reads the current sessions, approvals and policy. The regression test
is `reused_registry_connections_see_every_later_change`. The intermediate run is not kept as
evidence. Its figures are quoted here from the run log.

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
| Main process RSS 3 s after launch | 109.5 MiB | 111.0 MiB | median of 3 |
| Main process + WebKit processes | not measured | 189.9 MiB | the WebKit processes started by the launch |
| Spawn to WebKit content process | not measured | 247 ms | proxy for window creation, median of 3 |

The 1.0.0 Studio figures are from the 1.0.0 release run. Studio was not rebuilt at 1.0.0 for
this comparison.

## Studio 2.2.0: native app against the 2.1.0 Tauri app

The same Mac and the same synthetic lab vault (`lab/out/home`). Run with
`python3 lab/bench_studio.py --tauri <2.1.0 app>` (built from the `v2.1.0` tag), using medians. Tauri and gpui-pre come from a 5-run pass. The
renderer comparison comes from a separate 10-run pass, `--runs 10`.

| Metric | Tauri 2.1.0 | Native, gpui-pre (default) | Native, gpui-fast |
|---|---:|---:|---:|
| App binary | 11.7 MiB | 23.6 MiB | 24.9 MiB |
| Startup | 389 ms to the WebKit content process (window created, nothing painted yet) | 190 ms first frame, 213 ms overview ready | 204 ms first frame, 263 ms overview ready |
| Memory 3 s after launch | 108.7 MiB main, **190.5 MiB** with its WebKit processes | **96.6 MiB** (one process) | 99.1 MiB |
| Idle CPU over 5 s | 0.01 s | 0.00 s | 0.07 s |
| Graph layout, 800 edges | in the WebView (d3-force) | 41.6 ms, off the UI thread | same code |

- **Half the memory.** The native app is one process. Tauri needs its WebKit content and
  networking processes as well.
- **Interactive sooner.** The native overview is painted with data in about 0.2 s. For
  Tauri, 0.39 s only gets to a created WebView, before React has loaded.
- **The binary is twice as large.** It carries the Metal renderer, the text shaping and
  PRISM's icon set, which Tauri gets from the system WebView. It is still about 24 MiB.
- **Renderer.** gpui-pre is the default: it matches or beats gpui-fast on every row and
  idles at zero CPU. In the first 5-run pass gpui-fast reached its first frame sooner, but
  the 10-run pass did not repeat that. Both renderers build and pass the same tests in CI.
- **Not measured:**
  - frame times while scrolling large tables or hovering the graph (GPUI has no frame
    timing API we could read from outside);
  - search latency per keystroke;
  - the 60 s idle window the spec suggested (5 s were measured).

## Reading the numbers

- **Interactive queries take single-digit milliseconds** on a 6,000-file, 32,000-occurrence
  inventory, mostly process start. 1.1.0 adds up to a millisecond where it now checks more:
  `validate` and `run` check namespace shares and authorize each reference.
- **An incremental scan costs about 0.35 s whatever changed.** The dependency graph and FTS5
  index are still rebuilt in full after every scan. An incremental index update remains the
  obvious next optimization. It was not needed to meet any 1.1.0 goal, so it was left out.
- **The gateway does more per call and is faster.** 1.1.0 re-authorizes every call after it
  returns, serializes audit writes, and scrubs more encodings. It is still faster than 1.0.0
  sequentially, and four times faster at 16 concurrent clients, because it no longer reopens
  the registry for every step.

## Not measured

- **Studio time to first paint.** It is not instrumented. The startup row measures until the
  WebKit content process exists.
- **Linux performance.** CI runs on Linux, but these numbers are from macOS arm64.
- **Real upstream APIs.** All calls went to loopback mocks.
- **The Keychain identity backend.** It adds a system call per process. Every row uses the
  file backend.
- **Files over 1 MiB.** Discovery skips them by design (`DEFAULT_MAX_FILE_SIZE`).
