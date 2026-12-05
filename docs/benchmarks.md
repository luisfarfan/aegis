# Benchmarks

Measured on 2026-12-05 with `lab/bench.py --services 1000` (raw output:
[evidence/bench-2026-12-05.json](evidence/bench-2026-12-05.json)). Reproduce with:

```bash
cargo build --release -p aegis-cli --features aws
python3 lab/bench.py --services 1000        # writes lab/out-bench/bench.json
```

**Machine:** Apple M5 Pro (18 cores), 48 GiB RAM, macOS 27.2.1 (arm64), APFS SSD, AEGIS 1.0.0
release build, vault identity in a file (`--backend file`). One machine, one day: treat these
as orders of magnitude, not guarantees.

**Dataset (synthetic):** 1,000 fleet services plus the PROXIMA-, REIN- and FORMA-like projects
and their worktrees. 6,298 files on disk, 4,057 dotenv files. A scan sees 6,092 files (the rest
are in excluded directories such as `node_modules`), indexes 5,069 and records 32,603 variable
occurrences. Final `registry.db`: 13.0 MiB.

**Method:** every row is a real process, timed wall-clock from spawn to exit, so the CLI rows
include process start (about 6 ms). Median and p95 over 20 runs unless noted. Memory is the max
RSS from `wait4(2)`.

## CLI

| Operation | Median | p95 | Max RSS | Notes |
|---|---:|---:|---:|---|
| `aegis version` (CLI start) | 6.1 ms | 7.1 ms | 7.9 MiB | 50 runs |
| `aegis --help` | 5.6 ms | 6.1 ms | 8.0 MiB | 50 runs |
| `aegis scan`, initial | 1,139 ms | n/a | 23.2 MiB | 1 run; parse, fingerprint, graph and FTS5 build |
| `aegis scan`, incremental, no changes | 394 ms | 433 ms | 23.4 MiB | 5 runs |
| `aegis scan`, incremental, 1 file changed | 370 ms | n/a | n/a | 5 runs |
| `aegis search STRIPE_SECRET_KEY` | 6.4 ms | 7.0 ms | 10.4 MiB | FTS5 |
| `aegis search proxima stripe` | 6.3 ms | 7.2 ms | 10.3 MiB | |
| `aegis describe STRIPE_SECRET_KEY` | 7.7 ms | 8.3 ms | 12.6 MiB | 1,000+ occurrences |
| `aegis validate` (resolve `aegis.yaml`) | 9.1 ms | 9.4 ms | 14.8 MiB | 3 vault refs, 1 import, 1 brokered, 3 values |
| `aegis run --dry-run` | 11.1 ms | 12.0 ms | 15.3 MiB | resolve, decrypt and plan the injection |
| `aegis graph impact <ref>` | 8.9 ms | 9.5 ms | 12.3 MiB | |
| `aegis graph duplicates` | 31.6 ms | 38.6 ms | 17.1 MiB | whole inventory |
| `aegis status` | 29.4 ms | 32.7 ms | 12.5 MiB | counts across all tables |

## Agent paths

| Operation | Median | p95 | Memory | Notes |
|---|---:|---:|---:|---|
| `aegis mcp`: spawn to first `server/discover` response | 6.8 ms | n/a | n/a | 1 run |
| MCP `secrets_search` in a persistent session | 6.3 ms | 7.6 ms | 15.5 MiB (max RSS) | 200 calls; policy-filtered |
| Gateway brokered call (unix socket to loopback upstream) | 2.04 ms | 2.54 ms | 17.6 MiB (RSS after 320 calls) | 300 calls; credential attached and response scrubbed |
| Same upstream called directly (baseline) | 0.54 ms | n/a | n/a | 300 calls |
| Gateway overhead (median difference) | 1.5 ms | n/a | n/a | per call: session check, policy, audit write |

## Studio

| Metric | Value | Notes |
|---|---:|---|
| `AEGIS Studio.app` bundle | 7.51 MiB | `npx tauri build --bundles app` (Tauri 2.13; 7.28 MiB with 2.11) |
| App binary | 7.46 MiB | |
| Frontend bundle (`studio/dist`) | 271 KiB | React, d3-force, views |
| Main process RSS 3 s after launch | 109.5 MiB | Tauri 2.11 build; WebKit content processes not included |

## Reading the numbers

- **Interactive queries take single-digit milliseconds** even on a 6,000-file, 32,000-occurrence
  inventory. Most of that time is process start.
- **An incremental scan costs about 0.4 s whatever changed.** Unchanged files are skipped by size,
  mtime and inode. But the dependency graph and the FTS5 index are rebuilt in full after every
  scan, so the no-change and one-file cases cost the same. An incremental index update is the
  obvious next optimization. We have not done it in v1.
- **The gateway adds about 1.5 ms per call on loopback.** Against a real API over the internet,
  that is noise next to network latency.

## Not measured

- **Studio time to first paint** in the native window. We did not instrument it. The process
  starts and stays up, and the Playwright UI tests render every view through the dev bridge, but
  those timings include spawning CLI processes and are not representative.
- **Linux.** All numbers are from macOS arm64.
- **Concurrent load on the gateway.** Calls were sequential. The per-service concurrency limit
  and the per-session rate limit are covered by tests, not benchmarks.
- **Very large single files.** Files over the 1 MiB discovery limit (`DEFAULT_MAX_FILE_SIZE`) are skipped by
  design.
- **The Keychain identity backend.** Unlocking through the macOS Keychain adds a system call per
  process. Every number above uses the file backend.
