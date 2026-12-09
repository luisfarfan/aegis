#!/usr/bin/env python3
"""AEGIS benchmarks on a synthetic lab. Loopback only; no real secrets.

Usage: lab/bench.py [--services N] [--runs R] [--out DIR] [--bin PATH] [--no-studio]
Requires target/release/aegis (cargo build --release -p aegis-cli), or --bin to measure
another build (for example the previous release, for a before/after comparison). Writes
DIR/bench.json and prints a Markdown table (copied into docs/benchmarks.md).

Every number is a measurement of a real process on this machine: wall-clock times are
the median (and p95) of R runs; memory is the max RSS reported by wait4(2).
"""
import json
import os
import platform
import shutil
import socket
import sqlite3
import statistics
import subprocess
import sys
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
args = sys.argv[1:]
BIN = os.path.abspath(args[args.index("--bin") + 1]) if "--bin" in args else os.path.join(REPO, "target", "release", "aegis")
N_SERVICES = int(args[args.index("--services") + 1]) if "--services" in args else 1000
RUNS = int(args[args.index("--runs") + 1]) if "--runs" in args else 20
OUT = os.path.abspath(args[args.index("--out") + 1]) if "--out" in args else os.path.join(REPO, "lab", "out-bench")
HOME = os.path.join(OUT, "home")
MARKERS = ["AEGIS_SESSION_TOKEN", "AEGIS_AGENT", "AI_AGENT", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT",
           "CLAUDE_CODE_SESSION_ID", "CLAUDE_PID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED",
           "GEMINI_CLI", "CURSOR_AGENT"]
ENV = {k: v for k, v in os.environ.items() if k not in MARKERS}
ENV["AEGIS_HOME"] = HOME
results = {}


def run(argv, stdin=None, env=None, ok=(0,)):
    """Run once; return (seconds, max_rss_bytes, stdout)."""
    t = time.perf_counter()
    p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env or ENV)
    out, err = p.communicate(stdin)
    dt = time.perf_counter() - t
    # communicate() already reaped the child; RUSAGE_CHILDREN is cumulative, so use a
    # dedicated wait4 path below for memory and keep this for timing.
    if p.returncode not in ok:
        raise SystemExit(f"command failed ({p.returncode}): {argv}\n{err.decode()[:400]}")
    return dt, out


def rss(argv, stdin=None):
    """Max RSS of one run, via wait4 (bytes on macOS, KiB on Linux)."""
    p = subprocess.Popen(argv, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, env=ENV)
    if stdin:
        p.stdin.write(stdin)
        p.stdin.close()
    _, status, ru = os.wait4(p.pid, 0)
    return ru.ru_maxrss if platform.system() == "Darwin" else ru.ru_maxrss * 1024


def bench(name, argv, runs=RUNS, stdin=None, note="", ok=(0,)):
    times = [run(argv, stdin, ok=ok)[0] for _ in range(runs)]
    times.sort()
    r = {"median_ms": round(statistics.median(times) * 1000, 2), "p95_ms": round(times[int(0.95 * (len(times) - 1))] * 1000, 2),
         "runs": runs, "max_rss_mib": round(rss(argv, stdin) / 2**20, 1), "note": note}
    results[name] = r
    print(f"{name:42s} median {r['median_ms']:9.2f} ms  p95 {r['p95_ms']:9.2f} ms  rss {r['max_rss_mib']:6.1f} MiB", flush=True)
    return r


def aegis(*a):
    return [BIN, *a]


def main():
    if not os.path.exists(BIN):
        raise SystemExit("build first: cargo build --release -p aegis-cli")
    shutil.rmtree(OUT, ignore_errors=True)
    subprocess.run([sys.executable, os.path.join(REPO, "lab", "generate.py"), OUT, "--services", str(N_SERVICES)], check=True, stdout=subprocess.DEVNULL)
    code = os.path.join(OUT, "code")
    shared = json.load(open(os.path.join(OUT, "shared.json")))
    files = sum(len(f) for _, _, f in os.walk(code))
    dotenvs = sum(1 for d, _, fs in os.walk(code) for f in fs if f.startswith(".env"))
    results["_lab"] = {"services": N_SERVICES, "files": files, "dotenv_files": dotenvs}
    print(f"lab: {N_SERVICES} services, {files} files, {dotenvs} dotenv files", flush=True)

    run(aegis("init", "--backend", "file"))
    run(aegis("roots", "add", code))
    run(aegis("secret", "put", "aegis://shared/development/llm/api-key"), stdin=shared["llm_dev"].encode())
    # 1.1: a project uses another namespace only after a human share (ADR 0016). The command
    # does not exist on 1.0, where cross-namespace use needed nothing; the result is ignored.
    for ns in ("proxima", "shared"):
        subprocess.run(aegis("secret", "share", ns, "--with", "svc-007"), env=ENV, capture_output=True)
    # a representative manifest: vault refs, an import from a shared project, plain values
    manifest = os.path.join(code, "fleet", "svc-007", "aegis.yaml")
    with open(os.path.join(code, "fleet", "svc-001", "aegis.yaml"), "w") as f:
        f.write("version: 1\nproject: shared-sim\nexports: [SENTRY_DSN]\nconfiguration:\n"
                "  SENTRY_DSN: {ref: aegis://shared/development/sentry/dsn, access: runtime}\n")
    with open(manifest, "w") as f:
        f.write("version: 1\nproject: svc-007\nenvironment: development\nimports: [{path: ../svc-001}]\nconfiguration:\n"
                "  STRIPE_SECRET_KEY: {ref: aegis://proxima/development/stripe/secret-key, access: runtime}\n"
                "  DATABASE_URL: {ref: aegis://proxima/development/db/url, access: runtime}\n"
                "  LLM_API_KEY: {ref: aegis://shared/development/llm/api-key, access: brokered, service: llm-bench}\n"
                "  PORT: {value: 8080, type: port}\n  LOG_LEVEL: {default: info}\n  APP_ENV: {value: development}\n")
    for ref, val in (("aegis://proxima/development/stripe/secret-key", shared.get("stripe_dev", "AEGIS-CANARY-benchstripe01")),
                     ("aegis://proxima/development/db/url", "AEGIS-CANARY-benchdburl0001"),
                     ("aegis://shared/development/sentry/dsn", "AEGIS-CANARY-benchsentry001")):
        run(aegis("secret", "put", ref), stdin=val.encode())

    # ---- CLI start
    bench("cli start (aegis version)", aegis("version"), runs=50)
    bench("cli start (aegis --help)", aegis("--help"), runs=50)

    # ---- scans
    t, out = run(aegis("--json", "scan"))
    first = json.loads(out)
    results["scan initial"] = {"median_ms": round(t * 1000, 1), "runs": 1, "files_seen": first["files_seen"], "new": first["new"],
                               "occurrences": first.get("occurrences"), "note": "includes parsing, fingerprinting, graph and FTS5 index build"}
    print(f"scan initial                               {t*1000:9.1f} ms  ({first['files_seen']} files seen, {first['new']} indexed)", flush=True)
    bench("scan incremental (no changes)", aegis("scan"), runs=5, note="mtime/size/inode short-circuit, graph + index rebuild")
    touched = os.path.join(code, "fleet", "svc-001", ".env")
    times = []
    for i in range(5):
        with open(touched, "a") as f:
            f.write(f"BENCH_FLAG_{i}=1\n")
        times.append(run(aegis("scan"))[0])
    results["scan incremental (1 file changed)"] = {"median_ms": round(statistics.median(times) * 1000, 2), "runs": 5}
    print(f"scan incremental (1 file changed)          median {statistics.median(times)*1000:9.2f} ms", flush=True)
    results["scan rescan max_rss_mib"] = round(rss(aegis("scan")) / 2**20, 1)
    db = os.path.getsize(os.path.join(HOME, "registry.db"))
    results["_registry_db_mib"] = round(db / 2**20, 2)

    # ---- search, describe, resolution, graph
    bench("search STRIPE_SECRET_KEY", aegis("--json", "search", "STRIPE_SECRET_KEY"))
    bench("search fuzzy 'proxima stripe'", aegis("--json", "search", "proxima", "stripe"))
    bench("describe variable", aegis("--json", "describe", "STRIPE_SECRET_KEY"))
    bench("validate (resolve aegis.yaml)", aegis("--json", "validate", "--manifest", manifest), note="3 vault refs, 1 import, 1 brokered entry, 3 plain values")
    bench("run --dry-run (resolve + plan injection)", aegis("--json", "run", "--manifest", manifest, "--dry-run"))
    bench("graph impact (secret ref)", aegis("--json", "graph", "impact", "aegis://proxima/development/stripe/secret-key"))
    bench("graph duplicates", aegis("--json", "graph", "duplicates"))
    bench("status / overview", aegis("--json", "status"))

    # ---- MCP: one persistent stdio session, many calls (what an agent actually does)
    policy = os.path.join(OUT, "bench-policy.yaml")
    with open(policy, "w") as f:
        f.write("""version: 1
default: deny
rules:
  - id: bench-agent
    effect: allow
    principals: [{kind: agent, name: "bench-*"}]
    operations: [inventory.read, secret.describe, service.invoke]
    environments: [development]
""")
    run(aegis("policy", "apply", policy))
    token = run(aegis("session", "create", "--agent", "bench-agent", "--ttl", "1h", "--env", "development"))[1].decode().strip()
    mcp_bench(token)

    # ---- concurrent CLI readers (WAL: readers do not block each other)
    parallel_cli_bench()

    # ---- gateway: brokered call overhead vs a direct call to the same loopback upstream,
    # then concurrent clients, then what that traffic costs in SQLite and audit
    gateway_bench(token, shared)

    # ---- audit chain verification over everything recorded so far
    db_path = os.path.join(HOME, "registry.db")
    n_audit = audit_count(db_path)
    code = subprocess.run(aegis("audit", "verify"), env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    bench("audit verify", aegis("audit", "verify"), runs=5, note=f"{n_audit} events", ok=(0, 1))
    results["audit verify"].update(events=n_audit, chain_valid=code == 0)
    c = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        audit_bytes = c.execute("SELECT sum(pgsize) FROM dbstat WHERE name IN ('audit', 'audit_action')").fetchone()[0]
    finally:
        c.close()
    results["audit storage"] = {"events": n_audit, "bytes": audit_bytes, "bytes_per_event": round(audit_bytes / n_audit, 1),
                                "mib_per_100k_events": round(audit_bytes / n_audit * 100_000 / 2**20, 1),
                                "registry_db_mib_at_end": round(os.path.getsize(db_path) / 2**20, 2)}
    print(f"audit storage                              {audit_bytes / n_audit:.0f} bytes/event "
          f"(~{results['audit storage']['mib_per_100k_events']} MiB per 100k events)", flush=True)
    if code != 0:
        print(f"audit verify: the chain does NOT verify after concurrent writers (exit {code})", flush=True)

    # ---- Studio
    if "--no-studio" not in args:
        studio_bench()

    results["_machine"] = {"os": platform.platform(), "machine": platform.machine(), "cpu_count": os.cpu_count(),
                           "aegis": run(aegis("version"))[1].decode().strip()}
    with open(os.path.join(OUT, "bench.json"), "w") as f:
        json.dump(results, f, indent=2)
    print(f"\nwrote {os.path.join(OUT, 'bench.json')}")


def mcp_bench(token):
    env = dict(ENV, AEGIS_SESSION_TOKEN=token, AEGIS_AGENT="bench-agent")
    t0 = time.perf_counter()
    p = subprocess.Popen(aegis("mcp"), stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env, text=True)
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}

    def rpc(i, method, params):
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": {**params, "_meta": meta}}) + "\n")
        p.stdin.flush()
        return json.loads(p.stdout.readline())

    rpc(0, "server/discover", {})
    first = time.perf_counter() - t0
    rpc(1, "tools/list", {})
    times = []
    for i in range(200):
        t = time.perf_counter()
        r = rpc(10 + i, "tools/call", {"name": "secrets_search", "arguments": {"query": "STRIPE_SECRET_KEY", "limit": 20}})
        times.append(time.perf_counter() - t)
        assert not r["result"]["isError"], r
    p.stdin.close()
    _, _, ru = os.wait4(p.pid, 0)
    times.sort()
    results["mcp first response (spawn + server/discover)"] = {"median_ms": round(first * 1000, 2), "runs": 1}
    results["mcp secrets_search (persistent session)"] = {"median_ms": round(statistics.median(times) * 1000, 3),
                                                          "p95_ms": round(times[int(0.95 * 199)] * 1000, 3), "runs": 200,
                                                          "max_rss_mib": round((ru.ru_maxrss if platform.system() == "Darwin" else ru.ru_maxrss * 1024) / 2**20, 1)}
    print(f"mcp first response                         {first*1000:9.2f} ms")
    r = results["mcp secrets_search (persistent session)"]
    print(f"mcp secrets_search (persistent session)    median {r['median_ms']:9.3f} ms  p95 {r['p95_ms']:9.3f} ms  rss {r['max_rss_mib']} MiB", flush=True)


def gateway_bench(token, shared):
    mocks = subprocess.Popen([sys.executable, os.path.join(REPO, "lab", "mocks.py"), OUT], stdout=subprocess.PIPE, text=True)
    gw = None
    try:
        ports = json.loads(mocks.stdout.readline())
        svc = os.path.join(OUT, "bench-service.yaml")
        with open(svc, "w") as f:
            f.write(f"""version: 1
name: llm-bench
base_url: http://127.0.0.1:{ports['llm']}
environment: development
allow_private_network: true
allow_insecure_http: true
credential: {{ ref: "aegis://shared/development/llm/api-key", scheme: bearer }}
limits: {{ requests_per_minute: 100000, concurrency: 16 }}
operations:
  list_models: {{ method: GET, path: /v1/models }}
""")
        run(aegis("service", "apply", svc))
        sock = os.path.join(HOME, "run", "gateway.sock")
        gw = subprocess.Popen(aegis("gateway", "serve"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV)
        for _ in range(100):
            if os.path.exists(sock):
                break
            time.sleep(0.05)

        def invoke():
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(sock)
            s.sendall((json.dumps({"session_token": token, "service": "llm-bench", "operation": "list_models"}) + "\n").encode())
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
            s.close()
            r = json.loads(buf)
            assert r.get("ok"), r
            assert shared["llm_dev"] not in buf.decode()
            return r

        import urllib.request

        def direct():
            req = urllib.request.Request(f"http://127.0.0.1:{ports['llm']}/v1/models", headers={"Authorization": "Bearer " + shared["llm_dev"]})
            urllib.request.urlopen(req).read()

        for _ in range(20):
            invoke()
            direct()
        g, d = [], []
        for _ in range(300):
            t = time.perf_counter(); invoke(); g.append(time.perf_counter() - t)
            t = time.perf_counter(); direct(); d.append(time.perf_counter() - t)
        g.sort(); d.sort()
        gw_rss = int(subprocess.run(["ps", "-o", "rss=", "-p", str(gw.pid)], capture_output=True, text=True).stdout.strip() or 0) * 1024
        results["gateway brokered call (unix socket → loopback upstream)"] = {
            "median_ms": round(statistics.median(g) * 1000, 3), "p95_ms": round(g[int(0.95 * 299)] * 1000, 3), "runs": 300,
            "rss_after_mib": round(gw_rss / 2**20, 1)}
        results["direct call to the same upstream (baseline)"] = {"median_ms": round(statistics.median(d) * 1000, 3), "p95_ms": round(d[int(0.95 * 299)] * 1000, 3), "runs": 300}
        ov = (statistics.median(g) - statistics.median(d)) * 1000
        results["gateway overhead (median)"] = {"median_ms": round(ov, 3)}
        print(f"gateway brokered call                      median {statistics.median(g)*1000:9.3f} ms  p95 {g[int(0.95*299)]*1000:9.3f} ms  rss {gw_rss/2**20:.1f} MiB")
        print(f"direct call baseline                       median {statistics.median(d)*1000:9.3f} ms   overhead {ov:.3f} ms", flush=True)

        # concurrent clients: each thread makes CALLS brokered calls on its own connections
        db_path = os.path.join(HOME, "registry.db")
        calls = 100
        for clients in (1, 4, 16):
            lat, errors = [], []
            lock = threading.Lock()

            def worker():
                mine = []
                for _ in range(calls):
                    t = time.perf_counter()
                    try:
                        invoke()
                    except Exception as e:  # noqa: BLE001 - recorded, not hidden
                        errors.append(repr(e)[:120])
                        continue
                    mine.append(time.perf_counter() - t)
                with lock:
                    lat.extend(mine)

            a0, b0 = audit_count(db_path), db_bytes(db_path)
            t0 = time.perf_counter()
            ts = [threading.Thread(target=worker) for _ in range(clients)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            wall = time.perf_counter() - t0
            lat.sort()
            a1, b1 = audit_count(db_path), db_bytes(db_path)
            n = len(lat)
            results[f"gateway concurrent clients={clients}"] = {
                "calls": clients * calls, "ok": n, "errors": len(errors), "first_errors": errors[:3],
                "throughput_per_s": round(n / wall, 1), "median_ms": round(statistics.median(lat) * 1000, 3) if lat else None,
                "p95_ms": round(lat[int(0.95 * (n - 1))] * 1000, 3) if lat else None,
                "audit_events_added": a1 - a0, "db_bytes_added": b1 - b0}
            print(f"gateway {clients:2d} clients x {calls} calls        {n / wall:8.1f} calls/s  p95 "
                  f"{results[f'gateway concurrent clients={clients}']['p95_ms']} ms  errors {len(errors)}  "
                  f"audit +{a1 - a0}  db +{(b1 - b0) / 1024:.0f} KiB", flush=True)
        gw_rss = int(subprocess.run(["ps", "-o", "rss=", "-p", str(gw.pid)], capture_output=True, text=True).stdout.strip() or 0) * 1024
        results["gateway rss after concurrency"] = {"mib": round(gw_rss / 2**20, 1)}
        total_calls = sum(results[f"gateway concurrent clients={c}"]["ok"] for c in (1, 4, 16))
        added = sum(results[f"gateway concurrent clients={c}"]["db_bytes_added"] for c in (1, 4, 16))
        events = sum(results[f"gateway concurrent clients={c}"]["audit_events_added"] for c in (1, 4, 16))
        results["audit growth"] = {"calls": total_calls, "events": events,
                                   "events_per_call": round(events / max(total_calls, 1), 2),
                                   "wal_and_db_bytes_per_call": round(added / max(total_calls, 1), 1),
                                   "note": "registry.db + WAL growth during the run: mostly WAL churn, checkpointed later; "
                                           "see 'audit storage' for the durable size"}
    finally:
        if gw:
            gw.terminate()
        mocks.terminate()


def audit_count(db_path):
    """Audit rows, read through a read-only SQLite connection (metadata only)."""
    c = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        return c.execute("SELECT count(*) FROM audit").fetchone()[0]
    finally:
        c.close()


def db_bytes(db_path):
    return sum(os.path.getsize(db_path + x) for x in ("", "-wal") if os.path.exists(db_path + x))


def parallel_cli_bench():
    """N concurrent `aegis search` processes against one registry: wall time for all of them."""
    argv = aegis("--json", "search", "STRIPE_SECRET_KEY")
    for n in (1, 8, 32):
        walls = []
        for _ in range(5):
            t = time.perf_counter()
            ps = [subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV) for _ in range(n)]
            codes = [p.wait() for p in ps]
            walls.append(time.perf_counter() - t)
            if any(codes):
                raise SystemExit(f"parallel search failed: {codes}")
        results[f"parallel search x{n}"] = {"median_wall_ms": round(statistics.median(walls) * 1000, 1), "runs": 5}
        print(f"parallel search x{n:<3d}                      wall {statistics.median(walls) * 1000:9.1f} ms", flush=True)


def webkit_pids():
    if platform.system() != "Darwin":
        return set()
    out = subprocess.run(["pgrep", "-f", "com.apple.WebKit"], capture_output=True, text=True).stdout.split()
    return {int(x) for x in out}


def rss_of(pid):
    return int(subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True).stdout.strip() or 0) * 1024


def studio_bench():
    app = os.path.join(REPO, "studio-tauri", "src-tauri", "target", "release", "bundle", "macos", "AEGIS Studio.app", "Contents", "MacOS", "aegis-studio")
    dist = os.path.join(REPO, "studio-tauri", "dist")
    if os.path.isdir(dist):
        size = sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(dist) for f in fs)
        results["studio frontend bundle (dist)"] = {"kib": round(size / 1024, 1)}
    if os.path.exists(app):
        results["studio app binary"] = {"mib": round(os.path.getsize(app) / 2**20, 2)}
        # process start to a stable RSS; time-to-first-paint of the native window is not
        # instrumented (see docs/benchmarks.md, limitations)
        # Startup proxy: spawn until the WebKit content process for the window exists. The
        # WebKit processes are launched by the system (not children of the app), so they are
        # found as WebKit processes that did not exist before the launch.
        starts, mains, totals, alive = [], [], [], True
        for _ in range(3):
            before = webkit_pids()
            t0 = time.perf_counter()
            p = subprocess.Popen([app], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV)
            new = set()
            while time.perf_counter() - t0 < 15 and not new:
                new = webkit_pids() - before
                time.sleep(0.01)
            if new:
                starts.append(time.perf_counter() - t0)
            time.sleep(3)
            alive = alive and p.poll() is None
            new = webkit_pids() - before
            m = rss_of(p.pid)
            mains.append(m)
            totals.append(m + sum(rss_of(x) for x in new))
            p.terminate()
            p.wait()
            time.sleep(1)
        results["studio startup (spawn to WebKit content process)"] = {
            "median_ms": round(statistics.median(starts) * 1000, 1) if starts else None, "runs": len(starts),
            "note": "proxy for window creation; first paint is not instrumented"}
        results["studio app process after 3 s"] = {"alive": alive, "rss_mib": round(statistics.median(mains) / 2**20, 1),
                                                   "with_webkit_mib": round(statistics.median(totals) / 2**20, 1),
                                                   "note": "main process, and main plus the WebKit processes it started"}
        print(f"studio app: alive={alive} start {results['studio startup (spawn to WebKit content process)']['median_ms']} ms "
              f"rss main {statistics.median(mains)/2**20:.1f} MiB, with WebKit {statistics.median(totals)/2**20:.1f} MiB")


if __name__ == "__main__":
    main()
