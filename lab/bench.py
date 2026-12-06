#!/usr/bin/env python3
"""AEGIS benchmarks on a synthetic lab. Loopback only; no real secrets.

Usage: lab/bench.py [--services N] [--runs R] [--out DIR]
Requires target/release/aegis (cargo build --release -p aegis-cli). Writes
DIR/bench.json and prints a Markdown table (copied into docs/benchmarks.md).

Every number is a measurement of a real process on this machine: wall-clock times are
the median (and p95) of R runs; memory is the max RSS reported by wait4(2).
"""
import json
import os
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(REPO, "target", "release", "aegis")
args = sys.argv[1:]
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

    # ---- gateway: brokered call overhead vs a direct call to the same loopback upstream
    gateway_bench(token, shared)

    # ---- Studio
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
    finally:
        if gw:
            gw.terminate()
        mocks.terminate()


def studio_bench():
    app = os.path.join(REPO, "studio", "src-tauri", "target", "release", "bundle", "macos", "AEGIS Studio.app", "Contents", "MacOS", "aegis-studio")
    dist = os.path.join(REPO, "studio", "dist")
    if os.path.isdir(dist):
        size = sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(dist) for f in fs)
        results["studio frontend bundle (dist)"] = {"kib": round(size / 1024, 1)}
    if os.path.exists(app):
        results["studio app binary"] = {"mib": round(os.path.getsize(app) / 2**20, 2)}
        # process start to a stable RSS; time-to-first-paint of the native window is not
        # instrumented (see docs/benchmarks.md, limitations)
        p = subprocess.Popen([app], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV)
        time.sleep(3)
        alive = p.poll() is None
        r = int(subprocess.run(["ps", "-o", "rss=", "-p", str(p.pid)], capture_output=True, text=True).stdout.strip() or 0) * 1024
        p.terminate()
        results["studio app process after 3 s"] = {"alive": alive, "rss_mib": round(r / 2**20, 1), "note": "main process only; WebKit content processes not included"}
        print(f"studio app: alive={alive} rss={r/2**20:.1f} MiB (main process)")


if __name__ == "__main__":
    main()
