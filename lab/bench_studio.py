#!/usr/bin/env python3
"""AEGIS Studio before/after: the Tauri app (2.1.0) against the native app on gpui-pre and
gpui-fast, on the synthetic lab vault. No real secrets; Studio only reads metadata here.

Usage: lab/bench_studio.py [--home AEGIS_HOME] [--runs R] [--out FILE]
         [--tauri APP] [--native APP_BINARY] [--native-fast APP_BINARY]

Every number is a measurement of a real process on this machine:
- size: the app binary and, for an .app, the whole bundle;
- startup: native apps print first-frame and overview-ready times themselves (`--bench`);
  the Tauri app is measured, as in lab/bench.py, from spawn to its WebKit content process;
- memory: RSS 3 s after launch (for Tauri, plus the WebKit processes it started);
- idle CPU: CPU seconds used during 5 s of idling after that.
Medians of R runs. Writes JSON to --out and prints a Markdown table.
"""
from typing import Callable
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
args = sys.argv[1:]


def opt(name: str, default: str) -> str:
    return args[args.index(name) + 1] if name in args else default


HOME = os.path.abspath(opt("--home", os.path.join(REPO, "lab", "out", "home")))
RUNS = int(opt("--runs", "5"))
OUT = opt("--out", os.path.join(REPO, "lab", "out-bench", "studio.json"))
# The 2.1.0 Tauri app, built from the v2.1.0 tag (its source left the tree in 2.2.0).
TAURI = opt("--tauri", os.path.join(REPO, "lab", "out-bench", "tauri-2.1.0", "AEGIS Studio.app"))
NATIVE = opt("--native", os.path.join(REPO, "studio", "target", "release", "aegis-studio"))
FAST = opt("--native-fast", os.path.join(REPO, "studio", "target", "fast", "release", "aegis-studio"))
MARKERS = ["AEGIS_SESSION_TOKEN", "AEGIS_AGENT", "AI_AGENT", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT",
           "CLAUDE_CODE_SESSION_ID", "CLAUDE_PID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED",
           "GEMINI_CLI", "CURSOR_AGENT"]
CONFIG = tempfile.mkdtemp(prefix="studio-bench-")
ENV = {k: v for k, v in os.environ.items() if k not in MARKERS}
ENV.update(AEGIS_HOME=HOME, AEGIS_STUDIO_CONFIG=os.path.join(CONFIG, "settings.toml"))


def ps(pid: int, field: str) -> str:
    out = subprocess.run(["ps", "-o", f"{field}=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return out


def rss(pid: int) -> int:
    v = ps(pid, "rss")
    return int(v) * 1024 if v else 0


def cpu_seconds(pid: int) -> float:
    v = ps(pid, "time")  # [[dd-]hh:]mm:ss.cc
    if not v:
        return 0.0
    parts = v.replace("-", ":").split(":")
    secs = 0.0
    for p in parts:
        secs = secs * 60 + float(p)
    return secs


def webkit_pids() -> set[int]:
    out = subprocess.run(["pgrep", "-f", "com.apple.WebKit"], capture_output=True, text=True).stdout.split()
    return {int(x) for x in out}


def size_of(path: str) -> int:
    if os.path.isdir(path):
        return sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(path) for f in fs)
    return os.path.getsize(path)


def idle_and_memory(p: subprocess.Popen, extra: Callable[[], set[int]] = set) -> tuple[bool, int, int, float]:
    time.sleep(3)
    alive = p.poll() is None
    main = rss(p.pid)
    others = extra()
    total = main + sum(rss(x) for x in others)
    c0 = cpu_seconds(p.pid) + sum(cpu_seconds(x) for x in others)
    time.sleep(5)
    c1 = cpu_seconds(p.pid) + sum(cpu_seconds(x) for x in others)
    return alive, main, total, c1 - c0


def native(binary: str) -> dict:
    first, ready, mains, cpus, alive = [], [], [], [], True
    for _ in range(RUNS):
        out = subprocess.run([binary, "--bench"], capture_output=True, text=True, env=ENV, timeout=60).stdout
        line = next((l for l in out.splitlines() if l.startswith("{")), None)
        if line:
            j = json.loads(line)
            first.append(j["first_frame_ms"])
            ready.append(j["overview_ready_ms"])
        p = subprocess.Popen([binary], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV)
        a, m, _, c = idle_and_memory(p)
        alive &= a
        mains.append(m)
        cpus.append(c)
        p.terminate()
        p.wait()
        time.sleep(1)
    return {
        "binary_mib": round(size_of(binary) / 2**20, 2),
        "first_frame_ms": round(statistics.median(first), 1) if first else None,
        "overview_ready_ms": round(statistics.median(ready), 1) if ready else None,
        "rss_mib": round(statistics.median(mains) / 2**20, 1),
        "rss_total_mib": round(statistics.median(mains) / 2**20, 1),
        "idle_cpu_s_per_5s": round(statistics.median(cpus), 3),
        "alive": alive,
        "runs": RUNS,
    }


def tauri(app: str) -> dict:
    binary = os.path.join(app, "Contents", "MacOS", "aegis-studio")
    starts, mains, totals, cpus, alive = [], [], [], [], True
    for _ in range(RUNS):
        before = webkit_pids()
        t0 = time.perf_counter()
        p = subprocess.Popen([binary], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV)
        new = set()
        while time.perf_counter() - t0 < 15 and not new:
            new = webkit_pids() - before
            time.sleep(0.005)
        if new:
            starts.append((time.perf_counter() - t0) * 1000)
        a, m, t, c = idle_and_memory(p, lambda: webkit_pids() - before)
        alive &= a
        mains.append(m)
        totals.append(t)
        cpus.append(c)
        p.terminate()
        p.wait()
        time.sleep(1)
    return {
        "binary_mib": round(size_of(binary) / 2**20, 2),
        "bundle_mib": round(size_of(app) / 2**20, 2),
        "spawn_to_webkit_ms": round(statistics.median(starts), 1) if starts else None,
        "rss_mib": round(statistics.median(mains) / 2**20, 1),
        "rss_total_mib": round(statistics.median(totals) / 2**20, 1),
        "idle_cpu_s_per_5s": round(statistics.median(cpus), 3),
        "alive": alive,
        "runs": RUNS,
    }


def main() -> None:
    if not os.path.exists(os.path.join(HOME, "registry.db")):
        raise SystemExit(f"no lab vault at {HOME} (run lab/e2e.sh first)")
    results = {}
    if os.path.exists(TAURI):
        results["tauri 2.1.0"] = tauri(TAURI)
    if os.path.exists(NATIVE):
        results["native gpui-pre"] = native(NATIVE)
    if os.path.exists(FAST):
        results["native gpui-fast"] = native(FAST)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        json.dump(results, f, indent=2)
    cols = list(results)
    rows = [
        ("App binary (MiB)", "binary_mib"),
        ("First frame (ms)", "first_frame_ms"),
        ("Overview ready (ms)", "overview_ready_ms"),
        ("Spawn to WebKit content process (ms)", "spawn_to_webkit_ms"),
        ("Main process RSS at 3 s (MiB)", "rss_mib"),
        ("With helper processes (MiB)", "rss_total_mib"),
        ("Idle CPU over 5 s (s)", "idle_cpu_s_per_5s"),
    ]
    print("| Metric | " + " | ".join(cols) + " |")
    print("|---|" + "---:|" * len(cols))
    for label, key in rows:
        print(f"| {label} | " + " | ".join(str(results[c].get(key, "—") if results[c].get(key) is not None else "—") for c in cols) + " |")


if __name__ == "__main__":
    main()
