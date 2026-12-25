#!/usr/bin/env python3
"""Regenerate docs/cli-reference.md from the binary's own --help output (never hand-edited)."""
import os
import re
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "target", "release", "aegis")
ENV = {k: v for k, v in os.environ.items() if k not in ("AEGIS_SESSION_TOKEN", "AEGIS_AGENT", "AI_AGENT", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SESSION_ID", "CLAUDE_PID", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED", "GEMINI_CLI", "CURSOR_AGENT", "AEGIS_HOME")}


def help_of(path):
    return subprocess.run([BIN, *path, "--help"], capture_output=True, text=True, env=ENV).stdout


def subcommands(text):
    m = re.search(r"Commands:\n(.*?)\n\n", text, re.S)
    if not m:
        return []
    return [l.split()[0] for l in m.group(1).splitlines() if re.match(r"  \S", l) and l.split()[0] != "help"]


out = ["# CLI reference", "", "Generated from `aegis --help` by `scripts/gen_cli_docs.py`. Do not edit by hand.",
       "For task-oriented usage see [cli.md](cli.md).", ""]


def walk(path):
    text = help_of(path)
    out.extend([f"{'#' * min(len(path) + 1, 4)} `aegis {' '.join(path)}`".replace("aegis `", "aegis`"), "", "```text", text.rstrip(), "```", ""])
    for s in subcommands(text):
        walk([*path, s])


walk([])
open(os.path.join(REPO, "docs", "cli-reference.md"), "w").write("\n".join(out))
print(sum(1 for l in out if l.startswith("#")) - 1, "sections")
