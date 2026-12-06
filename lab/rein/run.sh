#!/usr/bin/env bash
# REIN contract certification (spec §14): a synthetic orchestrator drives three agent runs in
# three git worktrees through docs/rein-contract.md. Synthetic data, loopback only.
# Usage: lab/rein/run.sh [--skip-build]   Evidence: lab/out/rein/evidence/
set -euo pipefail
cd "$(dirname "$0")/../.."
[ "${1:-}" = --skip-build ] || cargo build -q --release -p aegis-cli
OUT=$PWD/lab/out/rein
rm -rf "$OUT" && mkdir -p "$OUT"
python3 lab/rein/orchestrator.py "$PWD/target/release/aegis" "$OUT"
