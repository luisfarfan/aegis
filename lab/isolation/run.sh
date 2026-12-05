#!/usr/bin/env bash
# Separate-user isolation certification (ADR 0014) on Linux, with real OS users in a
# throwaway container: `aegis` (custodian), `agent` (allowed), `intruder` (not allowed).
# Synthetic values only; nothing leaves the container except the evidence file.
#
# Usage: lab/isolation/run.sh            (needs Docker)
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p lab/out/isolation
docker run --rm \
  -v "$PWD":/src:ro \
  -v aegis-iso-target:/target \
  -v aegis-iso-cargo:/usr/local/cargo/registry \
  -v "$PWD/lab/out/isolation":/out \
  "${AEGIS_ISO_IMAGE:-rust@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85}" bash /src/lab/isolation/certify.sh
echo "evidence: lab/out/isolation/isolation-linux.txt"
