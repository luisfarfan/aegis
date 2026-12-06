#!/usr/bin/env bash
# Provider certification against local equivalents (docs/certification.md, spec §12):
# OpenBao (dev server, KV v2 + database engine) with PostgreSQL for dynamic credentials,
# moto for AWS SSM / Secrets Manager, and the real `sops` + `age` binaries.
#
# Every container shares one network namespace, so each endpoint is on 127.0.0.1 — the
# only plain-HTTP address AEGIS accepts for a provider. Images are pinned by digest;
# `sops` and `age` are downloaded inside the throwaway container and checked against
# pinned SHA-256 sums. All values are synthetic and generated per run.
#
# Usage: lab/providers/run.sh            (needs Docker)
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT="$PWD/lab/out/providers"
mkdir -p "$OUT"
BAO_IMAGE=openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9
PG_IMAGE=postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73
MOTO_IMAGE=motoserver/moto:5.1.18@sha256:c99ea4ab0881e1d95af5601c2cd42ef4dac15eefdf6597532c59d9631068818a
RUST_IMAGE=${AEGIS_LAB_IMAGE:-rust@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85}

# Synthetic lab credentials (not secrets of anything outside these containers).
BAO_TOKEN="lab-root-$(openssl rand -hex 12)"
PG_PASSWORD="lab-pg-$(openssl rand -hex 12)"
NS=aegis-prov-$$

cleanup() { docker rm -f "$NS-bao" "$NS-pg" "$NS-moto" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$NS-bao" --cap-add IPC_LOCK \
  -e BAO_DEV_ROOT_TOKEN_ID="$BAO_TOKEN" -e BAO_DEV_LISTEN_ADDRESS=127.0.0.1:8200 \
  "$BAO_IMAGE" server -dev >/dev/null
docker run -d --name "$NS-pg" --network "container:$NS-bao" \
  -e POSTGRES_PASSWORD="$PG_PASSWORD" "$PG_IMAGE" -c listen_addresses=127.0.0.1 >/dev/null
docker run -d --name "$NS-moto" --network "container:$NS-bao" "$MOTO_IMAGE" -H 127.0.0.1 -p 5000 >/dev/null

docker run --rm --network "container:$NS-bao" \
  -e LAB_BAO_TOKEN="$BAO_TOKEN" -e LAB_PG_PASSWORD="$PG_PASSWORD" \
  -v "$PWD":/src:ro \
  -v aegis-prov-target:/target \
  -v aegis-iso-cargo:/usr/local/cargo/registry \
  -v "$OUT":/out \
  "$RUST_IMAGE" bash /src/lab/providers/certify.sh
echo "evidence: lab/out/providers/providers-local.txt"
