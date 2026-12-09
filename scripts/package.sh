#!/usr/bin/env bash
# Build the CLI for this host and package it into dist/ as a deterministic archive: the
# same commit, toolchain and platform give the same bytes. It publishes nothing itself;
# .github/workflows/release.yml runs it once per platform for a version tag.
#   scripts/package.sh          # dist/aegis-<version>-<host triple>.tar.gz (+ Studio, if built)
#   scripts/package.sh sums     # dist/SHA256SUMS over the archives in dist/
set -euo pipefail
cd "$(dirname "$0")/.."
V=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
DIST=dist; mkdir -p "$DIST"

if [ "${1:-}" = sums ]; then
  cd "$DIST"; rm -f SHA256SUMS
  if command -v sha256sum >/dev/null; then sha256sum -- * > SHA256SUMS; else shasum -a 256 -- * > SHA256SUMS; fi
  cat SHA256SUMS; exit 0
fi

TRIPLE=$(rustc -vV | sed -n 's/^host: //p')
NAME="aegis-$V-$TRIPLE"
BIN="${CARGO_TARGET_DIR:-target}/release/aegis"
# No build-machine paths in the binary.
export RUSTFLAGS="--remap-path-prefix=$PWD=/aegis --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
cargo build --release --locked -q -p aegis-cli --features aws

d="$DIST/$NAME"; rm -rf "$d" "$d.tar.gz"; mkdir -p "$d/completions" "$d/isolation"
cp "$BIN" "$d/aegis"
cp LICENSE README.md THIRD_PARTY_NOTICES.md CHANGELOG.md SECURITY.md "$d/"
cp lab/isolation/setup-macos.sh lab/isolation/setup-linux.sh "$d/isolation/"
# macOS: the Secure Enclave presence helper of the owner plane (ADR 0019). It must sit next
# to `aegis` (or in /usr/local/bin) for `aegis owner` and Studio to find it.
if [ "$(uname -s)" = Darwin ]; then
  swiftc -O -module-cache-path "${TMPDIR:-/tmp}/aegis-swift-cache" \
    -o "$d/aegis-presence" presence/macos/aegis-presence.swift
fi
# `completions` is a human command: it refuses to run under agent markers.
MARKERS=(AEGIS_SESSION_TOKEN AEGIS_AGENT AI_AGENT CLAUDECODE CLAUDE_CODE_ENTRYPOINT CLAUDE_CODE_SESSION_ID
  CLAUDE_PID CODEX_SANDBOX CODEX_SANDBOX_NETWORK_DISABLED GEMINI_CLI CURSOR_AGENT)
for sh in bash zsh fish; do
  env "${MARKERS[@]/#/-u}" "$BIN" completions "$sh" > "$d/completions/aegis.$sh"
done
# Fixed order, owner, mode and time, and no gzip timestamp.
python3 - "$DIST" "$NAME" <<'PY'
import gzip, sys, tarfile

dist, name = sys.argv[1:]


def norm(t):
    t.uid = t.gid = t.mtime = 0
    t.uname = t.gname = ""
    t.mode = 0o755 if t.isdir() or t.mode & 0o100 else 0o644
    return t


with open(f"{dist}/{name}.tar.gz", "wb") as raw:
    with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
            tar.add(f"{dist}/{name}", arcname=name, filter=norm)
PY
rm -rf "$d"

APP="studio-tauri/src-tauri/target/release/bundle/macos/AEGIS Studio.app"
if [ -d "$APP" ]; then
  ditto -c -k --keepParent "$APP" "$DIST/AEGIS-Studio-$V-$TRIPLE.app.zip"
fi
echo "$DIST/$NAME.tar.gz"
