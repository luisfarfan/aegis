#!/usr/bin/env bash
# Build the Linux CLI in a pinned official Rust container (native arch of the Docker host).
# Output: target/linux/release/aegis. Run the Linux test suite with: scripts/build-linux.sh test
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=${AEGIS_RUST_IMAGE:-rust:1.94-bookworm}
CMD=${1:-build}
docker run --rm -v "$PWD":/src -w /src -v aegis-cargo-registry:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/src/target/linux "$IMAGE" \
  bash -c "if [ $CMD = test ]; then cargo test --release --locked --workspace --features aegis-cli/aws; else cargo build --release --locked -p aegis-cli --features aws; fi"
