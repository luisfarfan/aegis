#!/usr/bin/env bash
# Build the Linux CLI in the pinned official Rust container (native arch of the Docker
# host). It is the image the release workflow uses; `package` is meant to reproduce a
# release archive (compare its SHA-256 with the release's SHA256SUMS).
#   scripts/build-linux.sh           # target/linux/release/aegis
#   scripts/build-linux.sh test      # full test suite on Linux
#   scripts/build-linux.sh package   # dist/aegis-<version>-<triple>.tar.gz
set -euo pipefail
cd "$(dirname "$0")/.."
# rust:1.99.1-bookworm (glibc 2.36). Keep in step with .github/workflows/release.yml.
IMAGE=${AEGIS_RUST_IMAGE:-rust@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c}
case ${1:-build} in
  build) RUN="cargo build --release --locked -p aegis-cli --features aws" ;;
  test) RUN="cargo test --release --locked --workspace --features aegis-cli/aws" ;;
  package) RUN="scripts/package.sh" ;;
  *) echo "usage: $0 [build|test|package]"; exit 2 ;;
esac
docker run --rm -v "$PWD":/src -w /src -v aegis-cargo-registry:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/src/target/linux "$IMAGE" bash -c "$RUN"
