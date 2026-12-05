# ADR 0010 — Supply-chain policy, MSRV 1.94 and the AWS SDK HTTP stack

Status: accepted · 2026-12-05

## Context
The first `cargo deny check` run reported seven RUSTSEC vulnerabilities (rustls 0.21,
rustls-webpki 0.101, h2 0.3). They came only from the AWS SDK's **legacy** hyper 0.14
connector, which the SDK crates enable through their default `rustls` feature. Fixed releases
of several dependencies also needed a newer compiler than the declared MSRV (1.85). With
Cargo's MSRV-aware resolver (resolver 3), that pinned the vulnerable versions in place.

## Decision
- The AWS SDK crates are used with `default-features = false` and
  `features = ["behavior-version-latest", "default-https-client", "rt-tokio"]`. This keeps
  the modern hyper 1 / rustls 0.23 client and drops the legacy connector.
- The MSRV is raised to **1.94**, the oldest toolchain the patched AWS SDK line supports.
  The toolchain file tracks `stable`.
- `deny.toml` enforces advisories (yanked = deny), a license allowlist (permissive licenses
  plus MPL-2.0), no wildcard dependencies, and crates.io as the only source. Internal crates
  are `publish = false`.
- Unmaintained-only advisories that have no maintained replacement are ignored **by ID, with a
  reason**, and re-reviewed every release: basic-toml (inside age's i18n), pin-utils (AWS
  SDK), zvariant/zbus_names/zvariant_derive (Linux Secret Service via keyring).
- `.gitleaks.toml` allowlists only synthetic canaries (`AEGIS-CANARY-…`), deliberately fake
  detector fixtures, and mock secret *names*.

## Consequences
- `cargo deny check` passes: advisories, bans, licenses, sources.
- Building from source needs Rust ≥ 1.94.
- The Studio Tauri crate (outside the workspace, own lockfile) is checked with
  `cargo deny --manifest-path studio/src-tauri/Cargo.toml --config deny.toml check`. Its
  first run found quick-xml and time advisories, fixed by `cargo update` (Tauri 2.13). The npm
  `@tauri-apps/api` package must stay on the same minor version as the Tauri crate (the Tauri
  CLI refuses to build otherwise). Studio npm dependencies are checked with `npm audit`.
