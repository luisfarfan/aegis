# Contributing to AEGIS

Thanks for helping. AEGIS protects credentials, so the bar for changes is: **tests first, no
value ever leaves its boundary, and honest documentation**.

## Ground rules

- **Never use real secrets** in code, tests, fixtures, issues or screenshots. Use synthetic
  values shaped like `AEGIS-CANARY-…`. The canary sweep and gitleaks (`.gitleaks.toml`) run in
  CI.
- **Values never reach** logs, errors, `Debug` output, audit details, the registry, MCP output,
  Studio or test snapshots. `SecretValue` prints `[REDACTED]`, and new code must keep it that
  way.
- **Remote connectors stay read-only** unless a maintainer-approved ADR says otherwise, and new
  providers need contract tests against a mock (see `providers/testkit.rs`).
- **No new MCP tool may return a value or execute commands.**
- **Discovery parsers must stay pure.** Never execute, source or evaluate what you parse.
- Security-relevant design changes need an ADR in `docs/adr/` and an update to
  `THREAT_MODEL.md`.

## Development

```bash
cargo build --workspace --features aegis-cli/aws
cargo test --workspace --features aegis-cli/aws
cargo fmt --all && cargo clippy --workspace --all-targets --features aegis-cli/aws -- -D warnings
cargo deny check                             # advisories, licenses, bans, sources
gitleaks git --redact . && gitleaks dir --redact .
lab/e2e.sh --skip-studio                     # 20-step certification flow (needs python3, jq)
cd fuzz && cargo +nightly fuzz run dotenv -- -max_total_time=60
(cd studio && cargo test --workspace --locked)    # Studio: contract, canary, headless walk
```

Agent-facing commands refuse to run when agent markers (`CLAUDECODE`, `CODEX_SANDBOX`, …) are
present. If you develop with a coding agent, run human-only commands with those variables
unset, as `lab/e2e.sh` does.

## Pull requests

- One logical change per PR, with tests. Bugs get a failing test first.
- Update `CHANGELOG.md` under *Unreleased*, and the docs/schemas when a format changes.
  Regenerate `docs/cli-reference.md` with `scripts/gen_cli_docs.py` when the CLI changes.
- CI must be green: fmt, clippy (`-D warnings`), tests on macOS and Linux, cargo-deny,
  gitleaks, Studio lint, tests and bundle.
- By contributing, you agree that your contributions are licensed under Apache-2.0.
