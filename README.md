# AEGIS

**Agent-native secrets & configuration manager. Local-first, open source (Apache-2.0).**

Most secret managers start from the assumption that you already know where your secrets are.
AEGIS starts one step earlier:

> **AEGIS discovers where your secrets are, how they are used, and lets applications and
> AI agents use the resources behind them without ever knowing the credentials.**

- **Discover**: scan the directories you authorize (projects, git worktrees, dotenv files,
  compose, CI workflows, Terraform, CDK, Wrangler, MCP client configs, source references) and
  build an inventory of *names, locations and relationships*. Values are never stored in the
  index; duplicates are detected with keyed HMAC fingerprints.
- **Understand**: who consumes `STRIPE_SECRET_KEY`? Which projects share a value under different
  names? Which references point nowhere? Which variable has different values across worktrees?
  Full-text search plus a dependency graph answer that in milliseconds.
- **Secure**: import values into a local vault encrypted with [age](https://age-encryption.org)
  (post-quantum hybrid recipients). Source files are never modified or deleted.
- **Configure**: declare what a project needs in `aegis.yaml` with `aegis://` references that
  carry their environment. No implicit dev→prod fallback, no ambiguous resolution.
- **Run**: `aegis run -- npm start` injects exactly the resolved environment into one child
  process (no shell, parent env cleared to an allowlist).
- **Broker**: agents call `services_invoke` over MCP; the AEGIS gateway attaches the credential,
  enforces method/path/param allowlists, blocks SSRF and redirects, scrubs echoes of the
  secret, and audits the call. **The agent never receives the credential.**
- **Govern**: deny-by-default policy, short-lived revocable sessions, human approval for agent
  access requests, and a hash-chained audit log.

```text
           you (human)                         AI agent (Claude Code, Codex, …)
               │                                         │ MCP (stdio)
   aegis CLI / AEGIS Studio                         aegis mcp  ── metadata only, no get_secret
               │                                         │ services_invoke
   ┌───────────┴─────────────┐                ┌──────────┴──────────┐
   │ registry.db (SQLite+FTS5)│◄── policy ───►│ aegis gateway (unix │──► upstream API
   │ names, paths, graph,     │   sessions    │ socket, peer-uid)   │   credential added
   │ audit (hash chain)       │               │ attaches credential │   here, scrubbed on
   └───────────┬─────────────┘                └──────────┬──────────┘   the way back
               │                                         │
         vault/ (age-encrypted values, identity in Keychain or a 0600 file)
```

## Status

Version **1.1.0**, hardened after an independent agent review and certified on a synthetic lab
(see [docs/certification.md](docs/certification.md) and
[docs/audit/1.1.0-findings.md](docs/audit/1.1.0-findings.md)). It has **not** had a professional
external security audit. Do not use it as the only protection for critical production secrets
until it has. Read [THREAT_MODEL.md](THREAT_MODEL.md), especially the same-user limits: an agent
running as your user with a shell can read anything your user can, unless you use
[separate-user mode](docs/isolation.md).

## Quick start

```bash
cargo install --path crates/aegis-cli          # or use a release binary (docs/install.md)
aegis init                                      # vault identity in the macOS Keychain (or --backend file)
aegis roots add ~/code                          # authorize a directory; $HOME and / are refused
aegis scan                                      # incremental; values are never indexed
aegis status
aegis search stripe
aegis describe STRIPE_SECRET_KEY                # where it is defined, consumers, value groups
aegis graph impact aegis://payments/production/stripe/secret-key
aegis security                                  # findings, duplicates, conflicts, broken refs
```

Move a project off plain `.env` files ([guide](docs/migration-dotenv.md)):

```bash
aegis import dotenv apps/api/.env --namespace payments --env development   # file is left untouched
aegis bind STRIPE_SECRET_KEY aegis://payments/development/stripe-secret-key   # --namespace maps KEY_NAME to key-name
aegis validate
aegis run -- npm run dev
```

Give an agent brokered access ([guide](docs/agent-integration.md)):

```bash
aegis policy apply examples/policy.yaml
aegis service apply examples/services/openai.yaml
aegis gateway serve &                                   # in its own terminal
export AEGIS_SESSION_TOKEN=$(aegis session create --agent claude-code --ttl 2h --env development)
claude mcp add aegis -- aegis mcp                       # the agent sees metadata and services, never values
```

## Components

| Component | Where | What it does |
|---|---|---|
| Discovery engine | `crates/aegis-core/src/discovery` | Walks authorized roots (no symlink following, `O_NOFOLLOW`, size limits), recognizes 13 file kinds (dotenv and examples, `aegis.yaml`, compose, Dockerfile, MCP configs, Terraform, CDK, CI workflows, Wrangler, SOPS, source references, generic config), classifies variables, raises findings |
| Secret registry | `crates/aegis-core/src/registry` | SQLite + FTS5: machines, repos, worktrees, projects, files, occurrences, secrets, providers, graph edges, sessions, policies, audit |
| Secure storage | `crates/aegis-core/src/vault.rs` | age (PQ hybrid) encrypted, versioned, atomic writes, key rotation |
| Provider adapters | `crates/aegis-core/src/providers` | dotenv, SOPS (metadata), AWS SSM & Secrets Manager, GitHub Actions, Cloudflare Workers, OpenBao — honest capability matrix |
| Configuration resolver | `crates/aegis-core/src/manifest.rs` | `aegis.yaml`: refs, imports/exports, aliases, types, profiles; cycle and ambiguity detection |
| Dependency graph | `crates/aegis-core/src/graph.rs` | impact, duplicates, conflicts, collisions, export |
| Policy engine | `crates/aegis-core/src/policy.rs` | deny by default, deny overrides allow, approvals, TTL caps, test suites |
| Runtime injector | `crates/aegis-core/src/runtime.rs` | `aegis run`: `execvp`, cleared env, profiles, agent guard |
| Agent gateway | `crates/aegis-gateway` | credential broker on a unix socket |
| MCP server | `crates/aegis-mcp` | stdio, MCP 2026-07-28 (stateless) and 2025-11-25/06-18/03-26 |
| CLI | `crates/aegis-cli` | `aegis …` (`--json` everywhere) |
| Studio | `studio/` | Tauri 2 desktop app: overview, search, projects, secrets, graph, providers, sessions, security |
| Audit | `crates/aegis-core/src/audit.rs` | append-only, hash-chained, no values |

## Documentation

- [Install](docs/install.md) · [CLI reference](docs/cli.md) · [MCP server](docs/mcp.md) · [Provider adapters](docs/adapters.md)
- Specs: [aegis.yaml](docs/manifest-spec.md) · [policy](docs/policy-spec.md) · [service manifests](docs/service-spec.md) · [JSON schemas](schemas/)
- Guides: [dotenv migration](docs/migration-dotenv.md) · [agent integration](docs/agent-integration.md) · [agent isolation](docs/isolation.md) · [backup & recovery](docs/backup-recovery.md) · [devices](docs/devices.md) · [REIN contract](docs/rein-contract.md)
- Design: [ARCHITECTURE.md](ARCHITECTURE.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [ADRs](docs/adr/) · [SECURITY.md](SECURITY.md)
- Quality: [certification](docs/certification.md) · [1.1.0 findings](docs/audit/1.1.0-findings.md) · [benchmarks](docs/benchmarks.md) · [repository protection](docs/repository-protection.md) · [naming](docs/naming.md)
- Reports (Spanish): [1.1.0](docs/INFORME-1.1.0.md) · [1.0.0](docs/INFORME-FINAL.md)

## Building from source

Requires Rust ≥ 1.94 (see `rust-toolchain.toml`); Node ≥ 20 for Studio.

```bash
cargo build --release -p aegis-cli --features aws      # target/release/aegis
cargo test --workspace --features aegis-cli/aws
lab/e2e.sh                                              # 20-step certification flow on the synthetic lab
cd studio && npm ci && npx tauri build --bundles app    # AEGIS Studio.app
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
