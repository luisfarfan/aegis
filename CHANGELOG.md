# Changelog

All notable changes to AEGIS are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html):

- the CLI's command names, flags, `--json` output fields and exit codes;
- the `aegis.yaml`, policy and service manifest formats (schema `version: 1`);
- the MCP tool names and input schemas;
- the gateway socket protocol

are the public interface. A breaking change to any of them requires a new major version.

## [Unreleased]

## [1.0.0] - 2026-12-05

First release. Built and certified on a synthetic lab; **not independently audited** (see
docs/certification.md).

### Added
- **Discovery engine.** Incremental scans of authorized roots: 13 file kinds, git repositories
  and worktrees, symlink-safe walking, size limits, excluded sensitive directories, keyed
  value fingerprints, findings, optional gitleaks integration.
- **Secret registry.** SQLite + FTS5 for inventory, graph, providers, sessions, policies and
  audit. No values stored.
- **Vault.** age (post-quantum hybrid) encrypted, versioned and atomic. Identity in the macOS
  Keychain or a 0600 file. Key rotation and retirement, passphrase-wrapped identity export.
- **Provider adapters.** dotenv, SOPS (metadata), AWS SSM Parameter Store, AWS Secrets
  Manager, GitHub Actions, Cloudflare Workers and OpenBao (KV v2), with a capability matrix.
  Remote adapters are read-only.
- **Configuration resolver.** `aegis.yaml` v1 with `aegis://` references, per-environment
  overrides, imports and exports, aliases, types and profiles. Strict precedence, no
  cross-environment fallback, detection of ambiguity and cycles.
- **Dependency graph.** Impact, duplicates, conflicts, collisions and export.
- **Policy engine.** Deny by default; deny overrides allow; approvals, TTL caps, policy test
  suites and tamper detection.
- **Runtime injector.** `aegis run`: no shell, cleared environment, pinned profiles, guard for
  agent environments.
- **Agent gateway.** Unix-socket credential broker with operation allowlists, anti-SSRF and
  anti-rebinding resolver, no redirects, response scrubbing, rate and concurrency limits,
  audit.
- **MCP server.** Nine metadata-only or brokered tools. MCP 2026-07-28 stateless plus
  2025-11-25/06-18/03-26 legacy handshakes. Output guard.
- **Sessions and access requests.** Hashed tokens, scope, expiry, revocation, human approval.
- **Audit.** Hash-chained, append-only, `aegis audit verify`.
- **Backup and restore.** Encrypted backups without the identity; restore into an empty home.
- **CLI.** `--json` on every command, typed exit codes, shell completions.
- **AEGIS Studio.** Tauri 2 desktop app: overview, search, projects, secrets, dependency graph,
  providers, sessions (revoke/deny), security audit, settings.
- **Certification lab.** Synthetic projects, loopback mocks, a 20-step e2e flow, canary sweep,
  benchmarks, fuzz targets.
