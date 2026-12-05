# ADR 0001 — Rust modular monolith in a Cargo workspace

Status: accepted · 2026-12-05

## Context
AEGIS needs a CLI, an MCP server, a credential gateway and a desktop app that share the same
domain logic. The requirements forbid microservices and duplicated logic.

## Decision
One Cargo workspace with four crates:

| crate | responsibility |
|---|---|
| `aegis-core` | domain model, registry (SQLite), discovery, resolver, graph, policy, sessions, audit, vault, providers |
| `aegis-gateway` | credential broker (unix-socket server + client), outbound HTTP hardening |
| `aegis-mcp` | MCP stdio server (tools only) |
| `aegis-cli` | the `aegis` binary; wires everything together |

Studio (`studio/src-tauri`) depends on `aegis-core` directly; there is no local HTTP API.
The 13 logical modules of the spec map to Rust modules inside these crates (see ARCHITECTURE.md).

## Consequences
* Single binary distribution for CLI + MCP + gateway (`aegis mcp`, `aegis gateway serve`).
* Network-heavy dependencies (reqwest, AWS SDK) are kept out of Studio by cargo features.
