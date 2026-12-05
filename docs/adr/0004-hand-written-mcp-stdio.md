# ADR 0004 — Hand-written MCP stdio server (tools only), dual-era protocol support

Status: accepted · 2026-12-05

## Context
MCP's current revision is **2026-07-28** (stateless: per-request
`_meta["io.modelcontextprotocol/protocolVersion"]`, mandatory `server/discover`,
`initialize` removed). Deployed clients (Claude Code, Codex) still widely speak the
handshake revisions (2025-11-25, 2025-06-18, 2025-03-26). The official Rust SDK (`rmcp`)
pulls in a large async/macro surface and its API changes frequently.

## Decision
Implement the stdio transport and the five methods we need by hand
(`initialize`, `notifications/initialized`, `ping`, `server/discover`, `tools/list`,
`tools/call`) on top of `serde_json`: ~600 lines, fully under test, strict JSON Schemas
(`additionalProperties: false`) validated server-side. Supported versions:
`2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26`. Unsupported version →
`-32022` (2026) / `-32602` (legacy) with `data.supported`.

## Consequences
Small attack surface and no SDK churn. We own protocol conformance; it is covered by
`crates/aegis-mcp/tests/protocol.rs`. Revisit when `rmcp` stabilizes.
