# ADR 0008 — AEGIS Studio: Tauri 2 + React + TypeScript (Vite), no local HTTP API

Status: superseded by ADR 0022 (2.2) · accepted 2026-12-05

## Decision
Tauri 2 shell calling `aegis-core` through typed `#[tauri::command]`s. Frontend: React 19 +
TypeScript + Vite, no UI kit (own design system), `d3-force` for the graph layout only.
Capabilities: `core:default` only. No shell, fs, http or opener plugins. Strict CSP.
v1 does not implement secret reveal in Studio (no command returns values).

## Testing
The frontend talks to an `api` module. In the Tauri build it uses `invoke`; for automated
UI tests (Playwright) a test bridge implements the same commands by calling the real
`aegis` CLI with `--json` against the certification lab, so UI tests exercise real data.
