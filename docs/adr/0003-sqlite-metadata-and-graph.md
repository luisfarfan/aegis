# ADR 0003 — SQLite (bundled, FTS5) for metadata, search and the dependency graph

Status: accepted · 2026-12-05

## Decision
`rusqlite` with the `bundled` feature (SQLite compiled in, FTS5 enabled). WAL mode,
`foreign_keys=ON`, `secure_delete=ON`. The dependency graph is materialized in an `edges`
table (`confirmed`/`inferred`) and queried with recursive CTEs. No graph database.

The database stores **no secret values** and no plain hashes of values. Dedup uses
HMAC-SHA256 fingerprints with a vault-protected key (ADR 0006). The file is created 0600
inside a 0700 `AEGIS_HOME` because names and paths are themselves sensitive.

## Alternatives rejected
SQLCipher (adds a key-management problem for data that is not secret-grade; OS file
permissions + no values stored is the chosen control), PostgreSQL (violates local-first).
