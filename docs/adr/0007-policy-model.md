# ADR 0007 — Policy model: YAML, deny-by-default, deny-overrides, applied copies

Status: accepted · 2026-12-05

## Decision
Policies are YAML documents (`version: 1`), validated against a JSON Schema and semantic
checks, applied with `aegis policy apply` (stores content + SHA-256 in the registry, audited).
Evaluation: default deny; any matching `deny` wins; otherwise a matching `allow` grants,
optionally requiring human approval of an access request and capping session TTL.
Principals are established by mechanism, never by self-description:

| principal | established by |
|---|---|
| `human` | interactive TTY + ability to unlock the vault identity |
| `app` | `aegis run` with a pinned run profile, launched by a human |
| `ci` | session token of kind `ci` (issued by a human, non-interactive) |
| `agent` | session token of kind `agent` (issued by a human) |
| `unknown` | anything else → denied |

Policies are testable: `aegis policy test <cases.yaml>`.
