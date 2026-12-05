# ADR 0009 — YAML parsing with `serde_norway`

Status: accepted · 2026-12-05

`serde_yaml` is archived/deprecated and `serde_yml` has had soundness advisories.
`serde_norway` is a maintained drop-in fork of `serde_yaml` (MIT/Apache-2.0). Used for
manifests, policies, compose files and GitHub workflows. All YAML input is size-limited
before parsing (default 1 MiB) to bound alias-expansion costs.
