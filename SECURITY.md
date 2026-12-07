# Security policy

AEGIS handles credentials. We treat security reports as the highest-priority work.

## Supported versions

| Version | Supported |
|---|---|
| 1.1.x | yes |
| 1.0.x | no (never published; upgrade to 1.1) |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

- Use the repository's private vulnerability reporting ("Report a vulnerability" under the
  Security tab), or
- email the maintainers at the address listed in the repository profile, with "AEGIS security"
  in the subject.

Include the version (`aegis version`), your OS, steps to reproduce, and the impact you
observed. **Never include real secrets in a report.** Use values like `AEGIS-CANARY-…`, as the
test suite does.

We aim to acknowledge reports within 3 working days and to agree a disclosure timeline with
you, normally at most 90 days. We credit reporters who want to be credited.

## Scope

In scope: anything that lets an agent, an MCP client or a process without the vault identity
obtain a secret value, bypass policy, session scope or approval, reach an undeclared
destination through the gateway, tamper with the audit chain undetected, or find a value in
logs, errors, the registry, MCP output, backups or Studio.

Known limits are documented in [THREAT_MODEL.md](THREAT_MODEL.md) and are not vulnerabilities
by themselves. The main one: **a process running as the same OS user with the identity file
readable can read secrets** (A1). Reports showing a practical bypass of a documented mitigation
are welcome.

## Status of assurance

AEGIS 1.1.0 has automated tests, fuzzing, dependency auditing, a synthetic end-to-end
certification (docs/certification.md), and a review by independent AI agents that were kept
separate from the implementer (docs/audit/1.1.0-findings.md). That review is **not** a
professional external audit, and AEGIS **has not been professionally audited**. Until it
has, do not rely on it as the only control protecting critical production secrets.

## Hardening checklist for users

- Run AEGIS in separate-user mode (docs/isolation.md) and set `require_isolation: true` in
  the policy before giving agents access to anything that matters. The keychain backend
  protects the identity at rest; it does not isolate agents running as your user.
- Give agents short sessions (`--ttl`), scoped with `--project`, `--env` and `--service`.
- Keep `require_approval: true` on agent rules that invoke services with side effects.
- Run `aegis audit verify` and `aegis doctor` regularly.
- Store backups and identity exports separately. A backup is useless without the identity.
