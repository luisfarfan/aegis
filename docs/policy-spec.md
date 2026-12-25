# Access policy (v1)

The policy decides what **agents, CI jobs and applications** may do. It is YAML, stored and
enforced only after `aegis policy apply <file>`. On apply, AEGIS validates the policy, records
its SHA-256, pins that hash in the registry, and writes a `policy.apply` audit event. When the
policy is loaded, AEGIS re-verifies the hash and refuses a tampered policy (THREAT_MODEL T14).
With no policy applied, everything except the human administrator is denied.

Schema: [`schemas/aegis.policy.v1.schema.json`](../schemas/aegis.policy.v1.schema.json).
Example and test suite: [`examples/policy.yaml`](../examples/policy.yaml) and
[`examples/policy-tests.yaml`](../examples/policy-tests.yaml).

```yaml
version: 1
default: deny
rules:
  - id: agents-call-openai
    effect: allow
    principals: [{kind: agent, name: "claude-*"}]
    operations: [service.invoke]
    services: [openai]
    environments: [development]
    require_approval: true
    max_session_ttl: 2h
  - id: no-production-for-agents
    effect: deny
    principals: [{kind: agent}]
    operations: ["*"]
    environments: [production]
```

## Fields

| Field | Meaning |
|---|---|
| `version` | `1` |
| `default` | `deny` (default) or `allow`. `allow` covers only `inventory.read`, `secret.describe` and `access.request`. Every other operation needs an explicit allow rule. |
| `require_isolation` | `true` refuses every agent request that does not come from another OS user than the owner of `AEGIS_HOME` ([isolation.md](isolation.md)). Default `false`. |
| `rules[].id` | A unique identifier. It appears in decisions and audit entries. |
| `rules[].effect` | `allow` or `deny` |
| `rules[].principals` | `[{kind, name?}]`. `kind` is one of `human`, `app`, `ci`, `agent` or `unknown`. `name` is a glob over the session principal (for example `claude-*`). Allow rules must name principals; a deny rule with no principals applies to everyone. |
| `rules[].operations` | Operations (below), or `*` |
| `rules[].projects`, `environments`, `services`, `secrets`, `providers` | Glob lists. An empty or missing list matches anything. Environments are normalized (`dev` = `development`, …). |
| `rules[].service_operations` | `service.invoke` only: globs over the operation names of the service manifest (for example `[list_*, get_*]`) |
| `rules[].methods` | `service.invoke` only: HTTP methods of the operation (for example `[GET, HEAD]` for read-only access) |
| `rules[].require_approval` | The request must be approved by a human (`aegis access approve`) before it is allowed |
| `rules[].max_session_ttl` | `30m`, `2h`, `1d`, …. Sessions older than this are refused by this rule. |

### Operations

| Operation | Used by |
|---|---|
| `inventory.read` | search, list projects/services, dependencies, validate (MCP and Studio) |
| `secret.describe` | metadata for one reference |
| `secret.read` | reading a value. **Cannot be granted to agents** |
| `secret.write`, `secret.import` | storing values |
| `runtime.inject` | `aegis run` from a non-human session (with an `allow_agents` profile for agents) |
| `service.invoke` | brokered calls through the gateway |
| `access.request` | creating an access request (MCP `secrets_request_access`) |
| `provider.read` | reading values from a remote provider |
| `session.create`, `policy.apply` | reserved for administration |

## Evaluation

For a request `(principal kind and name, operation, project, environment, service, secret, provider)`:

1. **Unknown principals are always denied.** A request without a valid session is unknown.
2. **Deny rules are checked first. Any match denies.** A deny rule constrained on a field still
   applies when the request does not carry that field: a production-deny rule also hides results
   whose environment cannot be determined. An **allow** rule constrained on a field never
   matches a request without that field.
3. **The human administrator** (the local user, outside any session) is allowed unless a deny
   rule matches.
4. Otherwise, the matching allow rules are collected. If any matches, the request is allowed.
   When several match, a rule without `require_approval` is preferred, and the smallest
   `max_session_ttl` among them applies.
5. Otherwise, the `default` applies, with the sensitive-operation exception above.

Session scope is checked **before** the policy. A session created with `--project`, `--env` or
`--service` can never act outside those values, whatever the policy allows. After the policy:

- if the matching rule has `max_session_ttl` and the session is older, the request is denied;
- if it has `require_approval`, the request is denied until an access request for the same
  session, target, operation and environment has been approved and has not expired. For
  `service.invoke`, the approval also has to name the same service operation (and so its
  HTTP method) and the service manifest as it is applied now. Re-applying a changed service
  invalidates its approvals. Approvals expire (`aegis access approve --ttl`, default 1h,
  at most 7d). Approvals from 1.0 have no operation or expiry, and never count.

**Allowed projects.** For `runtime.inject` in development, local or test, a project the owner
allowed (`aegis owner allow`, ADR 0024) is authorized where the policy is silent. A matching
`deny` rule still denies, session scope still applies, and so does the `max_session_ttl` of a
matching allow rule. `max_session_ttl` counts from the last renewal of the session.

## Validation (on apply)

Apply rejects a policy that:

- has an unsupported version, a duplicate rule id, or a rule without operations;
- uses an unknown operation, or an invalid glob or duration;
- has an allow rule without principals;
- **grants `*` to agents or unknown principals**;
- **grants `secret.read` to agents** (use brokered services instead);
- allows `unknown` principals.

## Testing a policy

```bash
aegis policy test examples/policy-tests.yaml --policy examples/policy.yaml   # before applying
aegis policy test my-suite.yaml                                              # against the active policy
```

A suite is a list of `{name, request, expect: allow|deny, expect_approval?}` cases. The command
exits non-zero if any case fails. Run it in CI next to the policy file.
