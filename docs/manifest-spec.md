# `aegis.yaml`: project configuration manifest (v1)

`aegis.yaml` declares **what configuration a project needs**, not the values themselves. It
lives at the project root, is safe to commit, and is read by `aegis validate`, `aegis run`,
`aegis example`, the MCP `secrets_validate_env` tool and the dependency graph. A JSON Schema is
in [`schemas/aegis.manifest.v1.schema.json`](../schemas/aegis.manifest.v1.schema.json).

```yaml
version: 1
project: payments-api
environment: development              # default target when --env is not given
environments: [development, test, staging, production]
imports:
  - path: ../shared                   # another project's aegis.yaml (its exports only)
    keys: [SENTRY_DSN]                # optional: only these keys
exports: [PAYMENTS_WEBHOOK_URL]       # keys other projects may import
configuration:
  STRIPE_SECRET_KEY:
    ref: aegis://payments/development/stripe/secret-key
    access: runtime                   # value | runtime | brokered
    environments:
      production: { ref: aegis://payments/production/stripe/secret-key }
  OPENAI_API_KEY:
    ref: aegis://shared/any/openai/api-key
    access: brokered                  # never injected; used only via the gateway
    service: openai
  PORT: { value: 8080, type: port }
  LOG_LEVEL: { default: info }
  PAYMENTS_WEBHOOK_URL: { value: "https://payments.internal.example/hook", type: url }
  STRIPE_KEY: { alias: STRIPE_SECRET_KEY }
profiles:
  test:
    environment: test
    command: [npm, test]              # pinned argv: `aegis run --profile test` runs only this
    allow_agents: true                # an agent session may run this exact command
    keys: [PORT, LOG_LEVEL]
```

## Creating and checking it

`aegis project init` writes the first one: a reference, `aegis://<project>/development/<name>`,
for each credential named by the project's code, `.env.example`, compose files and local
`.env`. It writes no values and never replaces a file. The names are a guess, so every entry
starts with `required: false`: `aegis run` goes on without the ones that have no value and says
which. Remove what is not a credential, and that line where the project cannot start without it.
A variable whose name says production gets no reference. `aegis project check` exits 1 when
shared files name a credential the manifest does not declare. A variable AEGIS should not
manage is declared without a source: `KEY: { required: false }`. Neither needs a vault.

The file belongs to the project's repository: commit it (ADR 0024).

## Top-level fields

| Field | Type | Required | Meaning |
|---|---|---|---|
| `version` | integer | yes | Must be `1` |
| `project` | string | yes | Project name matching `[a-z0-9][a-z0-9._-]*` |
| `environment` | string | no | Default target environment |
| `environments` | list of strings | no | Declared environments. If set, `environments:` blocks and `--env` must use one of them (`undeclared_environment` for a block, `environment_not_allowed` for `--env` or a profile) |
| `imports` | list of `{path, keys?}` | no | Projects whose `exports` become available here. `path` is relative to this file |
| `exports` | list of keys | no | Keys this project offers to importers (`unknown_export` if a key is not in `configuration`) |
| `configuration` | map KEY → entry | no | The variables. Keys must be valid environment variable names: a letter or `_`, then letters, digits or `_` (`invalid_key`) |
| `profiles` | map name → profile | no | Named run configurations |

Unknown fields are rejected everywhere (`deny_unknown_fields`). The file is limited to 256 KiB.

## Entries

Each entry has **exactly one source**: `value`, `ref`, `default` or `alias`. A per-environment
override block is also allowed.

| Field | Meaning |
|---|---|
| `value` | A literal, non-secret value (string, number or boolean). AEGIS refuses anything that looks like a credential (`secret_in_manifest`). |
| `ref` | An `aegis://<namespace>/<environment>/<path…>` reference. `aegis run` and profile approval inject refs of the project's **own namespace** (`namespace = project`), or of a namespace a human shared with it (`aegis secret share <namespace> --with <project>`, ADR 0016). A cloned repository's manifest cannot pull other secrets. Segments are lowercase `[a-z0-9-_.]`, at most 256 characters in total. The environment segment is normalized (`dev` → `development`, `prod` → `production`, `stg` → `staging`). `any` means environment-independent. |
| `access` | How a `ref` may be used. `runtime` (default for refs): injected by `aegis run`. `brokered`: never injected; usable only through the gateway by the named `service`. `value`: plain value. |
| `service` | For `brokered` entries: the service manifest that uses this credential. |
| `default` | Used only when no other source applies. Cannot be combined with `ref` (`default_with_ref`). |
| `alias` | Another key in the same file. Cycles are an error (`alias_cycle`), and so is an alias to a missing key (`broken_alias`). |
| `type` | `string`, `url`, `integer`, `boolean`, `port` or `json`. Checked for literal values (`type_mismatch`). |
| `required` | Default: `true` unless the entry has a `default`. A missing required key is an error (`missing`). |
| `description` | Free text. |
| `environments` | Map env → `{value | ref, access?, service?}` overrides. |

## Resolution (deterministic)

To resolve key `K` for target environment `E`:

1. If the entry has `environments.E`, use it.
2. Otherwise, use the entry's top-level `value` / `ref` / `default`. A `ref` is used **only if
   its environment is `E` or `any`**. A `ref` for another environment is a hard error
   (`environment_mismatch`); there is no fallback (THREAT_MODEL T36).
3. Otherwise, if exactly one import provides `K`, use it. Local keys always win over imports. If
   several imports provide `K`, resolution fails as ambiguous (T37). Import cycles between
   projects are detected (`import cycle detected`), and an import path without a manifest is `broken_import`.
4. Otherwise, if the key is required, it is reported as `missing`.

`aegis validate` also checks every `ref` against the registry. A ref nothing provides is
`broken_ref`. A ref whose provider is write-only (GitHub or Cloudflare secrets) cannot be
injected (`write_only`). A ref with no stored value is `no_value`. It reports issues with severity, key and code, and exits 1 if any error is found.

## Access modes and what they mean for agents

| access | `aegis run` (human) | `aegis run` (agent session) | Gateway |
|---|---|---|---|
| `value` | injected | injected, if the profile allows agents | n/a |
| `runtime` | injected (decrypted only in the child's environment) | only with `allow_agents: true`, the pinned `command`, and a session allowed for `runtime.inject` | n/a |
| `brokered` | **never injected** | **never injected** | credential attached by the gateway for the named `service` |

Prefer `brokered` for any credential an agent-driven workflow needs. Env injection is not
isolation: a child process can read and send its own environment (THREAT_MODEL T3).

## Profiles

| Field | Meaning |
|---|---|
| `environment` | Target environment for this profile |
| `command` | Pinned argv. With a profile that sets it, `aegis run` refuses any other command (`empty_command` if empty) |
| `inherit_env` | Parent variables passed through. Default: `PATH, HOME, LANG, LC_ALL, TERM, TMPDIR, USER, SHELL, TZ` |
| `keys` | Restrict the injected keys (`unknown_key` if one is not declared) |
| `allow_agents` | Whether an agent session may run this profile |

## Issue codes

`invalid_project`, `invalid_key`, `invalid_ref`, `value_and_ref`, `alias_with_source`,
`broken_alias`, `alias_cycle`, `default_with_ref`, `secret_in_manifest`, `type_mismatch`,
`undeclared_environment`, `environment_not_allowed`, `environment_mismatch`, `unknown_export`,
`unknown_key`, `not_exported`, `access_without_ref`, `brokered_without_service`,
`service_without_brokered`, `ref_with_value_access`, `empty_command`, `missing`, `ambiguous`,
`broken_import`; registry checks in `aegis validate`:
`broken_ref`, `write_only`, `no_value`.
