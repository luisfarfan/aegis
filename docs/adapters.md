# Provider adapters

A provider is a place secrets live: the local vault, files, or a remote manager. AEGIS
inventories providers next to discovered files, so `aegis search` and the graph can show that,
say, `STRIPE_SECRET_KEY` exists in three dotenv files, in AWS SSM and in GitHub Actions.

```bash
aegis providers add ssm --config examples/providers/aws-ssm.yaml
aegis providers add forma --kind sops --path infra/secrets.enc.yaml
aegis providers sync            # lists remote metadata; never values
aegis providers check ssm       # connectivity/credentials check
aegis providers caps            # the capability matrix below, from the binary itself
```

## Capability matrix (v1)

This is what `aegis providers caps` reports. Every "yes" is backed by code and a contract test.

| Provider | discovery | list metadata | read value | write | rotate | dynamic creds | revoke |
|---|---|---|---|---|---|---|---|
| `aegis-vault` (local) | yes | yes | yes | yes | no | no | no |
| `dotenv` | yes | yes | yes | no | no | no | no |
| `sops` | yes | yes | no¹ | no | no | no | no |
| `aws-ssm` | yes | yes | yes² | no | no | no | no |
| `aws-secrets-manager` | yes | yes | yes² | no | no³ | no | no |
| `github` (Actions) | yes | yes | **no (write-only upstream)** | no | no | no | no |
| `cloudflare` (Workers) | yes | yes | **no (write-only upstream)** | no | no | no | no |
| `openbao` (KV v2) | yes | yes | yes² | no | no | yes⁴ | yes⁴ |

1. SOPS keys are listed **without decrypting** (the YAML/JSON structure plus `sops` metadata).
   Reading values would need the `sops` binary and its keys. v1 does not wire that into
   `aegis run` or the gateway.
2. A value is read only on an authorized path: the gateway for a brokered service, or
   `aegis run` for a human. `sync` uses metadata APIs only (`DescribeParameters`,
   `ListSecrets`, KV `metadata/` listing).
3. Rotation is AWS-managed. AEGIS v1 does not trigger it.
4. Implemented and contract-tested at library level (`openbao_dynamic`, `openbao_revoke`; only
   leases AEGIS obtained). **Not yet exposed** through the CLI, `aegis run` or the gateway in
   v1.

**Remote connectors never write, rotate or delete anything in v1.** Certification ran them only
against loopback mocks (`lab/mocks.py`), never against real cloud accounts.

## Configuration

Each provider is a small YAML file (`kind:` plus fields). Credentials for the provider itself
are **never** stored in the config: they come from the environment that runs `aegis`.

### `dotenv`, `sops`

```bash
aegis providers add legacy --kind dotenv --path apps/api/.env
aegis providers add infra  --kind sops   --path infra/secrets.enc.yaml
```

Discovery already indexes every dotenv and SOPS file under your roots. Add one as a provider
when you want it to appear as a source in the graph.

### `aws-ssm`

```yaml
kind: aws-ssm
profile: dev            # optional; standard AWS credential chain otherwise
region: us-east-1
path_prefix: /payments/
endpoint_url: null      # tests only (a local mock)
```

### `aws-secrets-manager`

```yaml
kind: aws-secrets-manager
profile: dev
region: us-east-1
name_prefix: payments/
```

Both use the official AWS SDK for Rust (built with the `aws` cargo feature, enabled in release
builds), with its standard credential chain: env, profile, SSO, IMDS. Grant AEGIS a read-only
IAM policy: `ssm:DescribeParameters` and `secretsmanager:ListSecrets` for inventory, plus
`ssm:GetParameter` and `secretsmanager:GetSecretValue` on the specific paths you broker.

### `github`

```yaml
kind: github
owner: example-org
repo: example-repo     # omit for organization-level secrets/variables
token_env: GITHUB_TOKEN  # default
```

The adapter lists repository, environment and organization Actions **secrets (names only)** and
**variables**. GitHub's API never returns secret values, so AEGIS shows them as write-only
sources. `aegis validate` reports a `write_only` issue if a manifest tries to inject one. Use a
fine-grained token with read access to Actions secrets and variables metadata.

### `cloudflare`

```yaml
kind: cloudflare
account_id: 0123456789abcdef0123456789abcdef
scripts: [edge-cache]
token_env: CLOUDFLARE_API_TOKEN  # default
```

The adapter lists Worker secret names and binding types (write-only upstream) and plain-text
vars.

### `openbao`

```yaml
kind: openbao
address: https://bao.internal.example:8200
mount: secret          # KV v2 mount, default "secret"
path_prefix: payments
namespace: null
token_env: BAO_TOKEN   # default
```

Inventory uses `metadata/` listing; reads use `data/` on authorized paths. HashiCorp Vault's
KV v2 API is compatible, but certification covered only the mock.

## Security properties common to all adapters

- **HTTP connectors require `https://`.** Plain `http://` is accepted only for loopback
  (tests).
- **Responses are bounded.** They are parsed into typed structs with size limits, and remote
  names are length-limited and sanitized before indexing (THREAT_MODEL T18).
- **Provider errors are mapped to typed codes** (exit code 10). Upstream bodies never reach
  error messages.
- **Remote URLs are stored with credentials stripped.**

## Writing a new adapter

Add a `ProviderConfig` variant and a capability entry that is honest about what the upstream
API allows. Implement `sync` (metadata only), plus `read` only if the upstream returns values.
Add contract tests against a mock in `providers/testkit.rs`. Then document it here.
