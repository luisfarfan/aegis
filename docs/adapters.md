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
| `sops` | yes | yes | yes¹ | no | no | no | no |
| `aws-ssm` | yes | yes | yes² | no | no | no | no |
| `aws-secrets-manager` | yes | yes | yes² | no | no³ | no | no |
| `github` (Actions) | yes | yes | **no (write-only upstream)** | no | no | no | no |
| `cloudflare` (Workers) | yes | yes | **no (write-only upstream)** | no | no | no | no |
| `openbao` (KV v2) | yes | yes | yes² | no | no | yes⁴ | yes⁴ |

1. SOPS keys are listed **without decrypting** (the YAML/JSON structure plus `sops` metadata).
   A linked value is decrypted by the **`sops` binary** with the keys of the user running
   `aegis` (`SOPS_AGE_KEY_FILE`, KMS, …): `sops --decrypt --extract '["KEY"]'`. The plaintext
   travels through a pipe to `aegis` only. AEGIS implements no SOPS cryptography. Top-level
   keys only.
2. A value is read only on an authorized path: the gateway for a brokered service, or
   `aegis run` for a human. `sync` uses metadata APIs only (`DescribeParameters`,
   `ListSecrets`, KV `metadata/` listing).
3. Rotation is AWS-managed. AEGIS v1 does not trigger it.
4. Through `aegis run` only (see "Dynamic credentials" below). AEGIS revokes only the leases
   it obtained.

**Remote connectors never write, rotate or delete anything**, except that AEGIS revokes the
OpenBao leases it obtained itself. For what was certified against what (mocks, local
equivalents, real services), see docs/certification.md.

## Using a provider's value: `aegis secret link`

Listing (`providers sync`) records metadata only. A value is used only after a human links
a logical ref to a provider item (ADR 0016):

```bash
aegis secret link aegis://payments/development/db-password --provider infra --id db_password
aegis secret link aegis://payments/development/stripe --provider bao --id payments/stripe#secret_key
aegis secret link aegis://payments/production/api --provider ssm --id /prod/payments/api-key
```

`aegis run` and the gateway then resolve the ref through the provider. `link` refuses:

- **Write-only items.** GitHub Actions secrets and Cloudflare Worker secrets cannot be read
  through their APIs. The authorized alternatives are to keep the source value in the AEGIS
  vault (`aegis secret put`) or in a readable provider (OpenBao, AWS, SOPS), and to treat
  GitHub or Cloudflare as a *deployment target*, not as a source.
- **Items of another environment.** The environment comes from the last sync, the item path,
  or a dotenv/SOPS file name.
- **Refs that already hold a vault value.**

## Dynamic credentials (OpenBao)

```bash
aegis secret link aegis://payments/development/db-user --provider bao --id 'lease:database/creds/payments#username'
aegis secret link aegis://payments/development/db-pass --provider bao --id 'lease:database/creds/payments#password'
aegis run -- ./migrate          # one lease for both fields, revoked when ./migrate exits
aegis providers leases          # outstanding leases (ids, never credentials)
aegis providers leases --revoke # revoke what a killed run left behind
```

A run that uses a lease does not replace itself with the command. It stays as a supervisor:

- terminal signals reach the child through the process group;
- SIGTERM and SIGHUP are forwarded to the child;
- every lease is revoked when the child exits.

A run killed with SIGKILL cannot revoke anything. Its leases stay listed until they expire
or are revoked. A dry run never obtains a lease. Leases are not available through the
gateway or to separate-user agent runs, because neither can tell when the consumer stops.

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
KV v2 API is compatible, but certification covered the mock and an OpenBao 2.7.3 dev server
only, not Vault and not a production OpenBao.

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
