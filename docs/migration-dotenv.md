# Migrating from `.env` files

Goal: keep every project working while plaintext values move into the encrypted vault, one
project at a time. **AEGIS never modifies or deletes your `.env` files.** You delete them
yourself once you are confident.

## 1. Inventory first

```bash
aegis roots add ~/code
aegis scan
aegis security                       # plaintext secrets, duplicates, conflicts, broken refs
aegis graph duplicates               # the same value under different names/projects
aegis graph collisions               # the same name with different values across projects
aegis describe STRIPE_SECRET_KEY     # every file and project that defines or reads it
```

Use the duplicates report to choose **one canonical reference per real credential**, for
example `aegis://payments/development/stripe/secret-key`. Three services sharing one Stripe
test key become three bindings to one ref, and rotating it becomes a single operation.

## 2. Import into the vault

```bash
cd ~/code/payments-api
aegis import dotenv .env --namespace payments --env development --dry-run   # preview: names and refs only
aegis import dotenv .env --namespace payments --env development             # KEY_NAME → aegis://payments/development/key-name
# or choose the refs explicitly:
aegis import dotenv .env --map STRIPE_SECRET_KEY=aegis://payments/development/stripe/secret-key --yes
```

Import is human-only: it refuses to run in an agent environment. Import from real dotenv files,
not from `.env.example` templates.

## 3. Declare what the project needs

```bash
aegis bind STRIPE_SECRET_KEY aegis://payments/development/stripe/secret-key
aegis bind DATABASE_URL aegis://payments/development/database-url
aegis example -o .env.example        # names and non-secret defaults only
aegis validate
```

`bind` creates or updates `aegis.yaml`. Add non-secret values (`PORT`, `LOG_LEVEL`) as
`value:` entries, and add per-environment refs for staging and production
([manifest spec](manifest-spec.md)). Commit `aegis.yaml` and `.env.example`.

## 4. Run without the file

```bash
mv .env .env.disabled                # keep it until you are confident
aegis run -- npm run dev             # values injected into this process only
aegis run --env staging -- npm run migrate
```

Most frameworks' dotenv loaders do nothing when `.env` is absent, and the process sees the
variables from its environment. If a tool insists on a file, prefer fixing the tool: a
generated plaintext file is exactly what you are migrating away from.

## 5. Credentials used by agents: broker, don't inject

If an AI agent works in the project, mark API keys it needs as `access: brokered` with a
service manifest, and let it call the service through MCP
([agent integration](agent-integration.md)). Injected env vars are readable by any code the
agent runs.

## 6. Clean up

When every consumer works through `aegis run` or the gateway, delete `.env.disabled` and
rescan. `aegis security` should stop reporting plaintext findings for the project. Rotate any
credential that ever lived in a committed file or a shared `.env`: AEGIS protects it from now
on, not retroactively.

## Worktrees

Each git worktree is indexed separately: `aegis projects <name>` lists them. Conflicting values
between worktrees show up in `aegis graph conflicts`. With an `aegis.yaml`, every worktree of a
branch resolves the same refs, so stale per-worktree `.env` copies stop drifting.
