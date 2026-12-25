# CLI guide

The complete, generated reference for every command and flag is
[cli-reference.md](cli-reference.md). This page explains the conventions and common tasks.

## Conventions

- **`--json`** (global, placed before the subcommand: `aegis --json search stripe`) prints
  machine-readable output on stdout. Errors are printed as JSON too:
  `{"error":{"code","exit_code","message","hint"}}`.
- **`--home <dir>`** or `AEGIS_HOME` selects the AEGIS home.
- **Values never appear in output**, including errors. Any error message that would contain a
  credential-shaped string is withheld.
- **Human-only commands** refuse to run when agent markers are present in the environment:
  `session create`, `secret put|link|share|unshare|meta`, `import` (except `--dry-run`),
  `access approve`, `profile approve`, `policy apply`, `service apply|remove`,
  `providers add|remove`, `providers leases --revoke`, `key *`, `backup`, `restore`,
  `device card|add|grant|export|import`, `findings --triage`, `gateway serve`,
  `isolation`, `client`, `owner setup|allow|fill|approve|put|copy|reveal|run`, `session renew`, `self update|rollback` (except `--dry-run`). Markers are a speed bump against agents that follow instructions or act by
  accident, **not a security boundary**: a same-user process can unset them. Separate-user
  isolation is the boundary (docs/isolation.md). Under `sudo` the markers are gone (sudo
  resets the environment): for `sudo aegis isolation …` the sudo password is the guard. The refusal does not name the markers it
  found.
  Commands that only *reduce* access (`session revoke`, `access deny`) are allowed anywhere.
- **Destructive or access-granting commands** ask for confirmation on a TTY. Pass `--yes` in
  scripts where offered.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | success |
| 1 | completed, but a check failed (`validate`, `project check`, `audit verify`, `policy test`, `doctor` errors) |
| 2 | invalid input or usage |
| 3 | not found |
| 4 | conflict (already exists, ambiguous) |
| 5 | denied by policy, scope, approval or agent guard |
| 6 | AEGIS not initialized |
| 7 | locked (another process holds the lock) |
| 8 | cryptographic failure (wrong identity or passphrase, corrupt blob) |
| 9 | I/O error |
| 10 | provider error |
| 11 | unsupported |
| 70 | internal error |

`aegis run` returns the child's exit code.

`aegis self …` follows the toolchain lifecycle contract shared with the other tools: exit 2
when the release source cannot be reached (`"code": "Offline"`), 3 when an update or
rollback is refused because aegis is in use or the registry schema is newer than the target
supports (`"code": "Refused"`). Its other errors use the codes above (a checksum mismatch
is 8).

## Common tasks

| Task | Command |
|---|---|
| Set up | `aegis init`, `aegis roots add ~/code`, `aegis scan` |
| Keep aegis current | `aegis self check`, `aegis self update`, `aegis self rollback`, `aegis doctor` ([install.md](install.md#keeping-it-up-to-date)) |
| What is here? | `aegis status`, `aegis projects`, `aegis projects payments-api --env production` |
| Find a credential | `aegis search stripe`, `aegis search --kind secret --env production stripe` |
| Where is it used? | `aegis describe STRIPE_SECRET_KEY`, `aegis graph impact aegis://payments/production/stripe/secret-key` |
| Hygiene | `aegis security`, `aegis findings --severity high`, `aegis graph duplicates`, `aegis graph conflicts` |
| Store a value | `aegis secret put aegis://ns/env/path` (prompt without echo, or stdin) |
| Import a dotenv | `aegis import dotenv .env --namespace ns --env development` |
| Wire a project | `aegis project init`, `aegis project check`, `aegis bind KEY aegis://…`, `aegis validate`, `aegis example -o .env.example` |
| Set up every project | `aegis owner setup ~/code --dry-run`, `aegis owner setup ~/code --skip infra`, `aegis owner allow --all` |
| Let agents develop one | `aegis owner allow`, `aegis owner fill`, `aegis owner allowed`, `aegis owner disallow PROJECT` |
| Run | `aegis run -- cmd`, `aegis run --env staging --profile migrate`, `aegis run --dry-run` |
| Providers | `aegis providers add NAME --config file.yaml`, `aegis providers sync`, `aegis providers caps` |
| Agents | `aegis client add claude-code`, `aegis client renew`, `aegis session create --agent NAME --ttl 2h --env development`, `aegis owner requests`, `aegis owner approve ID`, `aegis session revoke ID` |
| Policy | `aegis policy test suite.yaml --policy p.yaml`, `aegis policy apply p.yaml`, `aegis policy show` |
| Services | `aegis service apply svc.yaml`, `aegis gateway serve`, `aegis gateway invoke SERVICE OP` |
| Audit | `aegis audit list --session ID`, `aegis audit verify` |
| Keys and backup | `aegis key export --out id.age`, `aegis key rotate`, `aegis backup --out b.age`, `aegis restore --from b.age --identity-export id.age` |
| Use a provider's value | `aegis secret link aegis://ns/env/path --provider NAME --id ITEM`, `aegis secret share NS --with PROJECT` |
| Agent runs | `aegis run -- cmd` (allowed project), `aegis profile approve test --manifest aegis.yaml`, `aegis run --profile test` |
| Other devices | `aegis device card`, `aegis device export NAME --out f.age`, `aegis device import f.age` ([devices.md](devices.md)) |
| Health | `aegis doctor`, `aegis backup --verify b.age` |
| Completions | `aegis completions zsh > ~/.zfunc/_aegis` |
