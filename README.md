<div align="center">

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/logo/aegis-horizontal-dark.svg">
  <img src="brand/logo/aegis-horizontal.svg" alt="AEGIS" height="76">
</picture>
</h1>

### Give agents access. Not your secrets.

A local-first secrets and configuration manager for people who work with coding agents.<br>
Agents call your APIs through AEGIS. The key stays with AEGIS.

[![Release](https://img.shields.io/github/v/release/luisfarfan/aegis?label=release&color=A9733A)](https://github.com/luisfarfan/aegis/releases/latest)
[![CI](https://github.com/luisfarfan/aegis/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/luisfarfan/aegis/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/luisfarfan/aegis?color=A9733A)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux-A9733A)

[**Install**](#install) · [**Quick start**](#quick-start) · [**How it works**](#how-an-agent-uses-a-key-it-never-receives) · [**Security status**](#security-status) · [**Docs**](#documentation) · [**Releases**](https://github.com/luisfarfan/aegis/releases)

English · [Español](README.es.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/overview-dark.webp">
  <img src="docs/assets/readme/overview-light.webp" alt="AEGIS Studio, Overview: projects, variables and findings of a synthetic lab" width="100%">
</picture>

<sub>AEGIS Studio. Every capture on this page shows a synthetic lab; no real secret appears in it.</sub>

</div>

## Why a vault is no longer enough

Classic secret managers keep a value safe until someone asks for it, then hand it over. That worked when the one
asking was you. A coding agent has a shell, works in the folder where your `.env` lives, and writes what it reads
into a transcript. Once it holds the key, the vault's job is over.

There is an earlier problem too: your secrets are not in the vault yet. They sit in dozens of repositories and
worktrees, and the same key has three names.

AEGIS starts there. It finds what you already have, then lets agents **use** a credential without **receiving** it.

## What it does

| | |
| --- | --- |
| **Finds what you have** | Scans the folders you authorize: `.env`, Compose, CI workflows, Terraform, CDK, Wrangler, MCP configs and more. It indexes names, places and relations, never values. |
| **Shows what is wrong** | The same value under several names, one name with conflicting values, references that point nowhere, credentials in the clear. |
| **Keeps values encrypted** | A local vault encrypted with [age](https://age-encryption.org), post-quantum hybrid by default. Imports never touch your original files. |
| **Declares configuration** | Each project lists what it needs in `aegis.yaml`. A missing development value never falls back to production in silence. |
| **Injects, and nothing more** | `aegis run -- npm start` gives one process exactly its variables, without a shell and without your whole environment. |
| **Brokers APIs for agents** | Over MCP, an agent names a service and an operation. AEGIS applies policy, adds the key, calls the API and scrubs the reply. |
| **Keeps you in charge** | Denied by default, short sessions you can revoke, approval for one operation at a time, and an audit log chained by hash. |

## How an agent uses a key it never receives

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/gateway-dark.svg">
  <img src="docs/assets/readme/gateway-light.svg" alt="The agent talks MCP to aegis mcp, which has no tool to read a secret. The AEGIS gateway checks the session, the policy and the approval, adds the credential from the vault, calls the API's fixed host, scrubs the reply and records the call" width="100%">
</picture>

| An agent can | An agent cannot, through the MCP tools |
| --- | --- |
| Search names, references and projects | Read a value: the tool does not exist |
| Check that its project's configuration is complete | See a key the API echoes back by accident: known encodings are scrubbed |
| Call the operations you declared | Choose the URL: each service has one fixed host |
| Run a command a person approved, such as `npm test` | Open its own session, or approve its own request |
| Ask a person for access | Reach production, unless your policy says so |

In same-user mode, an agent with a shell can get around the CLI's check that a person is asking. An API that transforms the key
before returning it can also defeat the scrubbing. The [threat model](THREAT_MODEL.md) covers both.

## AEGIS Studio

The same engine in a native desktop app: Rust, GPUI and [PRISM UI](https://github.com/luisfarfan/prism-ui), without a
WebView. Values stay sealed until you ask to see one.

<table>
<tr>
<td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/secrets-dark.webp"><img src="docs/assets/readme/secrets-light.webp" alt="Secrets: references, their environment and source, with values sealed"></picture><br><sub><b>Secrets.</b> References and where they are stored, values sealed.</sub></td>
<td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/graph-dark.webp"><img src="docs/assets/readme/graph-light.webp" alt="Dependency graph: projects and the variable names they share"></picture><br><sub><b>Dependencies.</b> How projects and variable names connect.</sub></td>
</tr>
<tr>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/agents-dark.webp"><img src="docs/assets/readme/agents-light.webp" alt="Agents: sessions and requests waiting for approval"></picture><br><sub><b>Agents.</b> Sessions, and requests waiting for you.</sub></td>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/policy-dark.webp"><img src="docs/assets/readme/policy-light.webp" alt="Policy: what each agent may do"></picture><br><sub><b>Permissions.</b> What agents may do, and where.</sub></td>
</tr>
<tr>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/audit-dark.webp"><img src="docs/assets/readme/audit-light.webp" alt="Security audit: 60 events with who, action, target and outcome, hash chain verified"></picture><br><sub><b>Audit.</b> Who did what, in a verified hash chain.</sub></td>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/preferences-dark.webp"><img src="docs/assets/readme/preferences-light.webp" alt="Preferences: appearance and behaviour of Studio"></picture><br><sub><b>Configuration.</b> Four visual languages, light or dark.</sub></td>
</tr>
</table>

## Install

```bash
# macOS, Apple silicon
brew install luisfarfan/tools/aegis
brew install --cask luisfarfan/tools/aegis-studio   # the desktop app, optional
```

On Linux (x86_64 or arm64, glibc 2.36 or later), download the archive from the
[latest release](https://github.com/luisfarfan/aegis/releases/latest). [docs/install.md](docs/install.md) shows how to
verify its checksum and build attestation. `aegis self check` tells you when there is a newer version. Uninstalling
keeps your vault.

## Quick start

**See what you have.** Values are never indexed.

```bash
aegis init                        # your vault and its identity
aegis roots add ~/code            # authorize a folder ($HOME and / are refused)
aegis scan
aegis status
aegis describe STRIPE_SECRET_KEY  # where it is defined, who uses it, its copies
aegis security                    # leaks, duplicates, conflicts, broken references
```

**Move one project off plain `.env` files.** From the project's folder:

```bash
aegis import dotenv .env --namespace payments --env development --dry-run   # preview
aegis import dotenv .env --namespace payments --env development --yes       # .env is left as it was
aegis bind STRIPE_SECRET_KEY aegis://payments/development/stripe-secret-key
aegis validate                    # does every reference resolve?
aegis run -- npm run dev
```

If the project is not called `payments`, share the namespace with it first:
`aegis secret share payments --with <project>`.

**Let agents work on your projects.** Once for all of them; then an agent runs any command with the development
values, in any worktree:

```bash
aegis client add claude-code          # or codex: once per machine
aegis owner setup ~/code --dry-run    # the plan, by name
aegis owner setup ~/code              # aegis.yaml files, values from local .env files, access
```

Agents can then run `aegis run -- npm test`. Leave out projects whose `.env` holds production credentials with
`--skip <project>`. For one project: `aegis project init`, `aegis owner fill`, `aegis owner allow`.

**Let an agent use an API without the key.** The [examples](examples) hold the policy and the service:

```bash
aegis policy apply examples/policy.yaml
aegis service apply examples/services/openai.yaml
aegis secret put aegis://shared/any/openai/api-key    # paste the key at the prompt
aegis gateway serve &

umask 077; mkdir -p ~/.config/aegis
aegis session create --agent claude-code --ttl 2h --env development > ~/.config/aegis/claude-code.token
claude mcp add aegis -- aegis mcp --token-file ~/.config/aegis/claude-code.token
```

When the policy asks for a person, the agent waits. You approve one operation for a limited time, here or in Studio:

```bash
aegis access list
aegis access approve req_123 --ttl 15m
```

## Providers and isolation

AEGIS works with dotenv, SOPS, AWS SSM and Secrets Manager, GitHub Actions, Cloudflare Workers and OpenBao. Not every
provider can do everything (GitHub never returns a secret, for one), so each has a
[capability matrix](docs/adapters.md). Remote providers were tested against mocks or local equivalents, not real accounts, and
AEGIS does not write secrets to them.

How strongly an agent is kept from the vault depends on the mode:

| Mode | What holds | What does not |
| --- | --- | --- |
| **Same user** (default) | Agents get no value through AEGIS, and every call is governed and recorded | An agent with a shell can read whatever your user can, the vault's files included |
| **[Separate user](docs/isolation.md)** | The agent runs as another OS user, so the kernel keeps it away from the vault | Root, and the limits in the [threat model](THREAT_MODEL.md). Certified on Linux (23 of 23 checks); macOS is pending |

## Performance

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/performance-dark.svg">
  <img src="docs/assets/readme/performance-light.svg" alt="Gateway throughput, 1.0.0 and 1.1.0: 540 and 691 calls per second with 1 client, 1,150 and 2,014 with 4, 1,019 and 4,078 with 16. Median command times in 1.1.0: version 5.3 ms, search 7.0, describe 7.9, validate 9.3, status 26.6" width="100%">
</picture>

Measured on **version 1.1.0**, the latest with published CLI and gateway benchmarks; 2.3.0 has not been measured again.
On the same lab an incremental scan takes 336 ms, and the gateway adds 1.15 ms to a call.
[Method and raw data](docs/benchmarks.md).

Studio was measured in 2.2.0, when it became native: 96.6 MiB of memory against 190.5 MiB for the Tauri version it
replaced, with a binary twice as large. [Evidence](docs/evidence/2.2.0).

## Security status

> **AEGIS has had no professional external audit.** Until it does, do not make it the only protection of critical
> production secrets.

- The full [certification report](docs/certification.md) covers **1.1.0**: 191 tests, separate-user isolation on Linux,
  providers against local equivalents, fuzzing, and reviews by AI agents independent of the implementer.
- The end-to-end lab plants canary secrets and then searches for them in the registry, logs, transcripts, backups and
  evidence. On **2.3.0** it [planted 626 and found none](docs/evidence/2.3.0/canary-sweep.txt). A lab shows the leaks it looks for, not the absence of all others.
- Read the [threat model](THREAT_MODEL.md) before trusting it with anything that matters. Report a vulnerability through
  [SECURITY.md](SECURITY.md).

## Documentation

| | |
| --- | --- |
| **Start** | [Install](docs/install.md) · [CLI reference](docs/cli-reference.md) · [Migrating from dotenv](docs/migration-dotenv.md) |
| **Agents** | [Agent integration](docs/agent-integration.md) · [MCP server](docs/mcp.md) · [Isolation](docs/isolation.md) · [Orchestrator contract](docs/rein-contract.md) |
| **Specifications** | [aegis.yaml](docs/manifest-spec.md) · [Policy](docs/policy-spec.md) · [Services](docs/service-spec.md) · [Providers](docs/adapters.md) · [JSON Schemas](schemas) |
| **Operate** | [Backup and recovery](docs/backup-recovery.md) · [Devices](docs/devices.md) |
| **Design** | [Architecture](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) · [Decisions](docs/adr) · [Changelog](CHANGELOG.md) |

## Contributing

Rust 1.94 or later; Studio pins its own toolchain. Start with [CONTRIBUTING.md](CONTRIBUTING.md).

```bash
cargo build --release -p aegis-cli --features aws   # target/release/aegis
cargo test --workspace --features aegis-cli/aws
lab/e2e.sh                                           # the end-to-end lab, with synthetic secrets
```

## Related projects

[PRISM UI](https://github.com/luisfarfan/prism-ui) draws AEGIS Studio. [FORJEN](https://github.com/luisfarfan/forjen)
holds the code that people and agents write to a standard. [MOTIVE](https://github.com/luisfarfan/motive) is a native
production studio for macOS. Each stands alone.

## License

[Apache-2.0](LICENSE), with [third-party notices](THIRD_PARTY_NOTICES.md).
