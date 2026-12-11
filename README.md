<div align="center">

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/logo/aegis-horizontal-dark.svg">
  <img src="brand/logo/aegis-horizontal.svg" alt="AEGIS" height="72">
</picture>
</h1>

### Your AI agents use your APIs. They never see your keys.

**A local-first secrets and configuration manager built for the age of coding agents.**

[![CI](https://github.com/luisfarfan/aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/luisfarfan/aegis/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/version-1.1.0-2b6cb0)
![License](https://img.shields.io/badge/license-Apache--2.0-green)
![Rust](https://img.shields.io/badge/rust-%E2%89%A51.94-orange)
![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Linux-lightgrey)
![MCP](https://img.shields.io/badge/MCP-2026--07--28-8a2be2)

🇬🇧 English · [🇪🇸 Español](README.es.md)

<img src="docs/evidence/2.2.0/studio-native/liquid-glass-light-overview.png" alt="AEGIS Studio overview" width="820">

</div>

---

## 🤔 The problem

Your `.env` files are scattered across dozens of repos and worktrees. The same Stripe key lives
under three different names. And now a coding agent with a shell works in those folders. One
`cat .env` and your production key is in a chat transcript.

Most secret managers assume you already know where your secrets are, and that only humans use
them. **AEGIS assumes neither.**

## ✨ What AEGIS does

| | |
|---|---|
| 🔍 **Discover** | Scans the folders you authorize: projects, git worktrees, `.env`, compose, CI workflows, Terraform, CDK, Wrangler and MCP configs. It builds an inventory of **names, places and relationships**. Values are never indexed. |
| 🧠 **Understand** | Who uses `STRIPE_SECRET_KEY`? Which projects copy the same value under different names? Which references point nowhere? Search and a dependency graph answer in milliseconds. |
| 🔐 **Secure** | Imports values into a local vault encrypted with [age](https://age-encryption.org) (post-quantum hybrid). Your original files are never touched. |
| 🧩 **Configure** | Each project declares what it needs in `aegis.yaml` with `aegis://` references. There is no silent dev→prod fallback. |
| ▶️ **Run** | `aegis run -- npm start` injects exactly the right variables into one process. It uses no shell, and the parent environment does not leak. |
| 🤖 **Broker** | Agents call APIs over **MCP**. The AEGIS gateway adds the credential, blocks SSRF, and scrubs any echo of the key. **The agent never receives it.** |
| ⚖️ **Govern** | Deny-by-default policy, short revocable sessions, human approval per operation, and a hash-chained audit log. |
| 💻 **Studio** | A native desktop app (Rust, GPUI and PRISM UI, no WebView) to do all of this visually. Values stay sealed unless you ask to see one. |

## 🔄 How it works

```text
        👤 you                                     🤖 AI agent (Claude Code, Codex, …)
          │                                              │  MCP
   aegis CLI / AEGIS Studio                         aegis mcp   ← metadata only, no get_secret
          │                                              │  services_invoke
 ┌────────┴─────────────────┐                 ┌──────────┴───────────┐
 │ 🗂️  registry (SQLite)     │◄── policy ────►│ 🚪 aegis gateway      │──► 🌐 upstream API
 │ names · graph · audit    │    sessions     │ adds the credential  │   (key added here,
 └────────┬─────────────────┘                 └──────────────────────┘    scrubbed on return)
          │
  🔒 vault/ (age-encrypted values; identity in the Keychain or a 0600 file)
```

## 🚀 Quick start (5 minutes)

### 1. Install and initialize

```bash
brew install luisfarfan/tools/aegis        # macOS; other ways: docs/install.md
brew install --cask luisfarfan/tools/aegis-studio   # optional desktop app
aegis init                                 # creates your vault identity
aegis roots add ~/code                     # authorize a folder ($HOME and / are refused)
aegis scan                                 # find everything; values are never indexed
```

Stay current with `aegis self check` (is there a release?), `brew upgrade luisfarfan/tools/aegis`
or `aegis self update` (standalone installs, verified, with `aegis self rollback`), and
`aegis doctor` (CLI, gateway service, presence helper and Studio versions agree). Lifecycle
commands never touch the vault; uninstalling keeps it ([install.md](docs/install.md)).

### 2. Explore what you have

```bash
aegis status                               # projects, variables, credentials found
aegis search stripe                        # full-text search across everything
aegis describe STRIPE_SECRET_KEY           # where it's defined, who uses it, copies
aegis security                             # leaks, duplicates, conflicts, broken refs
```

### 3. Move a project off plain `.env` files

```bash
aegis import dotenv apps/api/.env --namespace payments --env development --dry-run   # preview first
aegis import dotenv apps/api/.env --namespace payments --env development --yes       # the file is left untouched
aegis bind STRIPE_SECRET_KEY aegis://payments/development/stripe-secret-key
aegis secret share payments --with <project>   # only if the project is not named `payments`
aegis validate                             # does every reference resolve?
aegis run -- npm run dev                   # 🎉 your app gets its config; nothing in clear on disk
```

### 4. Let an AI agent use your APIs safely

```bash
aegis policy apply examples/policy.yaml                # what agents may do
aegis service apply examples/services/openai.yaml      # an API the agent may call
aegis secret put aegis://shared/any/openai/api-key     # paste the key at the prompt (no echo)
aegis gateway serve &                                  # the credential broker
umask 077; mkdir -p ~/.config/aegis
aegis session create --agent claude-code --ttl 2h --env development > ~/.config/aegis/claude-code.token
claude mcp add aegis -- aegis mcp --token-file ~/.config/aegis/claude-code.token   # the agent sees services, never keys
```

When the agent needs something that policy marks for review, it asks. You approve **one
operation, for a limited time**:

```bash
aegis access list
aegis access approve req_123 --ttl 15m
```

## 🤖 What an agent can (and can't) do

| ✅ Can | ❌ Can't |
|---|---|
| Search names, references and projects | Read a secret value: there is no such tool |
| Validate that its project's config is complete | Run arbitrary commands with secrets |
| Call declared API operations through the gateway | See the credential, even when the API echoes it back |
| Run **human-approved** commands (e.g. `npm test`) | Create its own session, or approve its own requests |
| Ask a human for access | Reach production, unless policy says so |

Every call is recorded in the audit log, by session. Tool listing and search were verified
with the real **Claude Code** and **Codex** clients.

## 🧰 Features at a glance

- 🔎 **13 file kinds discovered**: dotenv, `aegis.yaml`, compose, Dockerfile, MCP configs,
  Terraform, CDK, CI workflows, Wrangler, SOPS, source code and more
- 🔌 **Providers**: dotenv, SOPS, AWS SSM and Secrets Manager, GitHub Actions, Cloudflare
  Workers, OpenBao (KV and dynamic leases), each with an honest capability matrix
- 🧱 **Separate-user isolation**: agents run as another OS user and reach AEGIS only through a
  socket, so the kernel keeps them away from the vault
- 🔁 **Crash-safe key rotation**: survives being killed at any step
- 💾 **Encrypted backups** with independent recovery keys. A restore never brings back old
  permissions.
- 📱 **Device transfer**: move chosen dev secrets between your laptops as encrypted, signed
  packages. Nothing syncs on its own.
- 🧭 **Orchestrator contract**: a stable flow for tools that run agents in worktrees
  ([REIN contract](docs/rein-contract.md))
- 🧾 **`--json` on every command**, typed exit codes, shell completions

## 🖥️ AEGIS Studio

<table>
<tr>
<td><img src="docs/evidence/2.2.0/studio-native/liquid-glass-light-secrets.png" alt="Secrets"></td>
<td><img src="docs/evidence/2.2.0/studio-native/liquid-glass-dark-graph.png" alt="Dependency graph"></td>
</tr>
<tr>
<td align="center">🔑 Secrets stay sealed</td>
<td align="center">🕸️ Dependency graph</td>
</tr>
<tr>
<td><img src="docs/evidence/2.2.0/studio-native/liquid-glass-dark-agents.png" alt="Agent requests"></td>
<td><img src="docs/evidence/2.2.0/studio-native/material-light-overview.png" alt="Overview (Material Expressive)"></td>
</tr>
<tr>
<td align="center">🤖 Approve agent requests per operation</td>
<td align="center">🎨 Four visual languages, light and dark</td>
</tr>
</table>

```bash
scripts/package-studio.sh    # builds studio/target/bundle/AEGIS Studio.app (native, Metal)
```

## ⚡ Performance

Measured on a synthetic lab of 1,000 services and 32,603 indexed variables:

| | |
|---|---:|
| 🔎 Search | **~7 ms** |
| 🔄 Incremental rescan | **~0.35 s** |
| 🚪 Gateway overhead per call | **~1.2 ms** |
| 🏎️ Gateway with 16 concurrent agents | **4,000+ calls/s** |
| 🪶 CLI memory | **~8 MiB** |

Details: [benchmarks](docs/benchmarks.md).

## ⚠️ Honest status

**v1.1.0** was hardened after an independent agent review and is certified on a synthetic
lab, with CI covering Linux, macOS, real OS-user isolation, providers, Studio and fuzzing.

> **It has not had a professional external security audit.** Don't use AEGIS as the only
> protection for critical production secrets yet. In the default same-user mode, an agent with a
> shell can read whatever your user can. For real isolation use
> [separate-user mode](docs/isolation.md). Read the [threat model](THREAT_MODEL.md).

## 📚 Documentation

| | |
|---|---|
| 🏁 Getting started | [Install](docs/install.md) · [CLI reference](docs/cli-reference.md) · [dotenv migration](docs/migration-dotenv.md) |
| 🤖 Agents | [Agent integration](docs/agent-integration.md) · [MCP server](docs/mcp.md) · [Isolation](docs/isolation.md) · [REIN contract](docs/rein-contract.md) |
| 📐 Specs | [aegis.yaml](docs/manifest-spec.md) · [Policy](docs/policy-spec.md) · [Services](docs/service-spec.md) · [Providers](docs/adapters.md) · [JSON schemas](schemas/) |
| 🛟 Operations | [Backup & recovery](docs/backup-recovery.md) · [Devices](docs/devices.md) |
| 🏛️ Design | [Architecture](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) · [ADRs](docs/adr/) · [Security policy](SECURITY.md) |
| ✅ Quality | [Certification](docs/certification.md) · [1.1.0 findings](docs/audit/1.1.0-findings.md) · [Benchmarks](docs/benchmarks.md) |

## 🛠️ Build from source

Requires Rust ≥ 1.94 (Studio pins its own toolchain in `studio/rust-toolchain.toml`).

```bash
cargo build --release -p aegis-cli --features aws      # → target/release/aegis
cargo test --workspace --features aegis-cli/aws        # the test suite
lab/e2e.sh                                              # the 20-step end-to-end certification
```

## 📄 License

Apache-2.0. See [LICENSE](LICENSE) and [third-party notices](THIRD_PARTY_NOTICES.md).

<div align="center">

**AEGIS: let agents do the work, without handing them the keys.**

</div>
