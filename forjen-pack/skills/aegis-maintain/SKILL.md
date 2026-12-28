---
name: aegis-maintain
description: Install, check, update, roll back and diagnose the AEGIS secrets CLI (and AEGIS Studio) with its official commands. Use when asked to install AEGIS, whether it is up to date, to upgrade or downgrade it, when `aegis doctor` reports a version mismatch, or after a Homebrew upgrade on a machine in separate-user mode. Never touches the vault.
---

# Maintaining AEGIS

AEGIS keeps secrets. Maintaining it means maintaining the **binary**; the vault, keys,
registry, policies and audit log in `AEGIS_HOME` (`~/.local/share/aegis`, or
`/var/aegis/home` in separate-user mode) and the owner key `~/.config/aegis/owner-presence.key`
are never edited, moved, copied or deleted by hand. Every step below is a documented
command; this skill adds no logic of its own.

## What you may run, and what the human runs

- Read-only, fine for an agent: `aegis --version`, `aegis --json version`,
  `aegis --json self check`, `aegis --json doctor`, `aegis self update --dry-run`,
  `aegis self rollback --dry-run`, `brew info luisfarfan/tools/aegis`.
- Changes the binary or the system: **ask the human to run it.** `aegis self update` and
  `aegis self rollback` refuse under an agent environment; anything with `sudo` is theirs.
  Hand them the exact command, then check the result with `aegis --json doctor`.

## Install (macOS, Apple silicon)

```sh
brew install luisfarfan/tools/aegis                  # aegis and aegis-presence
brew install --cask luisfarfan/tools/aegis-studio    # optional: AEGIS Studio
aegis init && aegis doctor
```

Other ways (a verified release archive, the standalone layout, cargo) are in
`docs/install.md`. Do not invent another.

## Is it up to date?

```sh
aegis --json self check        # schema aegis.self-check.v1; exit 0 even when an update exists
```

Read `installed`, `latest`, `update_available`, `method` and `update_command`. Exit 2 means
offline: say so, change nothing. The answer is cached for an hour (`--refresh` asks again).

## Update

1. Before a **major** upgrade (the first number changes), ask the human for a backup:
   `aegis backup --out <file>` (and `aegis key export` kept apart, if they have none).
2. Give them `update_command` from `self check`:
   - `homebrew`: `brew upgrade luisfarfan/tools/aegis` (and `brew upgrade --cask luisfarfan/tools/aegis-studio`);
   - `standalone`: `aegis self update` (verifies SHA256SUMS and, with `gh` signed in, the
     build attestation; keeps the previous version);
   - `system` (a root-owned `/usr/local/bin/aegis`): aegis prints the sudo steps; it never
     escalates itself. Suggest moving to Homebrew.
3. `aegis self update` exits 3 while an `aegis run` is active or the vault is locked: wait,
   do not work around it.
4. Separate-user mode: after any upgrade, `aegis doctor` shows `install.gateway_service`
   with the exact command, `sudo <path to aegis> isolation refresh --apply`. It copies the
   new binary to `/usr/local/libexec/aegis` (root-owned) and restarts the gateway. The human
   runs it.

5. Agents already open during an upgrade from 2.3.0 or earlier keep the old MCP server: reopen
   them once.

## Roll back

`aegis self rollback` (standalone installs) returns to the version before the last update.
It refuses (exit 3) when that version cannot open the registry: migrations only go forward.
Then the way back is a backup restored into a new `AEGIS_HOME`, by the human. Homebrew has
no rollback.

## Diagnose

`aegis --json doctor` checks the installation (`install.*`: version, method, path, the
gateway service's binary, the presence helper, Studio) next to the vault. A `warn` on
version agreement names the command that fixes it; report it as is.

## Uninstall

`brew uninstall aegis` (or remove the standalone links and `~/.local/lib/aegis`) removes the
binary only. The vault, keys and owner key stay. Removing the gateway service is
`sudo aegis isolation remove --apply` (it keeps `/var/aegis` unless `--purge`). Deleting any
vault data is the human's decision, after a backup; never suggest it as a fix.
