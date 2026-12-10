# Installing AEGIS

## Requirements

- macOS 13+ (Apple silicon) or Linux (glibc 2.36+, x86_64 or aarch64). The Homebrew tap and
  the lifecycle commands are certified on macOS Apple silicon.
- Optional: `gitleaks` (`aegis scan --gitleaks`), `sops` (to use a value linked from a
  SOPS file) and `gh` (to verify release attestations).
- For building: Rust ≥ 1.94 (Studio pins its own toolchain in `studio/rust-toolchain.toml`).

## Homebrew (recommended on macOS)

```bash
brew install luisfarfan/tools/aegis                  # aegis and aegis-presence
brew install --cask luisfarfan/tools/aegis-studio    # AEGIS Studio (optional)
aegis version
```

The formula installs the release archive of this repository (checksum pinned in the
formula) and the presence helper beside `aegis`. The cask installs
`AEGIS-Studio-<version>-aarch64-apple-darwin.app.zip` into `/Applications`. Update with
`brew upgrade luisfarfan/tools/aegis` (and `brew upgrade --cask luisfarfan/tools/aegis-studio`);
`aegis self check` tells you when there is something to update.

## Release archives

Each version tag publishes a GitHub release with one archive per platform, a `SHA256SUMS`
file and a build provenance attestation (`.github/workflows/release.yml`). Published assets
are never replaced: a broken release is fixed with a new version.

| Platform | Asset |
|---|---|
| macOS, Apple silicon | `aegis-<version>-aarch64-apple-darwin.tar.gz` (`aegis`, `aegis-presence`) |
| macOS, AEGIS Studio | `AEGIS-Studio-<version>-aarch64-apple-darwin.app.zip` |
| Linux x86_64 (glibc 2.36+) | `aegis-<version>-x86_64-unknown-linux-gnu.tar.gz` |
| Linux aarch64 (glibc 2.36+) | `aegis-<version>-aarch64-unknown-linux-gnu.tar.gz` |

**Verify a download before installing it.** The checksum shows the file is the one the
release lists. The attestation shows that this repository's release workflow built it:

```bash
V=2.3.0; T=aegis-$V-aarch64-apple-darwin
gh release download v$V --repo luisfarfan/aegis --pattern "$T.tar.gz" --pattern SHA256SUMS
shasum -a 256 -c SHA256SUMS --ignore-missing          # Linux: sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify "$T.tar.gz" --repo luisfarfan/aegis
tar xzf "$T.tar.gz"
```

### Standalone layout (updates itself)

Put the verified binaries in a versioned directory and link them from a bin directory on
your `PATH`. `aegis self update` and `aegis self rollback` manage this layout:

```bash
mkdir -p ~/.local/lib/aegis/$V ~/.local/bin
cp "$T/aegis" "$T/aegis-presence" ~/.local/lib/aegis/$V/      # Linux: no aegis-presence
ln -sfn ~/.local/lib/aegis/$V/aegis ~/.local/bin/aegis
ln -sfn ~/.local/lib/aegis/$V/aegis-presence ~/.local/bin/aegis-presence
aegis self check
```

### System copy (before 2.3.0)

Earlier instructions installed root-owned copies in `/usr/local/bin`. They keep working.
`aegis self update` does not write there (it never uses sudo): it prints the steps, which
are the download and verification above followed by
`sudo install -m 0755 "$T/aegis" "$T/aegis-presence" /usr/local/bin/`. Moving to Homebrew
or the standalone layout is simpler; remove the old copies afterwards.

The archive also holds shell completions (`completions/`; or run
`aegis completions zsh|bash|fish`) and the separate-user setup scripts (`isolation/`,
[isolation.md](isolation.md)).

The archives are deterministic: the same commit, toolchain and platform give the same bytes.
To rebuild a Linux archive and compare it with the published checksum, check out the tag and
run `scripts/build-linux.sh package` (it uses the release workflow's container image, pinned
by digest). On macOS, `scripts/package.sh` with the toolchain of `rust-toolchain.toml`.

macOS binaries are **not code-signed with a Developer ID or notarized**: the project has no
Apple Developer account (the release workflow keeps a disabled hook,
`scripts/notarize-studio.sh`, for the day it does). Gatekeeper may block a file that a
browser downloaded: clear the quarantine attribute after verifying it
(`xattr -d com.apple.quarantine ./aegis`; for Studio
`xattr -dr com.apple.quarantine "AEGIS Studio.app"`). The same applies to Studio installed
with the cask: if macOS refuses to open it, clear the attribute on
`/Applications/AEGIS Studio.app`.

## From source

```bash
git clone https://github.com/luisfarfan/aegis && cd aegis
cargo install --locked --path crates/aegis-cli --features aws    # ~/.cargo/bin/aegis
```

Leave out `--features aws` to build without the AWS SDK. You get a smaller binary, and the
`aws-ssm` / `aws-secrets-manager` providers are unavailable. On macOS, build the presence
helper too (`swiftc -O -o ~/.cargo/bin/aegis-presence presence/macos/aegis-presence.swift`)
if you use the owner plane.

Linux in a container (native architecture of the Docker host):

```bash
scripts/build-linux.sh          # target/linux/release/aegis
scripts/build-linux.sh test     # full test suite on Linux
```

AEGIS Studio from source: `scripts/package-studio.sh`, then
`open "studio/target/bundle/AEGIS Studio.app"`. It signs ad hoc; `--no-sign` skips even
that. Studio does not bundle `aegis-presence`: it uses the helper of your CLI install
(next to it, `/usr/local/libexec/aegis` in separate-user mode, or `/opt/homebrew/bin`).

## First run

```bash
aegis init                  # identity in the OS keychain when there is one, else a 0600 file (--backend file|keychain)
aegis doctor                # installation, permissions, identity backend, agent isolation level
aegis roots add ~/code
aegis scan
```

Connect an agent client with `aegis client add claude-code` (or `codex`): it creates the
session, keeps the token in a 0600 file and registers the MCP server in the client
([agent integration](agent-integration.md)).

If AI agents run on this machine as your user, put the vault out of their reach instead:
`sudo "$(command -v aegis)" isolation setup --apply` creates a custodian user and its
gateway service, and `aegis admin <command>` administers it ([isolation.md](isolation.md)).
This works with Homebrew: the service runs a root-owned copy in `/usr/local/libexec/aegis`,
which setup downloads and verifies as root rather than copying your user-owned binary.

`AEGIS_HOME` defaults to `$XDG_DATA_HOME/aegis` or `~/.local/share/aegis`. Override it with
`--home` or `AEGIS_HOME`. AEGIS refuses to use `/` or your home directory as a discovery root
unless you pass `--force`.

## Keeping it up to date

| Command | What it does |
|---|---|
| `aegis self check [--refresh] [--json]` | Asks GitHub for the latest release (3 s timeout, cached 1 h in `~/.local/state/aegis/self-check.json`; `GITHUB_TOKEN` is used if set). Prints the version, how this copy is installed (`homebrew`, `cargo`, `standalone`, `system`, `unknown`) and the command that updates it. Exit 0 also when an update exists; 2 when offline. |
| `aegis self update [--version X.Y.Z] [--dry-run] [--yes]` | Homebrew / cargo: prints their command, and runs it with `--yes`. Standalone: downloads the archive and `SHA256SUMS`, refuses on a checksum mismatch, verifies the attestation when `gh` is installed and signed in (required with `AEGIS_REQUIRE_ATTESTATION=1`), unpacks into `~/.local/lib/aegis/<version>/`, runs it once, then swaps the links atomically. Keeps the current and previous versions. System / unknown: prints instructions, changes nothing. |
| `aegis self rollback [--dry-run] [--yes]` | Standalone: points the links back at the previous version, after checking its files against the SHA-256 recorded when it was installed. |
| `aegis doctor` | `install.*` checks: version, method, path, the gateway service's binary and version, the presence helper, AEGIS Studio's version. No network. |
| `sudo "$(command -v aegis)" isolation refresh --apply` | Separate-user mode, after any upgrade: installs this version in `/usr/local/libexec/aegis` (from a root-owned binary, or the release downloaded and verified as root; needs the network otherwise) and restarts the gateway. |

Safety rules of the lifecycle commands:

- They never read or write the vault, keys, registry, policies or audit log. The only thing
  read from `AEGIS_HOME` is the registry's schema version (read-only) for the downgrade
  guard.
- `self update` and `self rollback` refuse (exit 3) while an `aegis run` is active or the
  home's lock is held, and refuse a version whose registry schema is older than this
  machine's (migrations only go forward). Back up first (`aegis backup --out …`) before a
  major upgrade.
- They are human-only (refused under agent markers, except `--dry-run` and `self check`),
  and never use sudo: anything that needs root is printed for you to run.
- History of updates: `~/.local/state/aegis/self/history.json` (`AEGIS_STATE_DIR` or
  `XDG_STATE_HOME` move it).
- `AEGIS_RELEASES_API` / `AEGIS_RELEASES_URL` point the commands at another release source
  (a mirror or a local directory, `file://`); aegis says so when they are set, and the
  checksum and attestation checks still apply.

## Uninstall

The binaries and your data are separate. Removing AEGIS removes the binaries; your vault
stays until you delete it yourself.

```bash
aegis backup --out ~/aegis-backup.age          # keep it with your identity export (`aegis key export`)
# separate-user mode only: stop the gateway service and delete the custodian user
sudo "$(command -v aegis)" isolation remove --apply   # keeps /var/aegis (the vault) unless --purge
# the binaries, depending on how you installed them
brew uninstall --cask aegis-studio; brew uninstall aegis
rm ~/.local/bin/aegis ~/.local/bin/aegis-presence; rm -rf ~/.local/lib/aegis ~/.local/state/aegis
sudo rm /usr/local/bin/aegis /usr/local/bin/aegis-presence          # a system copy
```

What stays, on purpose:

- `AEGIS_HOME` (`~/.local/share/aegis`): the vault, keys, registry and audit log.
  `rm -rf ~/.local/share/aegis` destroys the vault: only after a verified backup
  (`aegis backup --verify <file>`).
- `/var/aegis` in separate-user mode, unless you passed `--purge`.
- The owner presence key, `~/.config/aegis/owner-presence.key` (a Secure Enclave handle,
  useless on another Mac), and client token files in `~/.config/aegis/`.
- On macOS with the Keychain backend, the "aegis" item in Keychain Access.
