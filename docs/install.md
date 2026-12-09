# Installing AEGIS

## Requirements

- macOS 13+ (Apple silicon) or Linux (glibc 2.36+, x86_64 or aarch64).
- Optional: `gitleaks` (`aegis scan --gitleaks`) and `sops` (to use a value linked from a
  SOPS file).
- For building: Rust ≥ 1.94 (Studio pins its own toolchain in `studio/rust-toolchain.toml`).

## From a release archive

Each version tag publishes a GitHub release with one archive per platform, a `SHA256SUMS`
file and a build provenance attestation (`.github/workflows/release.yml`):

| Platform | Archive |
|---|---|
| macOS, Apple silicon | `aegis-1.2.0-aarch64-apple-darwin.tar.gz` |
| Linux x86_64 (glibc 2.36+) | `aegis-1.2.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux aarch64 (glibc 2.36+) | `aegis-1.2.0-aarch64-unknown-linux-gnu.tar.gz` |

**Verify the download before installing it.** The checksum shows the file is the one the
release lists. The attestation shows that this repository's release workflow built it:

```bash
T=aegis-1.2.0-aarch64-apple-darwin
gh release download v1.2.0 --repo luisfarfan/aegis --pattern "$T.tar.gz" --pattern SHA256SUMS
shasum -a 256 -c SHA256SUMS --ignore-missing          # Linux: sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify "$T.tar.gz" --repo luisfarfan/aegis
tar xzf "$T.tar.gz"
sudo install -m 0755 "$T/aegis" /usr/local/bin/aegis
aegis version
```

The archive also holds shell completions (`completions/`; or run
`aegis completions zsh|bash|fish`) and the separate-user setup scripts (`isolation/`,
[isolation.md](isolation.md)).

The archives are deterministic: the same commit, toolchain and platform give the same bytes.
To rebuild a Linux archive and compare it with the published checksum, check out the tag and
run `scripts/build-linux.sh package` (it uses the release workflow's container image, pinned
by digest). On macOS, `scripts/package.sh` with the toolchain of `rust-toolchain.toml`.

macOS binaries are **not code-signed or notarized**. Gatekeeper may block one that a browser
downloaded: clear the quarantine attribute after verifying it
(`xattr -d com.apple.quarantine ./aegis`), or build from source. The macOS release also
attaches `AEGIS-Studio-<version>-aarch64-apple-darwin.app.zip`, ad hoc signed only: after
verifying it, clear its quarantine the same way (`xattr -dr com.apple.quarantine "AEGIS Studio.app"`).

## From source

```bash
git clone <repository> aegis && cd aegis
cargo install --locked --path crates/aegis-cli --features aws    # ~/.cargo/bin/aegis
```

Leave out `--features aws` to build without the AWS SDK. You get a smaller binary, and the
`aws-ssm` / `aws-secrets-manager` providers are unavailable.

Linux in a container (native architecture of the Docker host):

```bash
scripts/build-linux.sh          # target/linux/release/aegis
scripts/build-linux.sh test     # full test suite on Linux
```

## AEGIS Studio (desktop)

```bash
scripts/package-studio.sh
open "studio/target/bundle/AEGIS Studio.app"
```

Studio reads the same `AEGIS_HOME` as the CLI. The script signs it ad hoc (no Developer ID,
not notarized); `--no-sign` skips even that.

## First run

```bash
aegis init                  # identity in the OS keychain when there is one, else a 0600 file (--backend file|keychain)
aegis doctor                # permissions, identity backend, agent isolation level
aegis roots add ~/code
aegis scan
```

Connect an agent client with `aegis client add claude-code` (or `codex`): it creates the
session, keeps the token in a 0600 file and registers the MCP server in the client
([agent integration](agent-integration.md)).

If AI agents run on this machine as your user, put the vault out of their reach instead:
`sudo aegis isolation setup --apply` creates a custodian user and its gateway service, and
`aegis admin <command>` administers it ([isolation.md](isolation.md)).

`AEGIS_HOME` defaults to `$XDG_DATA_HOME/aegis` or `~/.local/share/aegis`. Override it with
`--home` or `AEGIS_HOME`. AEGIS refuses to use `/` or your home directory as a discovery root
unless you pass `--force`.

## Uninstall

```bash
aegis backup --out ~/aegis-backup.age        # keep it with your identity export, if you want it
rm /usr/local/bin/aegis
rm -rf ~/.local/share/aegis                  # destroys the vault: make sure you have a backup
```

On macOS with the Keychain backend, also delete the "aegis" item in Keychain Access.
