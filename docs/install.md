# Installing AEGIS

## Requirements

- macOS 13+ (Apple silicon) or Linux (glibc, aarch64; x86_64 from source).
- Optional: `gitleaks` (`aegis scan --gitleaks`) and `sops` (for SOPS value reads in a future
  version).
- For building: Rust ≥ 1.94; Node ≥ 20 for Studio.

## From a release archive

Release archives are produced by `scripts/package.sh` into `dist/`, with a `SHA256SUMS` file.
**Verify the checksum before installing:**

```bash
shasum -a 256 -c SHA256SUMS --ignore-missing
tar xzf aegis-1.0.0-aarch64-apple-darwin.tar.gz
sudo install -m 0755 aegis-1.0.0-aarch64-apple-darwin/aegis /usr/local/bin/aegis
aegis version
```

Shell completions are in `completions/` inside the archive. You can also regenerate them with
`aegis completions zsh|bash|fish`.

macOS binaries from `scripts/package.sh` are **not code-signed or notarized**. Gatekeeper may
block them when they come from a download: build from source, or clear the quarantine
attribute after verifying the checksum (`xattr -d com.apple.quarantine ./aegis`).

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
cd studio && npm ci && npx tauri build --bundles app
open "src-tauri/target/release/bundle/macos/AEGIS Studio.app"
```

Studio reads the same `AEGIS_HOME` as the CLI. It is unsigned (see above).

## First run

```bash
aegis init                  # macOS: identity in the Keychain; elsewhere: 0600 file (or --backend file)
aegis doctor                # permissions, identity backend, agent isolation level
aegis roots add ~/code
aegis scan
```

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
