# Naming

"AEGIS" is the working name of this project. Before any public release, a maintainer has to
decide on the public name and package identifiers. Checked on 2026-12-05:

| Namespace | Name | Status |
|---|---|---|
| crates.io | `aegis` | **taken** (an AEAD/MAC cryptography crate) |
| crates.io | `aegis-cli` | **taken** (a TOTP tool for the Aegis Authenticator vault) |
| crates.io | `aegis-core` | **taken** (a WebAssembly sandbox runtime) |
| crates.io | `aegis-secrets` | available |
| npm | `aegis` | **taken** |
| GitHub | `getaegis/aegis` | **exists** (unrelated project) |
| Homebrew core | `aegis` formula | not found |

"Aegis" is also widely used by unrelated security products (for example the Aegis
Authenticator 2FA app). Distribution under the bare name would be confusing, and on crates.io
and npm it is impossible.

## Current identifiers in this repository

- The workspace crates are `aegis-core`, `aegis-gateway`, `aegis-mcp` and `aegis-cli`, all
  marked `publish = false`. They **cannot be published under these names**.
- The binary is `aegis`, which is fine locally but may collide with other tools on `PATH`.
- The source repository is <https://github.com/luisfarfan/aegis> (public since 2026-12-05).
  `Cargo.toml`'s `repository` points there. No crate, npm package or release has been
  published.
- The Studio bundle identifier is `dev.aegis.studio`.
- JSON schema `$id`s use the reserved `aegis.invalid` domain on purpose.

## Recommendation

Choose a distinctive public name before the first publication. Then:

1. rename the crates (for example `<name>-core` …), the binary, the bundle identifier, the
   schema `$id`s and the repository URL;
2. keep `aegis://` as the reference scheme **only if** the name stays AEGIS-related;
   otherwise plan a migration of the scheme (the resolver isolates scheme parsing in
   `manifest::parse_ref`);
3. run a trademark search in the target jurisdictions. These checks only cover package
   registries and one GitHub path, not trademarks.

Nothing has been published. Publication requires an explicit decision by the owner.
