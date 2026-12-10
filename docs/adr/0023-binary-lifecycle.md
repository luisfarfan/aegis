# ADR 0023: Binary life cycle (`aegis self`) and the gateway's root-owned copy

Status: accepted (2.3).

## Context

AEGIS is distributed through GitHub releases and a Homebrew tap (`luisfarfan/tools`), like
the other tools of the toolchain, which share one lifecycle contract: `self check`,
`self update`, `self rollback` and an installation section in `doctor`. Two AEGIS-specific
problems came with Homebrew:

- `aegis isolation setup` pointed the gateway service at `current_exe()`. Under Homebrew
  that is a versioned path in the Cellar, owned by the user (setup refused it, rightly: an
  agent running as the user could replace the binary the custodian runs) and deleted by
  `brew cleanup` after an upgrade.
- The presence helper was looked for next to the running binary and in `/usr/local/bin`.
  Studio, an app bundle, found neither under Homebrew.

## Decision

- **The service runs a copy whose bytes no user could have changed.** `isolation setup` and
  the new `isolation refresh` install `/usr/local/libexec/aegis/aegis` (and
  `aegis-presence`), root:wheel 0755, through a temp file and a rename, after checking that
  every directory up to `/` is root-owned and not group/other-writable, and point the
  service there. The source is the binary being run only when its whole path is root-owned
  (a system copy); otherwise the scripts download the release of the CLI's own version as
  root into a directory under the already-checked `/usr/local/libexec/aegis`, require its
  `SHA256SUMS` match, verify its attestation when a root-owned `gh` is signed in for root,
  and unpack it there. Nothing of the caller's environment reaches that step (macOS sudo
  keeps HOME and PATH): aegis runs `/bin/bash` with a cleared environment, and the scripts
  pin PATH to the system directories, force root's HOME, drop exported functions and the
  curl/gh/proxy/CA variables, call `curl -q`, and accept `--version` only as X.Y.Z. A user-owned file is never
  copied: an agent running as the administrator could swap it between `sudo` starting and
  the copy (time-of-check to time-of-use), and the custodian would then run agent code with
  the vault. Offline, with no root-owned source, setup refuses. `refresh`
  rewrites the program path of an older service and restarts it; it is idempotent.
- **The presence helper** is looked for next to the running binary, then in
  `/usr/local/libexec/aegis`, `/opt/homebrew/bin` and `/usr/local/bin`; a candidate not next
  to the running binary is used only if its whole path is root-owned (so a user-owned
  Homebrew is skipped). `aegis admin` uses the service's copy under the same condition. Studio does not
  bundle one: a second copy in the app would need its own signing and could drift from the
  CLI's, and the owner plane (the only user of the helper) exists only in separate-user
  mode, where the root-owned copy is always present.
- **`aegis self`**, per install method:
  - Homebrew / cargo: print the manager's command; run it only with `--yes`.
  - Standalone (`<root>/<version>/aegis` with a bin link): download with `curl` (HTTPS
    only, redirects HTTPS only, GitHub token on stdin), require the archive's SHA-256 to be
    the one `SHA256SUMS` lists, verify the build provenance attestation with `gh` when it
    is installed and signed in (`AEGIS_REQUIRE_ATTESTATION=1` makes it mandatory), unpack
    to a temp directory inside `<root>`, run the new binary once, check its registry
    schema, rename it into place and swap the link with a rename. Keep current and
    previous; record them in `~/.local/state/aegis/self/history.json`.
  - A root-owned copy (`system`) or anything else: print instructions. aegis never runs
    sudo.
- **Guards.** `update` and `rollback` refuse while the home's lock is held or an
  `aegis run` process exists, and refuse a target whose supported registry schema
  (`aegis --json version` → `registry_schema`, or the recorded value of releases before
  2.3.0) is older than the registry's: migrations are forward-only. They are human-only.
  They read nothing from `AEGIS_HOME` except the schema version, from an immutable
  read-only SQLite open that writes no side file.
- No new crate: `curl`, `tar` and `gh` are run as a person would; SHA-256 comes from the
  `sha2` crate already in the tree.

## Consequences

- Homebrew and standalone installs work with separate-user mode; after every upgrade the
  administrator runs `sudo aegis isolation refresh --apply` (`doctor` and `self update`
  print the exact command). Until then the gateway keeps running the old copy.
- `sudo aegis …` still runs whatever file the administrator names as root. With Homebrew that
  file is user-writable, so an agent running as the administrator could have replaced it
  before the command; this is true of any `sudo` on a user-owned binary and is a residual
  risk in THREAT_MODEL (§5). What the custodian runs no longer depends on it: the service's
  bytes come from a root-owned source or a verified release.
- Standalone rollback re-checks the SHA-256 recorded for the previous version when it was
  installed, and refuses a version whose files changed or were never recorded.
- A release whose assets are not attested is still installable when `gh` is absent; the
  checksum comes from the same release. `AEGIS_REQUIRE_ATTESTATION=1` closes that.
- Developer ID signing and notarization remain unavailable (no Apple Developer account);
  `scripts/notarize-studio.sh` is a disabled hook driven by `APPLE_*` secrets.
