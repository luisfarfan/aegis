# ADR 0013: backup format 2, independent recovery, restore never restores permissions

Status: accepted (1.1.0)

## Context

Two defects were reproduced on f0060d5 (`docs/evidence/1.1.0/repro-backup.txt`).

1. Extra backup recipients only protected the outer container. The blobs inside stayed
   encrypted to the vault identity, so a recovery identity could not restore anything.
2. `registry.db` was restored as is. A session that was active at backup time and revoked
   later came back active.

Restore also wrote straight into the target, verified only the latest version of each
secret, accepted duplicate entries, and had no integrity data for entries.

## Decision

- **Format `aegis-backup/2`.**
  - Every inner blob (all versions, plus the fingerprint key) is re-encrypted to the full
    recipient set: the vault recipient plus every `--recipient`.
  - The outer container is encrypted to the same set.
  - The manifest lists the SHA-256 and size of every entry, and the counts of secrets and
    versions.
- **Creation:**
  - holds the home lock, so vault writes and rotations cannot interleave;
  - refuses during an unfinished rotation;
  - takes the registry snapshot with `VACUUM INTO`.
- **Restore:**
  - *Identity.* Restore accepts the vault identity or any recovery identity, and never
    installs it. The restored home gets a new identity, and every blob is re-encrypted to it.
  - *Validation before anything is written.* Only regular files are accepted. Paths must be
    safe and expected (`registry.db`, `vault/_system/fingerprint.age`,
    `vault/<uuid>/<n>.age`). Duplicates are refused, every hash and size must match the
    manifest, and nothing may be missing or extra.
  - *Staging.* The home is built in a sibling temporary directory and verified: every
    version of every secret is decrypted, and the counts are compared with the manifest.
    Only then is the directory renamed onto the target, which must not exist or must be an
    empty directory. An interruption never leaves a partial home at the target.
  - *Permissions.* Every session is revoked, pending or approved access requests are
    expired, approved run profiles are revoked and devices are suspended. The report shows
    the restored policy hash so the human can review it.
- Format 1 backups remain readable, with the identity they were made with.

## Limits

age gives confidentiality, not authenticity. Anyone who knows a public recipient can build a
backup that decrypts with that identity. The entry checks still hold for such a file, but its
*content* is attacker-chosen. Keep backups where only you can write them. Restore output shows
the backup's creation time and counts.
