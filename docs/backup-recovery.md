# Backup and recovery

AEGIS keeps two things that matter: the **registry** (metadata, policy, sessions, audit) and the
**vault** (encrypted values). Both are useless without the **identity**, the age private key in
the Keychain or `keys/identity.txt`. Back up the identity and the data **separately**.

## 1. Export the identity (once, and after every rotation)

```bash
aegis key export --out ~/safe/aegis-identity.age     # prompts for a passphrase (scrypt-wrapped age file)
```

Keep it offline: a password manager attachment, a USB key in a drawer, or paper. Whoever has the
export **and** the passphrase can decrypt every backup.

Optionally, create a dedicated recovery identity on another (ideally offline) machine and add
its public recipient to every backup:

```bash
# on the recovery machine
AEGIS_HOME=/secure/aegis-recovery aegis init --backend file
AEGIS_HOME=/secure/aegis-recovery aegis key recipient          # prints age1pq1…
# on your machine
aegis backup --out b.age --recipient age1pq1…
```

To restore with it, use `--identity-file /secure/aegis-recovery/keys/identity.txt`.

## 2. Create backups

```bash
aegis backup --out ~/backups/aegis-$(date +%F).age [--recipient age1pq1…]
aegis backup --verify ~/backups/aegis-2026-12-05.age     # check it; restores nothing
```

A backup (format `aegis-backup/2`, [ADR 0013](adr/0013-backup-v2-recovery.md)) is one
age-encrypted tar holding:

- a consistent copy of `registry.db` (`VACUUM INTO`);
- every version of every vault value, and the scan fingerprint key, each **re-encrypted to
  the full recipient set**: your vault recipient plus every `--recipient`;
- a manifest with the format, AEGIS version, timestamp, counts, recipients, and the SHA-256
  and size of every entry.

A recovery identity therefore restores everything on its own. **A backup never contains the
identity.**

Creating a backup:

- is human-only and audited;
- holds the home lock, so no vault write or key rotation can interleave;
- is refused while a key rotation is unfinished (finish it with `aegis key rotate` first).

## 3. Restore

Restore into a home that does not exist, or is an empty directory:

```bash
export AEGIS_HOME=~/.local/share/aegis      # or a fresh directory
aegis restore --from ~/backups/aegis-2026-12-05.age --identity-export ~/safe/aegis-identity.age
#   or: --identity-file <recovery identity>  (a plain AGE-SECRET-KEY-PQ-… file)
#   --backend keychain                      to put the new identity in the macOS Keychain
aegis doctor
aegis audit verify
aegis secret list
```

What restore does:

1. **Checks before writing anything.** It decrypts with the given identity. It accepts only
   regular files at expected paths, and refuses duplicates. Every entry's hash and size must
   match the manifest, with nothing missing or extra.
2. **Builds the home in a staging directory** next to the target. It generates a **new
   identity** and re-encrypts every value to it. It then decrypts every version to check it,
   and compares the counts with the manifest. Only then is the directory renamed onto the
   target. An interruption leaves the target untouched.
3. **Never restores permissions.** Every session is revoked, pending and approved access
   requests are expired, approved run profiles are revoked and devices are suspended. The
   report shows the restored policy's hash, so you can review it.

Format 1 backups (AEGIS 1.0) are still readable, with the identity they were made with.

After restoring on a new machine:

1. Re-add discovery roots if paths changed (`aegis roots list`), then run `aegis scan`.
2. Review the policy (`aegis policy show`). Then create new sessions and re-approve run
   profiles as needed (`aegis profile approve`).
3. Export the new identity (`aegis key export`) and make a fresh backup.
4. Restart the gateway.
5. If you use [device transfer](devices.md), check the devices (`aegis device list`). The
   restored home keeps this device's own identity and signing key, which are vault values,
   and peers stay suspended until you grant them again. Do not keep running both the old and
   the restored home as two devices.

**Authenticity limit.** age encrypts but does not sign. Anyone who knows one of your public
recipients can build a backup that decrypts with your identity. The checks above still hold for
such a file, but its content is chosen by whoever made it. Store backups where only you can
write, and check the creation time and counts that restore prints.

## 4. Key compromise or loss

| Situation | Action |
|---|---|
| Identity exposed (laptop stolen, file copied) | Rotate **the upstream credentials** stored in AEGIS: the attacker can decrypt old blobs and backups. Then `aegis key rotate`, `aegis key export` again, and new backups. |
| Routine rotation | `aegis key rotate` creates a new identity and re-encrypts every blob. It is journaled and resumable: if it is interrupted, run it again and it finishes ([ADR 0011](adr/0011-crash-safe-key-rotation.md)). The old identity stays in a retired slot of the same backend until `aegis key retire`. A running gateway follows the rotation. |
| Identity lost, no export | The vault and backups cannot be decrypted. That is the point. Re-import from the original sources. |
| Registry corrupted, vault intact | Restore the latest backup into a new home. Compare `aegis secret list` with the vault. |

## 5. Test your recovery

The certification flow (`lab/e2e.sh`, steps 18–19) backs up, restores into a clean directory,
verifies the audit chain, and checks that no canary value appears in the backup or the
restored registry. The tests in `crates/aegis-core/src/backup.rs` cover hostile
archives, interrupted restores, independent recovery and permission revocation. Do the same with your own data once:

```bash
AEGIS_HOME=$(mktemp -d)/h aegis restore --from latest.age --identity-export ~/safe/aegis-identity.age && echo restore OK
```
