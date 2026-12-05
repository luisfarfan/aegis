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
aegis backup --out ~/backups/aegis-$(date +%F).age
```

A backup is one age-encrypted tar holding a consistent copy of `registry.db` (`VACUUM INTO`),
all vault blobs, and a manifest (format `aegis-backup/1`, AEGIS version, timestamp, counts, recipients). It is encrypted to your vault recipient
plus any `--recipient`. **It never contains the identity or the scan key.** Backup is
human-only and audited.

## 3. Restore

Restore only into an **empty** `AEGIS_HOME`: AEGIS refuses to overwrite an existing vault.

```bash
export AEGIS_HOME=~/.local/share/aegis      # or a fresh directory
aegis restore --from ~/backups/aegis-2026-12-05.age --identity-export ~/safe/aegis-identity.age
#   or: --identity-file <recovery identity>  (a plain AGE-SECRET-KEY-PQ-… file)
#   --backend keychain                      to put the identity in the macOS Keychain
aegis doctor
aegis audit verify
aegis secret list
```

Restore decrypts with the given identity, checks the manifest format, rejects any tar entry with
an unsafe path (absolute or `..`), then installs the identity, the registry and the vault blobs.
The age payload is authenticated, so a tampered backup fails to decrypt.

After restoring on a new machine:

1. Re-add discovery roots if paths changed (`aegis roots list`), then run `aegis scan`.
2. Sessions from the old machine still exist in the registry. Revoke any you do not recognize
   (`aegis session list`, `aegis session revoke`).
3. Restart the gateway.

## 4. Key compromise or loss

| Situation | Action |
|---|---|
| Identity exposed (laptop stolen, file copied) | Rotate **the upstream credentials** stored in AEGIS: the attacker can decrypt old blobs and backups. Then `aegis key rotate`, `aegis key export` again, and new backups. |
| Routine rotation | `aegis key rotate` creates a new identity and re-encrypts every blob. The old identity stays in `keys/retired/` until `aegis key retire`. |
| Identity lost, no export | The vault and backups cannot be decrypted. That is the point. Re-import from the original sources. |
| Registry corrupted, vault intact | Restore the latest backup into a new home. Compare `aegis secret list` with the vault. |

## 5. Test your recovery

The certification flow (`lab/e2e.sh`, steps 18–19) backs up, restores into a clean directory,
verifies the audit chain, and checks that no canary value appears in the backup or the
restored registry. Do the same with your own data once:

```bash
AEGIS_HOME=$(mktemp -d)/h aegis restore --from latest.age --identity-export ~/safe/aegis-identity.age && echo restore OK
```
