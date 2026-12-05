# ADR 0011: crash-safe key rotation

Status: accepted (1.1.0)

## Context

In 1.0.0, `Vault::rotate` generated the new identity in memory, re-encrypted every blob to it
and only then stored it. A crash during re-encryption left blobs encrypted to an identity that
existed nowhere. This was reproduced on f0060d5 with `kill -9`
(`docs/evidence/1.1.0/repro-rotation-f0060d5.txt`). Retired identities were also written to
`keys/retired/*.txt` in plaintext, even with the keychain backend. A running gateway kept the
old identity and failed after `key retire`.

## Decision

Identities live in **slots** of the configured backend: `active`, `pending` and
`retired/<id>`. With the keychain backend every slot is a keychain item, so no identity is
written to disk. `keys/retired.idx` lists retired slot names (timestamps, not key material).

Rotation is a journaled, idempotent state machine. The home lock is held throughout.

1. Generate N, store it in `pending`, **read it back and compare**, then write
   `keys/rotation.json` (public recipients only).
2. Re-encrypt every blob: every version of every secret, plus the fingerprint key.
3. Verify every blob with N alone.
4. Commit:
   - store the old identity in a `retired` slot, read back and compare;
   - store N as `active`;
   - update `recipient.txt`;
   - delete `pending`;
   - remove the journal;
   - bump `keys/generation`.

Every identity in every slot is tried for decryption. So after an interruption at any point,
every value stays readable, and `aegis key rotate` completes the rotation. `key retire` is
refused while a journal exists, and deletes nothing until every blob decrypts with the active
identity alone.

`Vault::put` encrypts to `keys/recipient.txt`, which it reads under the lock. A vault object
opened before a rotation therefore never writes for a retired identity. Long-running holders
(the gateway) compare `keys/generation` before each credential read and reload when it changed.

## Verification

- `vault::tests::rotation_survives_an_interruption_at_every_stage`: seven failpoints,
  5 secrets × 3 versions, writes while interrupted, resume, retire.
- `key_rotation_survives_a_real_crash_at_every_stage` (CLI): `abort()` at each failpoint
  in a real process (`AEGIS_FAILPOINT`, debug builds only).
- `lab/verify-rotate.sh`: `kill -9` at 0.2 s, 0.6 s and 1.2 s with 400 secrets, then
  completion and restore verification. Evidence:
  `docs/evidence/1.1.0/rotation-crash-after-fix.txt`.
- `concurrent_writes_during_rotation_stay_readable` and
  `stale_vault_object_cannot_write_for_a_retired_identity`.
- `running_gateway_follows_a_key_rotation` (failed on the 1.0.0 gateway).

## Consequences

- Failpoints exist only in debug builds; release builds compile them out.
- A backup made before a rotation still needs the identity that was active when it was made
  (or a recovery recipient, ADR 0013).
