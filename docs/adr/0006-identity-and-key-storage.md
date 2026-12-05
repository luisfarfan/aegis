# ADR 0006 — Vault identity storage and fingerprint key

Status: accepted · 2026-12-05

## Decision
* Vault identity: age hybrid post-quantum identity (`AGE-SECRET-KEY-PQ-…`, ML-KEM-768 + X25519). Backends: `keychain` (macOS Keychain / Secret Service via the
  `keyring` crate) or `file` (`$AEGIS_HOME/keys/identity.txt`, 0600). `aegis init` picks
  `keychain` when available interactively, `file` otherwise / in CI / with `--key-backend file`.
* Fingerprint key: 32 random bytes, stored **encrypted in the vault** (`vault/_system/fingerprint.age`).
  Fingerprints are `HMAC-SHA256(key, value)`, hex, truncated to 128 bits.
* Key rotation re-encrypts every blob to the new identity; retired identities are kept
  until explicitly retired. Recovery: a backup + the identity (or an identity export wrapped
  with an age passphrase).

## Consequences
In `file` mode, same-user processes can read the identity (THREAT_MODEL A1); `aegis doctor`
reports the isolation level.
