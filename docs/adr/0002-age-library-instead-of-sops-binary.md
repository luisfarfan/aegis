# ADR 0002 — Vault encryption with the `age` library; SOPS as an interoperability provider

Status: accepted · 2026-12-05

## Context
The spec prefers SOPS + age. Neither the `sops` nor the `age` binaries are guaranteed to be
installed (they are not on the reference machine), and shelling out to an encryption binary
for every secret adds a process boundary where plaintext crosses pipes.

## Decision
* The AEGIS vault uses the **`age` Rust crate** (rage, by str4d; Apache-2.0/MIT; the reference
  Rust implementation of the age format) for X25519 recipients and scrypt passphrases.
  Each secret version is one standard `.age` file: it can be decrypted by the stock `age`
  CLI with the same identity — no lock-in.
* **SOPS** is supported as a provider: AEGIS discovers SOPS-encrypted files (metadata and
  key names are cleartext in SOPS) without decrypting, and reads values by invoking
  `sops --decrypt` only when the binary is installed and the operation is authorized. The
  capability is reported as unavailable otherwise.
* We do not implement any cipher, KDF or MAC ourselves.

## Consequences
Vault files are portable age files. SOPS users keep their files; AEGIS indexes them.
