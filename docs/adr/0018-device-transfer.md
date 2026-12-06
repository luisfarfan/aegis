# ADR 0018: explicit, encrypted transfer between a developer's devices

Status: accepted (1.1.0)

## Context

The same developer works on more than one machine, for example a Mac and a Lenovo laptop.
Each machine runs its own AEGIS vault. The specification (§13) asks for:

- a lightweight, explicit and encrypted way to move chosen secrets between machines;
- an independent identity per device;
- specific permissions, and access limited to an authorized set;
- revocation of future transfers;
- an audit of what happened.

It rules out:

- sharing the whole vault automatically;
- copying private keys between machines;
- a sync server, a distributed database, or a mandatory cloud dependency.

## Decision

1. **A device is a vault.** On first use, `aegis device card --name <name>` creates:
   - a random device id;
   - an Ed25519 signing key (ed25519-dalek), stored as a vault blob and encrypted to the
     vault's own age identity. It therefore rotates with the vault and is included in its
     backups. It never leaves the vault in clear.

   The device's **card** holds only public data: id, name, the Ed25519 verifying key and the
   vault's age recipient. Its fingerprint is a SHA-256 over both public keys.
2. **Trust is added by a human, after comparing fingerprints.** `aegis device add <name>
   --card …` shows the card's fingerprint and asks for confirmation (`--yes` without a
   terminal). The two screens must show the same value. A device cannot add its own card. An
   agent environment is refused (`require_human`).
3. **Nothing flows without a grant.** `aegis device grant <name> <pattern>` allows refs to
   flow to and from that device.
   - A pattern is an exact ref or `aegis://namespace/environment/prefix*`.
   - Namespace and environment are always literal, so no grant spans namespaces or
     environments. "The whole vault" cannot be granted.
   - Grants apply in both directions: the sender exports only granted refs; the receiver
     refuses a package that carries any ref it did not grant to that sender.
4. **Packages are files.** `aegis device export <name> --out FILE [--only PATTERN]` writes a
   package of the granted vault refs. Remote-provider refs are links, not values, so they
   are never sent. The package:
   - `body` = {from, to (device id), seq, created_at, entries [{ref, name, sender version,
     value}]};
   - `signature` = Ed25519 over a domain-separation prefix and the exact body bytes;
   - the envelope is age-encrypted to the receiver's recipient.

   Any channel works: a USB stick, AirDrop, a file share. Nothing is uploaded.
5. **The receiver checks everything before writing.** `aegis device import FILE`:
   - decrypts with its own identity (a package for another device does not open);
   - finds the sender by id among registered devices (unknown devices are refused);
   - verifies the signature with the key stored for that device, which defeats
     impersonation;
   - checks that `to` is its own id (not re-addressed) and that the sender is not revoked;
   - checks that `seq` is greater than the last one applied from that sender, so a replay
     or an out-of-order package is refused;
   - checks that every entry is within its grants for that sender.

   A refused package writes nothing and its errors never contain values.
6. **Conflicts are explicit.** For each entry the receiver plans one of:
   - `new`;
   - `unchanged` (same value);
   - `update` (the receiver has not changed the ref since it last came from this sender);
   - `stale` (already has that sender version or newer);
   - `conflict` (changed on both sides, or exists locally and never came from this sender).

   With any conflict, nothing is applied unless the human chooses `--prefer local` (skip the
   conflicting entries) or `--prefer incoming` (store the incoming value as a new version).
   Earlier versions remain in the vault, so nothing is lost. `--dry-run` shows the plan.
7. **Revocation is for the future.** `aegis device revoke <name>` stops exports to the
   device and imports from it. A device keeps what it already received, so `revoke` lists
   every ref ever sent to it, to rotate upstream if the device is lost or untrusted.
8. **Audit.** Every step is recorded with metadata only: identity, add, grant, ungrant,
   export (seq and refs) and import (seq and counts per action). The registry keeps
   `device_transfers` (ref, versions, seq, direction) for conflict detection and revocation
   reports. Schema v3.

## Consequences

- No server and no background sync: a transfer happens when a human moves a file. That is
  deliberate for 1.1.0. A later version can add a transport without changing the package.
- The sender's version numbers are compared only per sender. Two devices editing the same
  ref is reported, not merged.
- After a vault key rotation the device's recipient changes. Peers must re-add the new card;
  packages in flight still open while the old identity is retained.
- A restored backup carries the device identity. Restoring onto another machine as a
  *second* device would clone it. Instead, give the new machine its own vault and card.
- Certification: `lab/devices.sh` runs two independent local homes (Mac, Lenovo) and a
  never-trusted third device. It covers grants, both directions, dry run, replay, tampering,
  an unknown sender, misaddressed packages, conflicts with both `--prefer` choices, version
  history, revocation with the known-refs report, audit verification and a canary sweep.
  `crates/aegis-core/tests/devices.rs` covers impersonation: a known sender's id signed
  with another key.
