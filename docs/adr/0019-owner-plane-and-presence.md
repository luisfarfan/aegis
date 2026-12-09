# ADR 0019: the owner plane and presence signatures

Status: accepted (2.0)

## Context

In separate-user mode (ADR 0014) the vault, the registry and the key belong to the custodian
account (`_aegis` on macOS, `aegis` on Linux). Agents run as the owner's own UID and reach
the custodian only through the agent socket, which never returns a value. Up to 1.2, Studio
resolved `AEGIS_HOME` for the user running it, so on an isolated installation it opened an
empty home. The CLI asked the owner to run admin commands as the custodian with `sudo`.

Studio could not simply get an admin socket for the owner's UID. Every process the owner runs
has that UID, agents included. A socket that trusts the UID trusts the agents too, and
"sin debilitar el aislamiento" rules that out.

What tells the owner apart from an agent running as the same user is a human at the keyboard.
On a Mac with a Secure Enclave, user presence (Touch ID, or the login password as a fallback)
proves that. A process can ask for it, but it cannot fake it.

## Decision

- **A second socket on the custodian's gateway, the owner plane.** Its path is
  `/var/aegis-run/owner.sock` on macOS and `/run/aegis/owner.sock` on Linux. It is created
  by `aegis gateway serve --owner-socket … --owner-user <name>`, and
  `aegis isolation setup --owner-user` wires it in (the default is the invoking user). The
  peer UID must be in the owner list. That check alone grants nothing: every request also
  needs a valid owner session.
- **Presence keys.** `aegis owner init` creates a P-256 key in the Secure Enclave with the
  `userPresence` access control, through the `aegis-presence` helper (CryptoKit). The key
  cannot leave the chip. The file `~/.config/aegis/owner-presence.key` holds only its
  `dataRepresentation`, an opaque handle that is useless on another device. The custodian
  enrolls the public key (`owner_keys`, x963 point, base64) through `aegis owner register`,
  run as the custodian once with `sudo`. Software keys exist only in tests (`testkit`
  feature) and in the lab's fake helper.
- **Challenges.** The custodian issues a nonce with a purpose and a summary. The client signs
  the following text with ECDSA P-256 SHA-256, DER-encoded, verified with `ring`:

  ```
  AEGIS-OWNER-V2
  <purpose>
  <nonce>
  <binding>
  <summary>
  ```

  - A challenge lives 120 s and is consumed before the signature is checked, so a failed
    attempt cannot be retried.
  - Issuance is limited to 12 per minute.
  - The summary, written by the custodian as one line, is the Touch ID prompt: "AEGIS: Show
    the value of aegis://…".
    - It is part of the signed text, and the helper builds the prompt from that line alone,
      refusing anything that is not an `AEGIS-OWNER-V2` challenge.
    - An agent that shares the owner's UID can run the helper itself, but it cannot show one
      action and have another signed: the custodian checks the signature against the
      summary it wrote.
    - V1 put the prompt text in the caller's hands. The independent 2.0 review found this,
      and V2 replaced it.
- **Sessions.** A `session` signature opens a 10-minute owner session.
  - The token has the prefix `aegis_ot_`. It is stored hashed in `owner_sessions`, apart from
    agent sessions, and is never accepted on the agent plane.
  - Session requests are read-only metadata, the same as Studio's views.
- **Step-up.** Some requests need their own signature, bound by `binding` to the SHA-256 of
  the request's canonical JSON and used once:
  - requests that return a value (`secret_value`, reveal or copy, and `profile_run`, the
    values of an approved profile for `aegis owner run`);
  - requests that change a value (put, rollback, delete);
  - requests that widen access (import, link, share, provider add, approvals, policy, backup,
    init).

  A signature for "show A" cannot be replayed for "show B" or "delete A".
- **One request type.** `aegis_core::owner_api::Req` is both Studio's IPC and the owner
  plane's API. Local mode runs it in-process with `Via::Studio`. The owner plane runs it as
  the custodian with `Via::OwnerPlane` (audited as `via: owner-plane`). Both paths go through `crate::admin`, which audits
  every operation.
  - `owner.presence` records each signature check, whether accepted or denied, with the peer
    UID.
  - `secret.reveal` and `secret.copy` record each value read.
- **Studio picks its mode.**
  - **Owner mode** when `AEGIS_OWNER_SOCKET` is set, or when this user has no home of their
    own and the owner socket exists.
  - **Local mode** otherwise.
  - In owner mode Studio keeps one `OwnerClient`. Touch ID opens a session. If the session
    expires or the custodian restarts, Studio logs in once more and retries the request.
- **Copy never reaches the webview.** `copy_secret` is a Tauri command:
  - it fetches the value with purpose `copy`;
  - it writes the value to the clipboard as concealed (excluded from history);
  - it clears the clipboard after 1–300 s, but only if the clipboard still holds that value;
  - it returns only `{copied, clear_after}`.

  Reveal does return the value to the webview, because showing it is the point. The sheet
  hides it again after 30 s.
- **CLI.** `aegis owner init|register|keys|revoke|status|reveal|copy|put|run` uses the same
  client (`aegis_core::owner_client`), so the CLI and Studio share one code path to the
  custodian.

## Consequences

- Studio works in separate-user mode without the owner's UID gaining any standing access: an
  agent that connects to the owner socket gets nothing without a fresh Touch ID.
- **Residual risk.** An agent running as the owner's UID can start the helper itself, which
  makes the owner see a genuine Touch ID prompt. Mitigations:
  - the prompt text comes from the custodian and names the exact operation;
  - every presence check is audited;
  - the owner should refuse any prompt they did not ask for.

  `docs/isolation.md` and `THREAT_MODEL.md` document this.
- Without a Secure Enclave (Intel Macs without T2, Linux), the owner plane is unavailable.
  The owner uses `sudo -u <custodian> aegis …` as before. A Linux presence backend (FIDO2,
  for example) is left for later.
- Owner keys are bound to the Secure Enclave of the device that made them. A restore revokes
  every owner key and owner session and drops pending challenges, as it does for agent
  sessions and device identities (ADR 0018). The owner then runs `aegis owner init` on the new
  installation.
