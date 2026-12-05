# ADR 0015: granular service approvals and gateway ordering

Status: accepted (1.1.0)

## Context

In 1.0 an approval for `service.invoke` covered the whole service, with no expiry.
Approving a request to *list* models also approved *creating* resources. The approval also
kept working after the service manifest was changed (new base URL, new operations).

The gateway read the credential before it validated the request against the manifest. Its
timeout did not include the wait for a concurrency slot. A response was returned even when
the session had been revoked while the call was in flight.

Scrubbing ran on raw bytes only. A JSON response that carried the credential with escapes
(`A…`) was decoded by the parser and returned in the clear. Stricter percent-encodings
were not scrubbed either.

## Decision

- **Approvals.**
  - A `service.invoke` request names **one operation** (`service_operation`). AEGIS stores
    with it the operation's HTTP method and the SHA-256 of the service manifest as applied.
  - `aegis access approve --ttl` sets an expiry: default 1h, 1 minute to 7 days.
  - An approval counts only for the same session, target, operation, environment and
    manifest version, and only before it expires.
  - Re-applying a changed service manifest marks its pending and approved requests
    `expired`. An old request cannot be approved after a change.
  - Approvals from 1.0 (no operation, no expiry) never count.
- **Policy.** Rules gain `service_operations` (globs) and `methods`, so a policy can allow
  reads (`methods: [GET, HEAD]`) and require approval for writes. As with other fields, an
  allow rule never matches a missing attribute, and a deny rule does.
- **Gateway order.** The gateway works through these steps:
  1. authenticate the session;
  2. load the manifest;
  3. **validate and build the request without the credential**;
  4. authorize the session (scope, policy with operation and method, approval);
  5. apply the isolation checks;
  6. read the credential (vault or provider);
  7. apply the rate limit;
  8. send within **one deadline** that also covers the concurrency wait;
  9. scrub the response;
  10. **re-check the session**, and discard the response if it was revoked meanwhile.
- **Scrubbing.** Added forms: full percent-encoding, percent-encoding of every
  non-alphanumeric byte, and upper-case hex. JSON responses are scrubbed again after
  parsing (`redact::scrub_json`).
- **Test modes.** `allow_private_network` and `allow_insecure_http` are refused for
  production services and for `sensitivity: high`.

## Consequences

- Agents must request each operation they need. The approval prompt shows
  `service.operation (METHOD)` and the TTL.
- Scrubbing remains a defence against accidental reflection. An upstream that holds the key
  can always transform it in ways no scrubber can recognize. Declare only operations whose
  responses do not carry credentials (docs/service-spec.md).
- Tests:
  - `approvals_are_per_operation_and_bound_to_the_manifest`;
  - `approvals_expire_and_die_with_the_contract`;
  - `service_policy_can_allow_reads_and_not_writes`;
  - `invalid_requests_never_read_the_credential`;
  - `a_session_revoked_mid_call_gets_nothing_back`;
  - `the_deadline_includes_waiting_for_a_concurrency_slot`;
  - `fragmented_and_encoded_reflections_are_scrubbed`;
  - `test_modes_are_refused_for_production_and_high_sensitivity`.
