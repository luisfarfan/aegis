# ADR 0020: typed secret values and injection as a file

Status: accepted (2.0)

## Context

Up to 1.2 a value was an opaque string of at most 64 KiB. The `kind` column held the
detector that classified it (`aws-access-key`, …), not what the owner stored. Service
account JSON, certificates and private keys were stored like passwords, with nothing to catch
a truncated paste. A run could only put values into environment variables, so a credential
file (a GCP service account, an APNs `.p8`) had to be written to disk by hand, and left
there.

## Decision

- **A type per ref** (`secrets.secret_type`): `generic`, `api_key`, `token`, `password`,
  `connection_string`, `service_account_json`, `certificate`, `private_key`, `file`. A put
  with no type keeps the ref's type. A new ref with no type is `generic`.
- **A format check on every put**, before anything is written. A refused value creates no ref
  and no version. Error messages name the rule (single line, PEM block, scheme, JSON object
  with `type`), never the value.
  - `api_key`/`token`: one line, no whitespace;
  - `connection_string`: `scheme://…`;
  - `service_account_json`: a JSON object with `type`;
  - `certificate`: a complete `CERTIFICATE` PEM block;
  - `private_key`: a complete `… PRIVATE KEY` PEM block;
  - `file`: any bytes.
- **Sizes**: 64 KiB for text types, 1 MiB for `file`, `certificate`, `private_key` and
  `service_account_json`. Only `file` accepts non-UTF-8 or NUL bytes.
- **`as: file` in `aegis.yaml`.** `aegis run` creates a 0700 directory under the temporary
  directory and one 0600 file per entry, created with `O_EXCL|O_NOFOLLOW` and named by
  index, never by key. The variable is set to the file's path. Such a run is supervised
  (as for OpenBao leases, ADR 0016) and not `exec`'d. When the child exits, the files are
  overwritten and removed.
- **`exec` refuses a plan that needs cleanup.** This turns a programming error into an error
  instead of a leaked file.
- **Agent profiles refuse `as: file` entries.** Approved runs hand variables to the agent-side
  runner over the socket (ADR 0014). A file that runner would have to create and remove is
  not part of the 2.0 protocol.

## Consequences

- A run killed with SIGKILL leaves its files in the temporary directory (mode 0600 in a
  0700 directory of the same user) until the OS cleans it. This is the same limit as
  leases, and it is documented.
- Overwriting before unlinking is best effort on copy-on-write filesystems and SSDs.
- Existing refs migrate as `generic` (schema v4). Nothing about their values changes.
