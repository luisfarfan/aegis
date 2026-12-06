# Service manifests (brokered access, v1)

A service manifest describes **one upstream API, one credential, and the exact operations an
agent may call**. The agent names a service and an operation. It never supplies a host, a URL
or the credential. Apply manifests with `aegis service apply <file>` (human only; audited).

Schema: [`schemas/aegis.service.v1.schema.json`](../schemas/aegis.service.v1.schema.json).
Examples: [`examples/services/`](../examples/services/).

```yaml
version: 1
name: openai
description: OpenAI API
base_url: https://api.openai.com
environment: any
sensitivity: standard
credential:
  ref: aegis://shared/any/openai/api-key
  scheme: bearer
limits: { requests_per_minute: 30, timeout_ms: 60000 }
operations:
  list_models: { method: GET, path: /v1/models }
  get_model:
    method: GET
    path: /v1/models/{model}
    params: { model: "^[a-z0-9.:-]{1,64}$" }
  chat: { method: POST, path: /v1/chat/completions, body: json, headers: [OpenAI-Organization] }
```

## Fields

| Field | Rules |
|---|---|
| `name` | `[a-z0-9_-]{1,64}` |
| `base_url` | Must be `https://`. No userinfo, query or fragment. The `Host` header always comes from here. |
| `environment` | The environment the credential belongs to. Used for policy and session-scope checks. |
| `sensitivity` | `standard` or `high`. A `high` service is refused while the vault identity is a same-user file (isolation `none`), unless the human starts the gateway with `--allow-weak-isolation`. Isolation is `keychain` for the Keychain backend. (`separate-user` exists in the gateway library but cannot be configured from the v1 CLI.) |
| `allow_private_network` | **Test-only.** Allows loopback, private and link-local destinations (for local mocks). |
| `allow_insecure_http` | **Test-only.** Allows `http://`. |
| `credential.ref` | The `aegis://` reference to attach |
| `credential.scheme` | `bearer` (`Authorization: Bearer …`), `header` (custom `header:`, e.g. `X-Api-Key`), `basic` (`username:` plus the secret as password), or `query` (`query_param:`, e.g. `key`) |
| `limits.max_request_bytes` | default 256 KiB, max 1 MiB |
| `limits.max_response_bytes` | default 4 MiB, max 16 MiB; the response is streamed and cut off at the limit |
| `limits.timeout_ms` | default 30 s, max 120 s |
| `limits.requests_per_minute` | per-session token bucket; default 60 |
| `limits.concurrency` | per-service; default 4, max 64 |
| `operations.<name>.method` | `GET`, `POST`, `PUT`, `PATCH`, `DELETE` or `HEAD` |
| `operations.<name>.path` | An absolute path template with `{param}` placeholders. No `..`, `//`, `?` or `#`. |
| `operations.<name>.params` | Optional regex per placeholder. Every value must also match `^[A-Za-z0-9._~-]{1,128}$`. |
| `operations.<name>.query` | Query parameters the caller may set. Nothing else is accepted. |
| `operations.<name>.headers` | Headers the caller may set. Forbidden headers and the credential header can never be listed. |
| `operations.<name>.body` | `none` (default), `json` or `text` |

**Forbidden request headers** (rejected at apply time and at call time): `Host`,
`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `Connection`, `Keep-Alive`,
`Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`, `Content-Length`, `Proxy-Connection`,
`X-Forwarded-For`, `X-Forwarded-Host`, `Forwarded`, `X-Real-IP`, `Expect`, and
`Accept-Encoding`, `Range`, `If-Range` (a compressed or partial response could carry the
credential past the scrubber). Header values containing CR, LF or NUL are rejected.

**Response headers returned to the agent:** `Content-Type`, `Content-Language`, `Retry-After`,
`X-Request-Id`, `ETag`, `Last-Modified`, `Cache-Control`. Everything else (including
`Set-Cookie`, `WWW-Authenticate` and `Location`) is dropped.

## Request path through the gateway

1. The agent calls MCP `services_invoke {service, operation, path_params, query, headers, body}`.
2. The MCP server forwards the request to the gateway socket. The gateway checks the peer UID
   against its allowlist.
3. The gateway checks the session: it must exist and be neither expired nor revoked. It
   checks `require_isolation`.
4. It checks the session's service scope, that the service exists, and the policy for
   `service.invoke`, with the service, the operation name, its HTTP method, the environment
   and the credential reference. A service outside the scope, an unknown service and a
   policy denial all get the same answer (`service 'x' is not available to this session`),
   so sessions cannot map services they may not use. When approval is required, the approval
   must name this operation and this manifest version, and must not have expired.
5. It **validates the request against the manifest**: the operation must be declared, path
   parameters must match their patterns, only allowlisted query parameters and headers are
   accepted, the body must have the declared kind, and the size limits apply. It then builds
   the URL from `base_url` and the operation's template. An invalid request never causes a
   credential or provider read. Sensitivity is checked against the caller's isolation.
6. It reads the credential from the vault (or from an authorized provider) and attaches it.
   It applies the rate limit per session.
7. It waits for a concurrency slot and sends, all within **one deadline** (`timeout_ms`), with
   **redirects disabled**. DNS answers and IP literals are checked against
   private, loopback, link-local, CGNAT, multicast and unspecified ranges, and the connection
   uses the vetted address (anti-rebinding).
8. A 3xx comes back as a status only, with `Location` stripped.
9. It filters response headers, then **scrubs the credential** from the headers and body. The
   scrubbed forms are raw, base64, base64url, URL-encoded (including stricter encoders that
   encode every byte or every non-alphanumeric byte) and hex (both cases). A JSON response is
   scrubbed again after parsing, because JSON escapes (`\u0041…`) decode into the value.
   With `scheme: basic`, the `user:secret` pair the gateway encoded is scrubbed too, and
   base64 is matched at every byte alignment (a secret inside a larger base64 document).
   Every match is replaced with `[REDACTED:aegis]`. A response is **withheld** (`withheld`)
   when it is compressed, or when the credential is still present once JSON `\u`/`\x`
   escapes and HTML entities are decoded (a text, NDJSON or HTML body the scrubber cannot
   rewrite in place). An upstream that transforms the credential in other ways (it holds the
   key, after all) is out of scope.
10. Authorization is checked again once the call is done: if the session was revoked or
    expired, the approval expired or the policy changed while the call was in flight, the
    response is discarded and the agent gets `denied`.
11. It writes an audit entry (`service.invoke`, target `service.operation`, outcome, status,
    duration; never bodies) and zeroizes the credential buffer.

`ok: true` in the response means the upstream returned 2xx.

## Writing safe manifests

- **Declare the narrowest operations you can.** A generic "proxy anything under `/`" operation
  turns the gateway into an open relay for that credential.
- **Prefer read-only operations for agents.** Gate write operations behind
  `require_approval: true` in the policy.
- **Use a credential scoped at the provider** (read-only token, project-scoped key). The gateway
  limits *how* the key is used; it cannot reduce what the key itself can do.
- **Mark services `sensitivity: high`** when they hold production or billing-capable
  credentials. They are refused to callers that run as the gateway's own user (use
  separate-user mode, [isolation.md](isolation.md)).
- **Test modes** (`allow_private_network`, `allow_insecure_http`) are refused for
  `production` services and for `sensitivity: high`.
- **Ask agents to request one operation at a time.** Approvals are per operation, so approving
  a read does not approve a write.
- **Responses reach the agent.** If an upstream returns other secrets in its body (for example a
  "get credentials" endpoint), the gateway only scrubs *the attached credential*. Do not declare
  such operations.
