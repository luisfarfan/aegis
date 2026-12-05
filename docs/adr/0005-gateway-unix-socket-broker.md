# ADR 0005 — Credential gateway: explicit broker over a unix socket, not an HTTP proxy

Status: accepted · 2026-12-05

## Decision
`aegis gateway serve` is a foreground process started by the human. It listens on a unix
domain socket (`$AEGIS_HOME/run/gateway.sock`, 0600). Clients (the MCP server, the REIN
contract, tests) send one newline-delimited JSON request:
`{session_token, service, operation, path_params, query, headers, body}`.
The gateway validates the session and policy, builds the outbound request from the
**applied service manifest** (fixed base URL, method, path template, allowlisted
params/headers), attaches the credential, sends it with redirects disabled through a
resolver that blocks private address space, scrubs the response and returns it.

Rejected: a universal MITM proxy (TLS interception, CA installation, huge surface) and a
local HTTP API (inbound HTTP parsing = smuggling surface; any local process can hit a port).

## Consequences
Agents can only reach what a human declared. New APIs require a service manifest.
