---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0001: One Durable Object holds all state; the OAuth library runs on its SQLite, not Workers KV

## Context

yugate is single-owner and security-first. Revoking a harness (002) and the kill switch (003) must
take effect at once. `@cloudflare/workers-oauth-provider` 1.4.0, which yugate uses as its
authorization server, reads and writes a binding named `OAUTH_KV` (only `get`, `put`, `delete`,
`list`). Workers KV is eventually consistent across Cloudflare locations; the library's own docs
call its KV replay marker "best effort across Cloudflare locations". A prototype on 2026-12-06 ran
the library inside a SQLite-backed Durable Object with a 30-line adapter giving it the same four
methods over a SQLite table: discovery, DCR, PKCE, code reuse, refresh rotation and revocation all
behaved as documented, and a revoked token failed on the very next request.

## Decision

All of yugate's state (OAuth clients, grants, tokens, passkeys, sessions, connections,
credentials, profiles, tool catalogs) lives in one SQLite-backed Durable Object class `Gateway`,
one instance named `owner`. The OAuth library runs inside that object with `env.OAUTH_KV` set to
the SQLite adapter. The Worker only forwards requests to it. Token-endpoint and
authorization-completion requests run one at a time through an in-object mutex.

## Why not the obvious alternative

- **A real KV namespace, as the library's README says:** a revoked token or grant could still pass
  at another location until KV propagates, and read-then-write steps (code redemption, refresh
  rotation) are not atomic across locations. That breaks "revoked means refused" and 003's kill
  switch.
- **Several Durable Objects (per grant, per connection):** gives scale a single owner does not
  need and loses atomic writes across tables (deleting a profile and revoking its grants, the kill
  switch, a consistent backup, rewrapping every credential on key rotation).
- **Hand-rolling the authorization server on SQLite:** possible, but re-implements PKCE, CIMD,
  DCR validation, RFC 9207 `iss`, resource binding and token hashing that the library already has
  and Cloudflare maintains.

## Consequences

- The adapter is a compatibility obligation: its tests must cover TTL expiry, prefix listing and
  cursor paging, and a library upgrade must re-run the AS tests and attack suite before merge.
- The object lives in one location, so harnesses far from it (Claude Desktop calls from
  Anthropic's cloud) pay one extra round trip.
- One object handles about 1,000 requests a second; revisit only if yugate ever gains more than one
  user.
- 003's backup exports the `oauth_kv` table with the rest.
