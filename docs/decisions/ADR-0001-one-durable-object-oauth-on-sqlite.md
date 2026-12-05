---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0001: One Durable Object holds all state; the OAuth library runs on its SQLite, not Workers KV

## Context

yugate is single-owner and security-first. Revoking a harness (002) and the kill switch (003) must
take effect at once. `@cloudflare/workers-oauth-provider` 1.4.0, which yugate uses as its
authorization server, reads and writes a binding named `OAUTH_KV`. Reading its source (2026-12-06)
shows it calls only `get` (as JSON), `put` (with `expiration`, `expirationTtl` and `metadata`),
`list` (prefix, limit, cursor, reading each key's `metadata`) and `delete`. Workers KV is
eventually consistent across Cloudflare locations; the library's own docs call its KV replay
marker "best effort across Cloudflare locations". A prototype on 2026-12-06 ran the library inside
a SQLite-backed Durable Object with an adapter giving it those four methods over a SQLite table:
discovery, DCR, PKCE, code reuse, refresh rotation and revocation all behaved as documented, and a
revoked token failed on the very next request.

## Decision

All of yugate's state (OAuth clients, grants, tokens, passkeys, sessions, connections,
credentials, profiles, tool catalogs) lives in one SQLite-backed Durable Object class `Gateway`,
one instance named `owner`. The OAuth library runs inside that object with `env.OAUTH_KV` set to
an adapter over synchronous SQLite calls. The Worker in front rejects what it can without waking
the object (ADR-0010) and forwards the rest. OAuth writes are serialised by keyed locks (per grant
at the token endpoint, per consent handle at completion), never by one global lock (ADR-0010).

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
  and Cloudflare maintains. What 1.4.0 lacks is added around it instead (ADR-0009).
- **One global mutex around the token endpoint and completion** (this ADR's first version): the
  library fetches Client ID Metadata Documents inside those requests, so one slow document would
  stall every harness's refresh.

## Consequences

- The adapter is a compatibility obligation: its tests cover absolute and relative expiry,
  metadata returned by `list`, prefix listing and cursor paging past 1,000 keys (001 step 1), and a
  library upgrade must re-run the library-contract tests, the AS tests and the attack suite before
  merge (ADR-0009).
- The object lives in one location, so harnesses far from it (Claude Desktop calls from
  Anthropic's cloud) pay one extra round trip.
- One object handles about 1,000 requests a second; revisit only if yugate ever gains more than one
  user.
- 003's backup exports the `oauth_kv` table with the rest, including the `setup` row (ADR-0002).
