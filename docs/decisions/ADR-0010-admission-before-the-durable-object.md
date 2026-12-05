---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0010: Admission control happens before the Durable Object, and nothing holds a global lock across network I/O

## Context

All of yugate runs in one Durable Object (ADR-0001). The 2026-12-06 red teams showed how one
object can be starved or its quota spent: anonymous `/authorize` requests made it fetch
attacker-chosen CIMD URLs; a single mutex around the token endpoint and authorization completion
was held across the library's CIMD fetch (up to 10 s), so one slow document stalled every
refresh; rejections were written to a SQLite `rate_limits` table, so a flood also spent the daily
row-write quota; and every request, even with no token, woke the object. The library's token
endpoint does exactly one client lookup (possibly a CIMD fetch) and no network I/O after reading
and writing the grant (source, 2026-12-06).

## Decision

- The Worker answers by itself: 403 for a foreign `Host` or `Origin`, 404 or 405 for unknown paths
  and methods, 413 for oversized bodies (1 MB at `/mcp`, 16 KB at OAuth and page endpoints), and
  the 401 challenge for `/mcp` without a bearer token of the library's shape. It applies the Rate
  Limiting binding per client IP on `/register`, `/authorize`, `/setup`, `/cli/login` and
  `/token` when the binding is configured.
- Inside the object, rate limits are in-memory token buckets; a rejected request never writes to
  storage.
- No untrusted network I/O happens for anonymous requests (ADR-0009), and no lock is global:
  per-grant locks at `/token`, per-consent-handle locks at completion, a 5 s wait limit and then
  503 with `Retry-After`.
- Concurrency budgets in memory: 4 CIMD resolutions, 32 tool calls, 4 cold catalog fetches, a
  fan-out of 12 connections per `tools/list`, 24 MB of buffered upstream bytes. Owner pages are
  outside these budgets.

## Why not the obvious alternative

- **A thin Worker that forwards everything** (001's first plan): every junk request wakes and
  bills the object.
- **One global mutex:** simple, but couples every harness to the slowest CIMD host.
- **Rate limits in SQLite:** survive eviction, but turn a flood into storage writes and quota
  burn.
- **WAF rate limiting rules:** plan-dependent and outside the code; the Worker binding travels
  with the Worker and works under `wrangler dev`.

## Consequences

The Worker duplicates a few checks (Host, Origin, bearer shape) that the object also makes; both
must change together. The Rate Limiting binding is approximate and per location, so it is a coarse
filter; the in-object buckets are the precise ones. On Workers Free, the account's daily request
quota still caps availability (001 owner question O1). Test: 001 criterion 13 (owner sign-in,
approval and revoke within 2 s under four hung CIMD fetches and twenty streams; edge-refused
requests never reach the object).
