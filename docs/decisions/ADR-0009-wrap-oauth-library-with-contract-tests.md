---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0009: yugate wraps the OAuth library at `/authorize`, consent completion and `/token`, and pins the internals it reads with contract tests

## Context

yugate uses `@cloudflare/workers-oauth-provider` 1.4.0 as its authorization server (ADR-0001).
Reading and running its source on 2026-12-06 showed gaps yugate's guarantees depend on: it
fetches Client ID Metadata Documents inside `parseAuthRequest` (so an anonymous `/authorize`
makes outbound requests), it keeps a replayed refresh predecessor valid indefinitely (ADR-0006),
it revokes earlier grants only best-effort (ADR-0003), and `completeAuthorization` and the API
handler expose no grant ID. Closing these needs yugate code around the library that reads some of
its internals: the shape `<userId>:<grantId>:<secret>` of codes and tokens, the `grant:<userId>:<grantId>`
key, and the stored grant's `refreshTokenId` and `previousRefreshTokenId` (SHA-256 hex of the
token).

## Decision

- `/authorize`: without an owner browser session, yugate checks syntax only and never calls
  `parseAuthRequest`.
- Consent completion: yugate calls `completeAuthorization` with `revokeExistingGrants: false`,
  takes the grant ID from the returned code, verifies it against its own `grantRef` in the stored
  grant, and writes `grant_meta` before sending the redirect.
- `/token`: yugate pre-checks under a per-grant lock (shape, grant exists, `grant_meta` present
  and unrevoked, lifetime, refresh reuse rule) before the library's client lookup, and post-checks
  the grant is still unrevoked before returning tokens.
- A library-contract test file asserts every internal yugate reads. It runs in every
  `scripts/check-001.sh`. A library upgrade is merged only with the contract tests, the AS tests
  and the attack suite green.

## Why not the obvious alternative

- **Use the library as documented and accept its behaviour:** leaves the refresh replay, the
  lingering grants and anonymous outbound fetches (001 red team R-G2, R-G3, R-M2).
- **Fork the library:** yugate would own every future security fix by hand; the wrapper needs
  only read access to two record fields and the token shape.
- **Hand-roll the authorization server:** rejected in ADR-0001.

## Consequences

A library upgrade that changes the token shape or the grant fields fails the contract tests
instead of silently disabling reuse detection or revocation. If the library gains reuse
detection, an absolute lifetime and a grant ID in its results, shrink the wrapper and revisit
ADR-0003 and ADR-0006. Tests: 001 step 1 (contract), steps 4 and 6 (behaviour).
