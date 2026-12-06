---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0006: Refresh tokens rotate with one retry of the replaced token; any other reuse revokes the grant

## Context

`@cloudflare/workers-oauth-provider` 1.4.0 rotates the refresh token on every use and keeps the
replaced token valid until its replacement is first used. This ADR's first version kept that rule,
assuming a thief holding the replaced token gets one refresh. The 2026-12-06 red team (GPT, R-G2)
said otherwise, and reading and running the installed source confirmed it: every refresh stores
the *presented* token as the predecessor (`previousRefreshTokenId = providedTokenHash`), so a
thief who keeps presenting the replaced token keeps it valid, mints a fresh pair each time,
invalidates the harness's newer token, and slides the grant's idle expiry by 30 days each time
(prototype: three replays answered 200, the harness's token then answered 400). The library has no
reuse detection and no absolute grant lifetime when `refreshTokenIdleTTL` is set.

## Decision

yugate wraps the token endpoint (ADR-0009) and applies, under a per-grant lock, before the library
sees the request:

- The current refresh token is accepted. The just-replaced token is accepted once, and only within
  10 minutes of being replaced, so a harness that lost a refresh response can retry.
- The just-replaced token presented a second time or later, or any older token (kept as hashes in
  `retired_refresh` until the grant ends, looked up by primary key), revokes the whole grant (RFC 9700 §4.14.2 reuse detection).
- A grant is refused 90 days after approval regardless of use (absolute lifetime), and after 30
  days unused (the library's `refreshTokenIdleTTL`).

## Why not the obvious alternative

- **The library's rule unchanged** (this ADR's first version): lets a thief keep a grant alive
  indefinitely, as shown above.
- **Strict single use** (every used refresh token dies at once): a harness that loses one refresh
  response is locked out until the owner approves it again with a passkey.
- **Forking the library:** the wrapper reads two fields of the stored grant and needs no fork;
  ADR-0009's contract tests catch a format change.

## Consequences

A theft is detected the first time both the thief and the harness use the grant, and both lose
access; the owner re-approves the harness. A harness that loses a refresh response and retries
after more than 10 minutes, or twice, must be approved again. Owners re-approve every harness at
least every 90 days. Tests (001 step 6): predecessor once within 10 minutes accepted; second use,
late use and older tokens revoke; a thief-then-harness interleaving revokes; the absolute lifetime
with an injected clock. Revisit if the library adds reuse detection of its own.
