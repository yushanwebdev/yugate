---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0006: Refresh tokens rotate with a one-predecessor grace window

## Context

The 001 work file first said a refresh token "rotates on every use". `@cloudflare/workers-oauth-provider`
1.4.0 rotates on every use but keeps the token just replaced valid until its replacement is first
used. A prototype on 2026-12-06 confirmed it: the replaced token worked once more before its
successor was used and was refused after; tokens older than that were refused.

## Decision

Keep the library's rule. A refresh issues a new refresh token; the one it replaced stays usable
only until the new one is first used; any older token is refused. Criterion 3 of 001 states this.

## Why not the obvious alternative

**Strict single use** (every used refresh token dies at once, reuse revokes the grant): a harness
that loses one refresh response to a network error is locked out until the owner approves it
again with a passkey. The grace window only helps someone who already holds the newest-but-one
token, which is about as hard to get as the newest one. Commercial authorization servers (Okta,
Auth0) offer configurable grace periods for the same reason. Changing it would also mean forking
the library.

## Consequences

A thief who holds the replaced token and races the harness before it uses its new one gets one
refresh. Covered by: tokens stored only as hashes, immediate revocation (ADR-0001), 30-day idle
expiry, and the owner seeing every harness in 002. Test: criterion 10 ("a refresh token older than
the one just replaced") and criterion 3's refresh case. Revisit if the library adds reuse
detection that revokes the grant.
