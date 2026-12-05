---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0003: Each approval is its own grant, bound to one profile chosen on the consent page and revoked by its exact ID

## Context

The owner decided (001, gate 1) that a harness picks its profile on the consent page, that its
grant and tokens are bound to it, and that changing it means re-approval. OAuth clients control
their authorization request, including `scope` and any extra parameter, so anything they send is
attacker input.

`@cloudflare/workers-oauth-provider` 1.4.0 (source read and run on 2026-12-06): `completeAuthorization`
replaces earlier grants of the same client only when `revokeExistingGrants` is true, which
defaults to `!isCimdClient`, so a Client ID Metadata Document client keeps its old grants; where
it does replace them, it writes the new grant first and revokes the old ones best-effort with
errors swallowed. It returns only `{ redirectTo }`; the grant ID appears only as the middle part
of the code and of every token (`<userId>:<grantId>:<secret>`). Its `revokeGrant` deletes tokens
page by page and then the grant, so a failure part-way can leave the grant usable. Every
installation of Claude Code (and other CIMD harnesses) shares one client ID URL.

## Decision

- The profile is chosen only by the owner on the consent page. Nothing in the authorization
  request preselects or names a profile; the scope granted is always exactly `mcp`. The consent
  page's passkey challenge is bound to the consent handle, profile, client ID, redirect URI,
  resource, code challenge and revocation choice.
- Every approval creates its own grant: yugate always passes `revokeExistingGrants: false`. The
  grant ID is read from the returned code and checked against a random `grantRef` yugate put in the
  grant's metadata and props; then `grant_meta` (grant ID, `grantRef`, profile) is written in one
  transaction before the redirect is sent.
- On every MCP request, `grant_meta` must exist, be unrevoked, under 90 days old, and agree with
  the token's grant ID, props `grantRef` and props profile; otherwise 401.
- The unit of revocation is one grant ID. Revoking sets `grant_meta.revoked_at` first (checked at
  `/mcp` and `/token`, so the grant is dead at once), then runs the library's cleanup, which the
  alarm retries until no token or grant key remains.
- The consent page lists the owner's other active grants of the same client ID with a revoke
  choice (preselected for Dynamic Client Registration, where one client ID is one installation;
  not for CIMD). Chosen grants are marked revoked in the same transaction as the new
  `grant_meta`, so they are dead before the new code can be redeemed. `yugate grant list` and
  `yugate grant revoke <id>` do the same from the command line.
- Every tool call is resolved by looking its exposed name up in the catalog of the grant's
  profile; a name outside it is refused before any upstream request.

## Why not the obvious alternative

- **Profile as an OAuth scope** (`profile:work`): the client would choose its own reach, and a
  consent page showing a client-chosen scope invites the owner to approve the wrong one.
- **Profile per URL** (`/p/work/mcp`): rejected by the owner (one URL) and lets any harness that
  learns a URL ask for that profile.
- **Relying on the library's `revokeExistingGrants`** (this ADR's first version): off by default
  for CIMD, and best-effort after the new code is issued, so re-approving for `personal` can leave
  a `work` grant alive.
- **Revoking every grant of a client ID on re-approval:** all installations of a CIMD harness
  share the client ID, so approving a laptop would log out the desktop.
- **Trusting only the props or only `grant_meta`:** two records that must agree make a bug or a
  tampered row fail closed.

## Consequences

002 shows each harness's profile from `grant_meta`; deleting a profile must mark its grants
revoked in the same transaction. Reading the grant ID from the code couples yugate to the
library's token format; ADR-0009's contract tests catch a change. Tests (001 steps 4 and 6):
profile in `scope` or other parameters, refresh asking for another profile, call to another
profile's tool by exact name, two installations sharing one CIMD client ID, re-approval with
revocation, cleanup failure injected half-way, a grant with 1,001 access tokens.
