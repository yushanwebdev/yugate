---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0012: yugate's upstream OAuth client binds each flow to one connection, and every credential write to its generation

## Context

yugate signs in to upstream servers (e.g. GitHub's MCP server) as an OAuth client, possibly to
the same upstream more than once (`github-work`, `github-personal`). The 2026-12-06 red teams
showed: a PKCE verifier stored hashed cannot be redeemed; with one shared callback, `state` and a
browser cookie do not stop an authorization-server mix-up when the upstream omits `iss` (GitHub
OAuth Apps do not send it; RFC 9700 §4.4); a refresh that finishes after the connection was signed
in again can overwrite the new account's credential; two calls hitting 401 can refresh twice and
break a strict single-use upstream refresh token; and the CLI, holding only an admin bearer
session, had no safe way to hand an upstream sign-in to the browser.

## Decision

- Each connection has its own callback path `/connections/callback/<connection id>` (and, when
  yugate registers by CIMD, its own document `/oauth/client/<connection id>.json`). A flow row is
  bound to connection, connection generation, issuer, token endpoint, client registration,
  redirect URI and resource; `state` is stored hashed; the PKCE verifier is stored encrypted
  (ADR-0004 envelope) and deleted on first use.
- The callback accepts only its own connection's flow, the browser cookie that started it, and
  `iss` equal to the recorded issuer, required when the upstream advertises
  `authorization_response_iss_parameter_supported`.
- The CLI starts a sign-in by `POST /admin/connections/<id>/signin`, which returns a single-use,
  5-minute ticket URL; the ticket page shows label and upstream URL and needs a passkey assertion
  before setting the flow cookie and redirecting upstream.
- `connections.generation` increases on every sign-in, credential replacement and removal.
  Refresh is single-flight per (connection, generation), refreshes only if the failing token is
  still the current one, and writes with compare-and-set on the generation; a stale result is
  discarded.
- Non-secret OAuth metadata (issuer, endpoints, client ID, auth method, redirect URI, resource)
  lives on `connections`, so unattended refresh needs no rediscovery.

## Why not the obvious alternative

- **One shared callback** (001's first plan): mix-up cannot be detected when the upstream omits
  `iss`.
- **Hashed verifier:** the token request needs the plaintext.
- **Last write wins for credentials:** a slow refresh can replace a freshly signed-in account.
- **Putting the admin bearer token in a sign-in URL:** leaks it to browser history and referrers.

## Consequences

A pre-registered upstream client (GitHub OAuth App) is registered with
`https://<subdomain>/connections/callback`, and yugate uses one sub-path per connection, which
GitHub accepts. Tests (001 step 8): replayed, cross-browser, cross-connection and wrong or
missing `iss` callbacks; a flow finished after the object restarts; a refresh held past a
re-sign-in; two concurrent 401s causing one refresh.
