---
status: open # open | building | shipped | dropped
created: 2026-12-06
shipped: # YYYY-MM-DD, set by release
---

# 001: One gateway endpoint every harness can use

## Outcome

The owner adds one yugate URL to any harness, approves it once with a passkey, and that harness can
list and call the tools of every upstream MCP server already connected to yugate, without the
harness ever seeing or holding an upstream credential.

## Signal

`scripts/check-001.sh` exits 0. The build creates it. It starts the gateway locally with two fixture
upstream MCP servers (one protected by OAuth, one by an API key, each seeded with a known canary
secret) and runs, stopping at the first failure:

1. The official MCP conformance suite against the gateway, once per protocol era:
   `npx @modelcontextprotocol/conformance server --url "$GATEWAY/mcp" --spec-version 2026-07-28`
   and the same with `--spec-version 2025-11-25`. Both must pass, including the scenarios for an
   MCP server acting as an OAuth resource server.
2. The end-to-end test: one scripted modern client (2026-07-28, registers through a Client ID
   Metadata Document) and one scripted legacy client (2025-11-25 `initialize`, registers through
   Dynamic Client Registration) each sign in with a virtual WebAuthn authenticator, approve the
   consent page, list tools, see the tools of both fixture upstreams, and call one tool on each.
3. The attack suite: every case listed under acceptance criterion 9 is refused as described there.
4. The secret scan: neither canary secret appears in any response sent to a client, in any log
   line, or as plaintext anywhere in the gateway's stored data.

Pass: exit code 0. Fail: any other exit code, with the failing step and case printed.

Observation, recorded in Evidence once the gateway runs on the owner's domain: in each target
harness the owner adds the one URL and approves once, and then `claude mcp list` and
`codex mcp list` show yugate as connected, and each target harness (criterion 11) returns a result
from a GitHub tool called through yugate. Pass: all target harnesses do. Fail: any one does not.

## Acceptance criteria

- [ ] 1. A harness given only the gateway URL can find out how to sign in: an unauthenticated
      request gets HTTP 401 with a `WWW-Authenticate` header naming the Protected Resource
      Metadata document (RFC 9728), and that document names an authorization server whose
      metadata (RFC 8414) advertises PKCE `S256` and `authorization_response_iss_parameter_supported`.
- [ ] 2. The owner signs in with a passkey. There is no password and no other way in.
- [ ] 3. Before any harness gets a token, yugate shows the owner a consent page naming the
      harness, its client ID and the exact redirect URI. Only after approval does the harness get
      a short-lived access token bound to the gateway as audience (RFC 8707 `resource`) and a
      refresh token that rotates on every use. The authorization response carries `iss` (RFC 9207).
- [ ] 4. A harness that registers with a Client ID Metadata Document works. A harness that only
      supports Dynamic Client Registration (deprecated in 2026-07-28 but still the only option for
      some harnesses) also works, and still has to pass the owner consent page of criterion 3.
- [ ] 5. Harnesses on protocol 2026-07-28 are served statelessly, and harnesses on 2025-11-25 or
      2025-06-18 are served through the `initialize` handshake, on the same URL.
- [ ] 6. The owner connects an upstream server once, from the `yugate` command line (the admin
      panel is 002): an OAuth upstream through a browser sign-in that yugate starts, an API-key
      upstream by entering the key once. yugate keeps these credentials encrypted at rest and
      refreshes upstream tokens itself, so adding another harness needs no upstream sign-in.
- [ ] 7. `tools/list` returns the tools of every connected upstream, in a stable order, with
      names that cannot collide across upstreams and that show which upstream each tool comes from.
- [ ] 8. `tools/call` reaches the right upstream with yugate's own credential for that upstream.
      The harness's token is never sent upstream, and upstream credentials never reach a harness.
- [ ] 9. These attacks are refused: a token issued for another audience (401); an expired or
      revoked token (401); a token in the query string (rejected); an authorization request whose
      redirect URI differs from the registered one (rejected before any redirect); an
      authorization code redeemed without the right PKCE verifier (rejected); a callback with a
      missing or reused `state` (rejected); a consent page loaded in a frame (blocked by
      `frame-ancestors`); a Client ID Metadata Document or upstream URL that resolves to a
      private, loopback or link-local address (refused, no request made); an upstream URL that is
      not HTTPS (refused).
- [ ] 10. When an upstream credential is missing or can no longer be refreshed, a call to that
      upstream's tool returns a URL-mode elicitation to harnesses that support it, pointing at a
      yugate page that first checks it is the same owner and then runs the upstream sign-in;
      harnesses without URL-mode elicitation get an error naming the upstream to reconnect.
- [ ] 11. The gateway runs on the owner's HTTPS domain, and the target harnesses (Claude Code,
      Codex CLI, Claude Desktop, Antigravity) each connect with the one URL and call a GitHub tool.

## Out of scope

- The admin panel, per-harness tool limits and the activity log (002).
- Tool-change detection, per-call approval, the kill switch, backup and key rotation (003).
- Upstream servers that run as local `stdio` commands; only remote (Streamable HTTP) upstreams.
- MCP resources and prompts from upstreams; tools only in this slice.
- Sampling, Roots and Logging (deprecated in 2026-07-28), the Tasks extension and MCP Apps.
- More than one user.

## Needs

- Hosting for an always-on HTTPS service with durable storage and a secret store, reachable from
  the internet so cloud-run harnesses (Claude Desktop connectors) can reach it: **missing**, owner:
  user (pick and grant an account; deepen recommends the provider).
- A domain or subdomain the owner controls DNS for, e.g. `gate.<owner-domain>`: **missing**, owner: user.
- A passkey authenticator (Touch ID or a security key) for the owner: **present** (macOS), owner: user.
- GitHub account and, if GitHub's MCP server needs it, a GitHub OAuth App registered for yugate's
  callback URL: **missing**, owner: user.
- An API key for one API-key upstream used in the live check (recommended: Firecrawl): **missing**, owner: user.
- Target harnesses installed: Claude Code 2.1.337 and Codex CLI 0.174.0 **present**; Claude Desktop
  and Antigravity apps **present**; owner sign-in in each for the observation: **missing**, owner: user.
- Node 24, npx and Docker for the build, fixtures and conformance suite: **present**, owner: build.
- Fixture upstream MCP servers (OAuth and API-key) with canary secrets: **missing**, owner: build.
- Network access to npm for `@modelcontextprotocol/conformance`: **present**, owner: build.
- MCP spec facts this relies on (checked 2026-12-06 against revision 2026-07-28):
  Streamable HTTP with no protocol sessions and per-request `_meta` version and capabilities;
  `server/discover`; dual-era backward compatibility with `initialize`-based 2025-11-25 and
  2025-06-18; OAuth 2.1 with PKCE `S256`; Protected Resource Metadata (RFC 9728); authorization
  server metadata (RFC 8414) or OIDC discovery; Client ID Metadata Documents (preferred) with
  Dynamic Client Registration deprecated but allowed; resource indicators (RFC 8707) and audience
  validation; `iss` in authorization responses (RFC 9207); no token passthrough; per-client consent
  for proxy servers; URL-mode elicitation via Multi Round-Trip Requests (`InputRequiredResult`) for
  upstream sign-in; SSRF protections from the Security Best Practices: **present** (public spec).

## Decisions

Written by pilot: each question put to the user, the answer, and the date.

## Plan

Written by deepen: steps as vertical slices, the outside check, the target, risks and their cover.

## Evidence

Written by build: the commands run and their output, per acceptance criterion, and what was not verified.

## Review

Written by cross-review: findings with evidence, and the verdict.

## Shipped

Written by release: what was released, where, and the signal's result afterwards.
