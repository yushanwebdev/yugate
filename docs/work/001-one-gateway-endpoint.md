---
status: open # open | building | shipped | dropped
created: 2026-12-06
shipped: # YYYY-MM-DD, set by release
---

# 001: One gateway endpoint every harness can use

## Outcome

The owner adds one yugate URL to any harness, approves it once with a passkey and picks its
profile on the consent page, and that harness can then list and call the tools of every connection
in that profile and no others, without ever seeing or holding a connection's credential. The same
upstream server can be connected more than once, each connection with its own label and
credential, and yugate runs on Cloudflare.

## Signal

`scripts/check-001.sh` exits 0. The build creates it. It runs the gateway locally under
`wrangler dev --local` (the `workerd` runtime, with Durable Objects simulated by Miniflare), so it
needs no Cloudflare account, no Cloudflare login and no network access to Cloudflare. It starts two
fixture upstream MCP servers, one protected by OAuth and one by an API key, and sets up through the
`yugate` command line:

- connections `oauthfix-work` and `oauthfix-personal` to the same OAuth fixture, each signed in as
  a different fixture account and so holding a different canary credential, and `keyfix` to the
  API-key fixture with a third canary key;
- profiles `work` (`oauthfix-work`, `keyfix`) and `personal` (`oauthfix-personal`, `keyfix`), so
  one connection is in two profiles.

Each fixture tool returns the fixture account it was called as, never the credential, and each
fixture records every request it receives. The script then runs, stopping at the first failure:

1. The official MCP conformance suite against the gateway, once per protocol era:
   `npx @modelcontextprotocol/conformance server --url "$GATEWAY/mcp" --spec-version 2026-07-28`
   and the same with `--spec-version 2025-11-25`. Both must pass, including the scenarios for an
   MCP server acting as an OAuth resource server.
2. The end-to-end test: one scripted modern client (2026-07-28, registers through a Client ID
   Metadata Document) and one scripted legacy client (2025-11-25 `initialize`, registers through
   Dynamic Client Registration) each sign in with a virtual WebAuthn authenticator and approve the
   consent page, the modern client for profile `work` and the legacy client for profile `personal`.
   - The modern client's `tools/list` holds exactly the tools of `oauthfix-work` and `keyfix`; the
     legacy client's holds exactly the tools of `oauthfix-personal` and `keyfix`.
   - Each client calls one tool on each connection in its profile, and the `oauthfix-*` tool
     returns the fixture account that connection is signed in as (work for the modern client,
     personal for the legacy one).
   - Each client then calls a tool of the other profile's `oauthfix-*` connection by its exact
     name and is refused, and the fixture records no request for that call.
3. The attack suite: every case listed under acceptance criterion 10 is refused as described there.
4. The secret scan: none of the three canary secrets appears in any response sent to a client, in
   any log line, or as plaintext anywhere in the gateway's stored data.

Pass: exit code 0. Fail: any other exit code, with the failing step and case printed.

Observation, recorded in Evidence once the gateway is deployed to the owner's subdomain on
Cloudflare: in each target harness (criterion 12) the owner adds the one URL and approves it once
for the `default` profile, and then `claude mcp list` and `codex mcp list` show yugate as
connected, and each target harness returns a result from a GitHub tool called through yugate.
Pass: all target harnesses do. Fail: any one does not.

## Acceptance criteria

- [ ] 1. A harness given only the gateway URL can find out how to sign in: an unauthenticated
      request gets HTTP 401 with a `WWW-Authenticate` header naming the Protected Resource
      Metadata document (RFC 9728), and that document names an authorization server whose
      metadata (RFC 8414) advertises PKCE `S256` and `authorization_response_iss_parameter_supported`.
- [ ] 2. The owner signs in with a passkey that yugate itself registers and verifies; yugate is its
      own OAuth authorization server. There is no password, no outside identity provider and no
      other way in. The first passkey can be registered only with a one-time setup secret created
      at deploy; after that, adding a passkey needs a sign-in with an existing one.
- [ ] 3. Before any harness gets a token, yugate shows the owner a consent page naming the
      harness, its client ID and the exact redirect URI, and asking the owner to pick one of their
      profiles for it (`default` selected at first). Only after approval does the harness get a
      short-lived access token bound to the gateway as audience (RFC 8707 `resource`) and to the
      chosen profile, and a refresh token that rotates on every use and keeps that same profile.
      The authorization response carries `iss` (RFC 9207). A harness changes profile only by being
      revoked and approved again.
- [ ] 4. A harness that registers with a Client ID Metadata Document works. A harness that only
      supports Dynamic Client Registration (deprecated in 2026-07-28 but still the only option for
      some harnesses) also works, and still has to pass the owner consent page of criterion 3.
- [ ] 5. Harnesses on protocol 2026-07-28 are served statelessly, and harnesses on 2025-11-25 or
      2025-06-18 are served through the `initialize` handshake, on the same URL.
- [ ] 6. The owner adds a connection from the `yugate` command line (the admin panel is 002),
      which acts only after the owner signs in with a passkey through the browser. A connection
      takes an upstream server's URL and a label (lowercase letters, digits and hyphens, unique,
      fixed once created). An OAuth server is signed in to through a browser sign-in that yugate
      starts; an API-key server takes its key once. The same upstream server can be connected more
      than once under different labels, each with its own credential, e.g. `github-work` and
      `github-personal`. yugate keeps connection credentials encrypted at rest with a key held as a
      Workers secret, and refreshes upstream tokens itself, so adding another harness needs no
      upstream sign-in.
- [ ] 7. A profile is a named set of connections, managed from the `yugate` command line. A
      `default` profile always exists. The owner can create a profile and add a connection to it or
      remove one; a new connection joins the profiles named when it is added, or `default` if none
      is named. One connection can be in several profiles.
- [ ] 8. `tools/list` returns the tools of every connection in the harness's profile, and only
      those, in a stable order. Each tool name starts with its connection's label, so names never
      collide, also across two connections of the same upstream server, and every name is a valid
      MCP tool name.
- [ ] 9. `tools/call` reaches the connection named in the tool name, with that connection's own
      credential, only when that connection is in the harness's profile. The harness's token is
      never sent upstream, and connection credentials never reach a harness.
- [ ] 10. These attacks are refused: a token issued for another audience (401); an expired or
      revoked token (401); a token in the query string (rejected); an authorization request whose
      redirect URI differs from the registered one (rejected before any redirect); an
      authorization code redeemed without the right PKCE verifier (rejected); a callback with a
      missing or reused `state` (rejected); a consent page loaded in a frame (blocked by
      `frame-ancestors`); a Client ID Metadata Document or upstream server URL that resolves to a
      private, loopback or link-local address (refused, no request made); an upstream server URL
      that is not HTTPS (refused); a call to a tool of a connection outside the harness's profile
      (refused, no request made upstream); an authorization request that names a profile or
      connection itself, in `scope` or any other parameter (the token covers only the profile the
      owner picked on the consent page); a refresh or token request that asks for another profile
      (rejected).
- [ ] 11. When a connection's credential is missing or can no longer be refreshed, a call to that
      connection's tool returns a URL-mode elicitation to harnesses that support it, pointing at a
      yugate page that first checks it is the same owner and then runs the sign-in for that
      connection; harnesses without URL-mode elicitation get an error naming the connection to
      reconnect.
- [ ] 12. The gateway is deployed as a Cloudflare Worker with Durable Objects on a subdomain of the
      owner's Cloudflare domain, over HTTPS, and the target harnesses (Claude Code, Codex CLI,
      Claude Desktop, Antigravity) each connect with the one URL, are approved for the `default`
      profile and call a GitHub tool.

## Out of scope

- The admin panel, managing connections and profiles in a browser, and the activity log (002).
- Tool-change detection, allow, ask or deny per tool, per-call approval, the kill switch, backup
  and key rotation (003).
- More than one profile per harness, a separate URL per profile, and moving a harness to another
  profile without approving it again.
- Upstream servers that run as local `stdio` commands; only remote (Streamable HTTP) upstream servers.
- MCP resources and prompts from upstream servers; tools only in this slice.
- Sampling, Roots and Logging (deprecated in 2026-07-28), the Tasks extension and MCP Apps.
- Hosting anywhere other than Cloudflare Workers.
- Cursor and Gemini CLI as live-check targets.
- More than one user.

## Needs

- A Cloudflare account with Workers and Durable Objects, for deploy and the live observation only
  (the check script runs without it): **missing**, owner: user.
- The subdomain of the owner's Cloudflare domain that will serve yugate, e.g. `gate.<owner-domain>`:
  **missing**, owner: user; needed only at deploy, not for build or tests.
- A passkey authenticator (Touch ID or a security key) for the owner: **present** (macOS), owner: user.
- GitHub account and, if GitHub's MCP server needs it, a GitHub OAuth App registered for yugate's
  callback URL on that subdomain: **missing**, owner: user.
- An API key for one API-key upstream server used in the live check (recommended: Firecrawl):
  **missing**, owner: user.
- Target harnesses installed: Claude Code 2.1.337 and Codex CLI 0.174.0 **present**; Claude Desktop
  and Antigravity apps **present**; owner sign-in in each for the observation: **missing**, owner: user.
- Node 24 and npx for the build, fixtures and conformance suite: **present**, owner: build.
- Wrangler (with `workerd` and Miniflare) from npm, for local runs and deploy: **present** (npm
  reachable), owner: build.
- Fixture upstream MCP servers (an OAuth one with two fixture accounts, an API-key one) with three
  canary secrets: **missing**, owner: build.
- The encryption key for connection credentials, as a Workers secret at deploy and a throwaway key
  in `.dev.vars` for local runs: **missing**, owner: build.
- The one-time setup secret for the owner's first passkey, created at deploy and handed to the
  owner: **missing**, owner: build.
- Network access to npm for `@modelcontextprotocol/conformance`: **present**, owner: build.
- Cloudflare facts this relies on (checked 2026-12-06 against
  developers.cloudflare.com/workers/local-development): `wrangler dev` runs the Worker in a local
  `workerd` process through Miniflare with bindings, Durable Objects among them, simulated locally
  by default; `wrangler dev --local` turns off every remote binding and works when not logged in:
  **present** (public docs).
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

- 2026-12-06 · Gate 1 · Where yugate runs → **Cloudflare, remote** (Workers + Durable Objects).
- 2026-12-06 · Gate 1 · How the owner signs in → **yugate's own passkeys** (passkey-only; yugate is its own OAuth authorization server).
- 2026-12-06 · Gate 1 · Domain → the owner **has a domain on Cloudflare**; which subdomain is not yet given (missing; owner: user; needed only at deploy, not for build or tests).
- 2026-12-06 · Gate 1 · Added scope → **profiles** and **connecting the same connector more than once** (e.g. `github-work` and `github-personal`, each with its own credential).
- 2026-12-06 · Gate 1 · What a profile is → **a named set of connections** (e.g. `work`, `personal`). A harness sees only its profile's tools. One connection may belong to several profiles. Single owner.
- 2026-12-06 · Gate 1 · How a harness picks its profile → **chosen on the consent page**, one gateway URL. The grant (and its tokens) is bound to that profile; changing it means re-approving.
- 2026-12-06 · Gate 1 · Cursor / Gemini CLI as live-check targets → **neither**. Targets stay Claude Code, Codex CLI, Claude Desktop, Antigravity. User asked why they were offered; answered (popular, not installed; Gemini CLI proves the Dynamic Client Registration fallback on a real client — the scripted legacy client covers it instead).
- 2026-12-06 · Gate 1 · Other scope offers (local stdio servers, resources and prompts, email or push alerts) → **not selected; stay out of scope**.
- 2026-12-06 · Gate 1 · Defaults (both protocol generations; DCR fallback behind consent; GitHub + Firecrawl first upstreams; log metadata only, 90 days; per-call approval by passkey on a yugate page; 15-min admin idle + step-up) → **approved**, with the profiles and multi-connection changes above.
- 2026-12-06 · Pilot (follows from gate 1, not put to user) · Tool limits are per **profile**, not per harness; 002's per-harness tool picker is dropped and 003's allow/ask/deny is per profile.
- 2026-12-06 · Pilot · The `yugate` CLI signs in to the remote gateway through a **browser passkey sign-in**; deepen picks the exact flow.
- 2026-12-06 · Pilot · The first passkey is registered only with a **one-time setup secret** created at deploy (stops whoever reaches the URL first from claiming it).
- 2026-12-06 · Pilot · New connections join `default` unless profiles are named; consent pre-selects `default`.
- 2026-12-06 · Pilot · The 001 CLI also manages profiles (the 001 end-to-end test needs two profiles before the panel exists).

## Plan

Written by deepen: steps as vertical slices, the outside check, the target, risks and their cover.

## Evidence

Written by build: the commands run and their output, per acceptance criterion, and what was not verified.

## Review

Written by cross-review: findings with evidence, and the verdict.

## Shipped

Written by release: what was released, where, and the signal's result afterwards.
