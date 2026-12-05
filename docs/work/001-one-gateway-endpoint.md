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
  one connection is in two profiles;
- for step 1 only, connection `conf` to the conformance suite's reference server, alone in profile
  `conf`.

A local DNS-over-HTTPS fixture answers the gateway's address lookups, so the private-address cases
run without network access; the gateway uses it only because its issuer is a loopback URL.

Each fixture tool returns the fixture account it was called as, never the credential, and each
fixture records every request it receives. The script then runs, stopping at the first failure:

1. The official MCP conformance suite, pinned at `@modelcontextprotocol/conformance@0.2.0-alpha.12`
   (the npm `latest` tag, 0.1.16, does not know revision 2026-07-28). Its server scenarios send no
   token and call the suite's own reference tools, so they run through a test adapter
   (`scripts/conformance/adapter`) that adds a valid bearer token for profile `conf` and maps the
   reference tool names to their `conf__` names, with the suite's reference server connected
   behind the gateway as connection `conf`:
   `conformance server --url "$ADAPTER/mcp" --requirements 2026-07-28 --expected-failures scripts/conformance/baseline.yaml -o "$OUT"`
   and the same with `--requirements 2025-11-25`. Both must pass. The baseline names only single
   checks or scenarios outside this slice's scope (resources, prompts, completion, logging,
   sampling, roots, subscriptions, upstream input requests), each with the Out of scope line it
   relies on; a stale baseline entry fails, and the script also fails on any scenario of the
   frozen set with no results or any skipped check not listed in
   `scripts/conformance/allowed-skips.yaml` with a reason. Then the authorization-server
   scenarios `authorization-server-metadata-endpoint` and `authorization-code-grant` run against
   yugate's own authorization server with `conformance authorization`, the second driven through
   the passkey and consent pages by the headless browser. The suite covers no other
   authorization-server behaviour; yugate's own tests (step 3 and the build's unit tests) cover it.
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
4. The secret scan: none of the three canary secrets, and none of the tokens yugate issued during
   the run, appears in any response sent to a client, in any log line, or as plaintext anywhere in
   the gateway's stored data (the Durable Object's SQLite files under `.wrangler/state`); and no
   yugate-issued token appears in any request a fixture recorded.
5. The latency guard: over 200 warm `tools/call` requests to `keyfix`, the gateway's own added
   time (its `Server-Timing` `total` minus `upstream`) has p95 at or under 10 ms locally.

Pass: exit code 0. Fail: any other exit code, with the failing step and case printed.

Observation, recorded in Evidence once the gateway is deployed to the owner's subdomain on
Cloudflare: in each target harness (criterion 12) the owner adds the one URL and approves it once
for the `default` profile, and then `claude mcp list` and `codex mcp list` show yugate as
connected, and each target harness returns a result from a GitHub tool called through yugate.
For each harness, Evidence also records from yugate's request metadata log: the protocol revision
it spoke (`server/discover` with a 2026-07-28 `_meta`, or `initialize` with which version), how it
registered (Client ID Metadata Document or Dynamic Client Registration), whether it declared
URL-mode elicitation, and the longest tool name it accepted; and from Workers observability, the
p50 and p99 CPU time per MCP request over the observation (the input to the plan question in
Needs). Pass: all target harnesses do. Fail: any one does not.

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
      harness, its client ID, how it registered (a client name from Dynamic Client Registration is
      marked as self-declared) and the exact redirect URI, and asking the owner to pick one of
      their profiles for it (`default` selected at first); approving takes a passkey assertion on
      that page. Only after approval does the harness get a short-lived (1 hour) access token
      bound to the gateway as audience (RFC 8707 `resource`) and to the chosen profile, and a
      refresh token that rotates on every use and keeps that same profile. The refresh token just
      replaced stays usable only until its replacement is first used, so a harness that lost a
      refresh response can retry; any older one is refused. The authorization response carries
      `iss` (RFC 9207). A harness changes profile only by being revoked and approved again.
- [ ] 4. A harness that registers with a Client ID Metadata Document works. A harness that only
      supports Dynamic Client Registration (deprecated in 2026-07-28 but still the only option for
      some harnesses) also works, and still has to pass the owner consent page of criterion 3.
- [ ] 5. Harnesses on protocol 2026-07-28 are served statelessly, and harnesses on 2025-11-25 or
      2025-06-18 are served through the `initialize` handshake, also without protocol sessions
      (no `Mcp-Session-Id`), on the same URL. A request whose `Host` is not the gateway's own, or
      whose `Origin` is present and not the gateway's own, gets 403.
- [ ] 6. The owner adds a connection from the `yugate` command line (the admin panel is 002),
      which acts only after the owner signs in with a passkey through the browser (the command
      line opens the browser and receives the result on a loopback address with PKCE; its
      15-minute admin session is never accepted at the MCP endpoint, and no harness token is
      accepted by the admin API). A connection takes an upstream server's URL and a label (1 to 16
      lowercase letters, digits and single inner hyphens, unique, fixed once created). An OAuth server is signed in to through a browser sign-in that yugate
      starts; an API-key server takes its key once. The same upstream server can be connected more
      than once under different labels, each with its own credential, e.g. `github-work` and
      `github-personal`. yugate keeps connection credentials encrypted at rest, each under its own
      data key wrapped by a key-encryption key held as a Workers secret and recorded by key ID (so
      003 can rotate it), with the ciphertext bound to its connection so it cannot be moved to
      another. yugate refreshes upstream tokens itself, one refresh at a time per connection, so
      adding another harness needs no upstream sign-in.
- [ ] 7. A profile is a named set of connections, managed from the `yugate` command line. A
      `default` profile always exists. The owner can create a profile and add a connection to it or
      remove one; a new connection joins the profiles named when it is added, or `default` if none
      is named. One connection can be in several profiles.
- [ ] 8. `tools/list` returns the tools of every connection in the harness's profile, and only
      those, in a stable order. Each tool name is `<label>__<upstream tool name>`, so names never
      collide, also across two connections of the same upstream server. Every name matches
      `^[A-Za-z0-9_-]{1,48}$`: other characters become `_`, and a name that would be longer, or
      that would collide after that change, is shortened deterministically with a hash of the
      upstream name. 48 leaves room for a harness's own `mcp__<server>__` prefix inside the
      64-character limit that Claude Desktop and model APIs apply. A call names a tool only by
      this exposed name; yugate looks it up in the profile's tool list and never parses it.
- [ ] 9. `tools/call` reaches the connection named in the tool name, with that connection's own
      credential, only when that connection is in the harness's profile. The harness's token is
      never sent upstream, and connection credentials never reach a harness, also when an upstream
      server echoes its own credential in a result or an error (yugate redacts it). Upstream
      progress notifications reach the harness that made the call.
- [ ] 10. These attacks are refused: a token issued for another audience (401); an expired or
      revoked token (401); a token in the query string (rejected); an authorization request whose
      redirect URI differs from the registered one (rejected before any redirect); an
      authorization code redeemed without the right PKCE verifier, or redeemed twice (rejected, and
      the second redemption revokes what the first issued); a callback with a missing or reused
      `state`, or one arriving in a different browser from the one that started the sign-in
      (rejected); a consent page loaded in a frame (blocked by `frame-ancestors`); a Client ID
      Metadata Document, upstream server or upstream metadata URL whose host is an IP literal or
      resolves to a private, loopback, link-local or other special-purpose address, or that
      redirects to one (refused at that hop, no request made to it); an upstream server URL that
      is not HTTPS (refused); a call to a tool of a connection outside the harness's profile
      (refused, no request made upstream); an authorization request that names a profile or
      connection itself, in `scope` or any other parameter (the token covers only the profile the
      owner picked on the consent page); a refresh or token request that asks for another profile
      or another `resource` (rejected); a refresh token older than the one just replaced
      (rejected); an admin session presented at the MCP endpoint, or a harness token presented to
      the admin API (401); a request with a foreign `Host` or `Origin` (403); a second first-passkey
      registration with the setup secret once a passkey exists (refused); an upstream result or
      error that contains the connection's credential (the credential is redacted).
- [ ] 11. When a connection's credential is missing or can no longer be refreshed, a call to that
      connection's tool returns a URL-mode elicitation to harnesses that support it (an
      `InputRequiredResult` with a URL request on 2026-07-28; the URL-elicitation-required error,
      -32042, on 2025-11-25 when the harness declared URL-mode elicitation), pointing at a yugate
      page that first checks it is the same owner with a passkey and then runs the sign-in for that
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
- MCP resources, prompts and completions from upstream servers; tools only in this slice.
- Sampling, Roots and Logging (deprecated in 2026-07-28), the Tasks extension and MCP Apps.
- Passing an upstream server's own requests for input (elicitation, sampling, roots, an upstream
  `InputRequiredResult`) through to the harness; such a call returns an error naming the
  connection. yugate's own reconnect elicitation (criterion 11) is in scope.
- `subscriptions/listen` and list-changed notifications; harnesses see profile changes on their
  next `tools/list`.
- Hosting anywhere other than Cloudflare Workers.
- Cursor and Gemini CLI as live-check targets.
- More than one user.

## Needs

- A Cloudflare account with Workers and Durable Objects, for deploy and the live observation only
  (the check script runs without it): **missing**, owner: user. Protect it with a hardware key or
  passkey: whoever controls the account controls yugate's secrets and code.
- Which Cloudflare plan, Workers Free or Workers Paid (USD 5 a month): **missing**, owner: user.
  The design runs on both; the difference is a hard 10 ms CPU limit and 50 outgoing requests per
  request on Free against 5 minutes and 10,000 on Paid. Measured in V8 (Node 24, 2026-12-06): about
  1 ms CPU per `tools/call` and 1 to 4 ms per `tools/list` of 150 tools, rising to about 8 ms near
  400 tools; workerd hides its own clock, so the deployed p99 is read from Workers observability in
  the live observation. On Free, a profile must stay under about 12 connections and 300 tools.
  Needed only at deploy.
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
- Fixture upstream MCP servers (an OAuth one with two fixture accounts that supports Dynamic Client
  Registration and a pre-registered client, an API-key one with a tool that echoes its request's
  `Authorization` header into an error) with three canary secrets: **missing**, owner: build.
- A fixture DNS-over-HTTPS resolver answering test hostnames with private, loopback, link-local,
  IPv4-mapped IPv6 and public addresses: **missing**, owner: build.
- The conformance suite's reference server (`examples/servers/typescript/everything-server.ts` in
  github.com/modelcontextprotocol/conformance, at the commit tagged for 0.2.0-alpha.12), vendored
  under `test/fixtures/` with its licence: **missing**, owner: build.
- A headless Chromium with a CDP virtual WebAuthn authenticator (Playwright from npm), for the
  passkey, consent and upstream sign-in pages: **present** (npm reachable), owner: build.
- The key-encryption key for connection credentials (32 random bytes, key ID `k1`), as a Workers
  secret at deploy and a throwaway key in `.dev.vars` for local runs: **missing**, owner: build.
- The one-time setup secret for the owner's first passkey, created at deploy and handed to the
  owner: **missing**, owner: build.
- Network access to npm for `@modelcontextprotocol/conformance@0.2.0-alpha.12` (a pre-release;
  checked 2026-12-06: `latest` is 0.1.16, which rejects `--spec-version 2026-07-28`): **present**,
  owner: build.
- Library facts this relies on (checked 2026-12-06 by prototype under `workerd`, see Plan):
  `@modelcontextprotocol/server` 2.4.0 `createMcpHandler(factory, { legacy: 'stateless' })` serves
  both eras on one fetch handler; `@cloudflare/workers-oauth-provider` 1.4.0 runs inside a Durable
  Object over a SQLite store shaped like its `OAUTH_KV` binding, advertises `S256` only and
  `authorization_response_iss_parameter_supported`, and returns `iss`; `@simplewebauthn/server`
  14.1.0 registers and verifies passkeys under `workerd`: **present**.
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

Written by deepen on 2026-12-06 (step 3, plan). Choices recorded here or in `docs/decisions/`.

### What it must do

Let the one owner give any MCP harness a single URL and, after one passkey-approved consent, let
that harness list and call exactly the tools of the profile the owner picked, while only yugate
holds and uses each connection's credential. Limits: no harness token ever leaves yugate; nothing
outside the profile is listed, called or even contacted; every outbound request passes one egress
check; all state lives in one Cloudflare Durable Object; both protocol eras on one URL.

### Shape

```
harness ──HTTPS──> Worker (thin: forwards every request) ──> Durable Object "Gateway" (one instance, named "owner")
                                                               ├─ OAuthProvider (workers-oauth-provider 1.4.0) over SQLite table oauth_kv
                                                               ├─ pages: setup, passkey sign-in, consent, CLI login, upstream sign-in
                                                               ├─ admin API (CLI; own sessions, never harness tokens)
                                                               ├─ /mcp: createMcpHandler(legacy:'stateless') + low-level Server
                                                               │    auth → Host/Origin → grant→profile → catalog lookup → [003 policy stage]
                                                               │    → credential (envelope decrypt, single-flight refresh) → upstream → redact → reply
                                                               └─ egress guard: replaces globalThis.fetch at module load; DoH + deny-list per hop
```

The Worker is a forwarder so that every check, write and revocation happens in one single-threaded
object with strongly consistent SQLite; `agents` (`McpAgent`, deprecated) is not used.

### Choices

| # | Choice | Decision | Why (one line) | Evidence |
|---|---|---|---|---|
| Q1 | Library or hand-rolled authorization server | `@cloudflare/workers-oauth-provider` 1.4.0 for the harness-facing AS, run **inside** the Durable Object with a SQLite store shaped like `OAUTH_KV`; yugate writes only the authorize page, consent, passkeys and the profile binding | Keeps reviewed code for PKCE, CIMD, DCR, `iss`, resource binding and hashed tokens, while removing KV's eventual consistency (revocation lag) | Prototype P3 below; ADR-0001 |
| Q2 | Refresh grace window or strict single use | Keep the library's rule: the replaced token works only until its replacement is first used, older ones fail. Criterion 3 reworded | Strict single use locks a harness out after one lost response; the window only helps someone already holding the newest-but-one token; Okta and Auth0 offer configurable grace periods for the same reason | P3; ADR-0006 |
| Q3 | Workers Free or Paid | **Not decided; owner's money.** Design runs on both; see Needs and the question returned to pilot | CPU measured ~1 ms per call, 1–8 ms per `tools/list`; Free's 10 ms is a hard cliff | P5 |
| Q4 | Pin conformance scenarios | Pin `@modelcontextprotocol/conformance@0.2.0-alpha.12`, run the frozen `--requirements 2026-07-28` and `2025-11-25` sets through a test adapter, with a per-check baseline and an allowed-skips list; script parses `-o` results and fails on missing scenarios, unlisted skips, stale entries | `latest` (0.1.16) has no 2026-07-28; server scenarios send no token and call the reference server's own tool names | P1, P2; ADR-0008 |
| Q4b | AS coverage | Own tests for every AS behaviour (metadata, PKCE, redirect, state, code reuse, refresh rules, audience, DCR/CIMD intake, consent binding), plus the suite's two AS scenarios | The suite's frozen sets deliberately cover no authorization server | P1 |
| Q5 | Harness protocol facts | yugate logs per request the protocol revision, `server/discover` or `initialize`, registration method, URL-elicitation capability; the live observation records them in Evidence | No fetched doc states any harness's revision | Signal edit |
| SSRF | Private-address protection without a DNS API | One egress chokepoint (global `fetch` replaced at module load, captured original used only for the fixed DoH URL); per hop: `https:` only, no userinfo, no IP-literal hosts, no special-use names, not yugate's own host, A and AAAA via DoH all outside the RFC 6890 special-purpose ranges (IPv4-mapped, NAT64 and 6to4 embedded IPv4 checked), redirects followed manually up to 3 with the same checks, 10 s timeout, size caps | Covers the library's CIMD fetch and the SDK's OAuth helpers too, which call global `fetch` and follow redirects | P4; ADR-0005 |
| Store | Durable Objects and tables | One SQLite-backed DO class `Gateway`, one instance `owner`, tables below | Single owner: atomic cross-table writes (profile delete + revoke, 003 kill switch, backup snapshot, key rewrap); duration fits Free even if always on (0.125 GB × 86,400 s = 10,800 GB-s < 13,000) | P3; ADR-0001 |
| Crypto | Credentials at rest | Envelope: random 256-bit data key per credential, AES-256-GCM with AAD = `yugate/cred/v1:<connection id>:<label>:<kek id>`; data key wrapped by the KEK (AES-KW) from secret `YUGATE_KEK_K1`, `kek_id` stored per row | Rotation (003) rewraps keys only; a ciphertext copied to another row fails to decrypt | ADR-0004 |
| CLI | How `yugate` authenticates | Loopback sign-in (RFC 8252 style): CLI listens on `127.0.0.1:<random>`, opens `/cli/login?port&code_challenge&state`, owner signs in with a passkey, page redirects a one-time code to the loopback, CLI redeems it with the PKCE verifier for an admin session (256-bit random, stored hashed, 15 min idle, 12 h absolute). Not device-code (phishable), not a harness grant | Admin and harness credentials stay disjoint; 002's panel reuses the same session table | ADR-0002 |
| Names | Tool-name prefix | `<label>__<tool>`; label `^[a-z0-9]+(-[a-z0-9]+)*$`, 1–16 chars; exposed names `^[A-Za-z0-9_-]{1,48}$`, other chars → `_`, too long or colliding → cut + `_` + 6 hex of SHA-256(upstream name); calls resolve by catalog lookup, never by parsing | Labels cannot contain `_`, so `__` is unambiguous; 48 keeps `mcp__yugate__<name>` within the 64-char pattern Claude Desktop and model APIs enforce (claude-code issue 68850); dots break OpenAI-style names | ADR-0007 |
| Eras | Dual protocol on one URL | `createMcpHandler(factory, { legacy: 'stateless' })` from `@modelcontextprotocol/server` 2.4.0, factory builds a low-level `Server` per request with handlers for `tools/list` and `tools/call` only; 2025-era served without sessions (GET/DELETE → 405); yugate adds the Host and Origin check the SDK lacks | P2: both eras answered; `dns-rebinding-protection` failed until yugate checks Host | P2 |
| Upstream | Client side | SDK `Client` per connection cached in DO memory (era negotiated once, session kept, re-made on 404/expiry); progress forwarded; upstream `InputRequiredResult` → error (out of scope); no header from the harness request is forwarded, requests built from scratch | Warm calls cost one upstream round trip | — |
| Profile | Binding a grant to a profile | Chosen only on the consent page; stored in the grant's encrypted props and in `grant_meta`, both checked on every request; scope always exactly `mcp`; calls resolved only in that profile's catalog | Client-controlled parameters never widen reach; two records fail closed | ADR-0003 |
| Tokens | Lifetimes | Harness access token 1 h; grant expires after 30 days unused (`refreshTokenIdleTTL`); consent needs a passkey assertion each time; no remembered consent in 001 | Revocation is immediate anyway (tokens looked up in the DO), so 1 h costs nothing in safety | P3 |

**Storage layout** (DO SQLite, schema version in `meta`): `oauth_kv(k PK, v, exp, meta)` (the
library's clients, grants, hashed tokens and codes); `grant_meta(grant_id PK, client_id, profile_id,
client_name, redirect_uri, registration 'cimd'|'dcr', created_at, last_seen_at)`;
`passkeys(cred_id PK, public_key, counter, transports, backed_up, label, created_at, last_used_at)`;
`challenges(id PK, purpose, challenge, bound_cookie_hash, expires_at)`; `setup(id=1, consumed_at)`;
`admin_sessions(token_hash PK, kind 'cli'|'panel', created_at, last_used_at, expires_at)`;
`cli_logins(code_hash PK, code_challenge, port, state, expires_at, used_at)`;
`profiles(id PK, name UNIQUE)` with `default` seeded; `profile_connections(profile_id, connection_id, PK both)`;
`connections(id PK, label UNIQUE, upstream_url, auth_kind 'oauth'|'api_key'|'none', status, upstream_issuer, created_at)`;
`credentials(connection_id PK, kek_id, wrapped_dek, iv, ciphertext, expires_at, updated_at)`;
`tool_catalog(connection_id, upstream_name, exposed_name, definition_json, definition_sha256, fetched_at, PK(connection_id, upstream_name), UNIQUE(connection_id, exposed_name))`
(003 adds `approved_sha256` and policy tables beside it); `upstream_flows(state_hash PK, connection_id,
verifier, expected_issuer, browser_cookie_hash, expires_at, used_at)`; `rate_limits(key PK, tokens,
updated_at)`; `settings(key PK, value)` (003's kill switch lives here). An alarm sweeps expired rows.
Token-endpoint and authorization-completion requests run one at a time through an in-DO mutex.

### Steps

Build order. Each step ends in a check that passes or fails. Steps marked ∥ touch disjoint
directories and can run with the step named beside them. Paths are proposals for the builder.
Each area exports its own routes and `src/gateway.ts` mounts them, one line per area, so that file
is the only one parallel builders share.

1. **Skeleton and discovery** (criterion 1). Worker forwarder, `Gateway` DO, migrations, SQLite
   `oauth_kv` adapter (`get/put/delete/list` with TTL and cursor), `OAuthProvider` mounted with
   resource `<issuer>/mcp`, scope `mcp` only, CIMD on, DCR on, Host/Origin check, security headers,
   pinned dependencies with `ignore-scripts`, Vitest with `@cloudflare/vitest-pool-workers`, and a
   `scripts/check-001.sh` that runs whatever stages exist. Files: `src/worker.ts`, `src/gateway.ts`,
   `src/db/`, `src/oauth/`, `wrangler.jsonc`, `scripts/`. Check: unit tests for the adapter's KV
   contract (TTL expiry, prefix list paging); an unauthenticated `POST /mcp` gets 401 with
   `resource_metadata`; PRM and AS metadata carry `S256` only and
   `authorization_response_iss_parameter_supported: true`; foreign Host or Origin gets 403;
   `conformance authorization --scenario authorization-server-metadata-endpoint` passes.
2. **Egress guard** ∥ 3 ∥ F (criterion 10, SSRF cases). `src/egress/`: replaced global `fetch`, URL
   rules, DoH client with TTL cache (min(TTL, 300 s)), RFC 6890 ranges for IPv4 and IPv6 with
   embedded-IPv4 forms, manual redirects, timeout and size caps; the dev allowlist (exact fixture
   origins and the fixture DoH URL) honoured only when the issuer is a loopback URL, and the
   gateway answers 500 to everything if the allowlist is set with a non-loopback issuer. Check: a
   table-driven test of at least 40 URLs and DoH answers (decimal, octal and hex IPv4 forms,
   `[::ffff:127.0.0.1]`, `64:ff9b::a00:1`, `2002:7f00:1::`, `localhost.`, single-label names, own
   host, a public host that redirects to 10.0.0.1) where every refused case makes no request to
   its target; a test that `globalThis.fetch` is the guard after module load; a lint rule that
   forbids `cloudflare:sockets`.
3. **Owner passkeys** ∥ 2 ∥ F (criterion 2). `src/passkeys/`, `src/pages/`: setup page that needs
   `YUGATE_SETUP_SECRET` (timing-safe compare, 5 tries per 15 min) and is gone (410) once a passkey
   exists, consumed in the same transaction that stores the passkey; sign-in with discoverable
   credentials, `userVerification: required`, RP ID = issuer host, challenge single use, 5 min,
   bound to a `__Host-` pre-auth cookie; add-passkey page that needs a sign-in under 5 minutes
   old; admin sessions table. Pages ship `@simplewebauthn/browser` as a same-origin script under
   `default-src 'none'` CSP with `frame-ancestors 'none'`. Check: Playwright with a virtual
   authenticator: setup with the secret works once and then gives 410; a wrong secret is refused
   and rate limited; sign-in works; `isBogusSignature`, user-verification off, wrong origin and a
   replayed challenge are each refused.
F. **Fixtures** ∥ 2 ∥ 3. `test/fixtures/`: `oauthfix` (OAuth AS with two accounts, DCR and a
   pre-registered client, `iss` in responses, one tool that returns the account name, request
   recorder), `keyfix` (API key, request recorder, an echo-header error tool, a slow tool that
   sends progress), `dohfix` (DoH JSON answers from a table), the vendored conformance reference
   server, three canary secrets generated per run. Check: each fixture's own smoke test, and the
   recorders' output is machine-readable for the attack suite.
4. **Harness authorization** ∥ 5, after 1–3 (criteria 3, 4, 10 OAuth cases). `src/oauth/`,
   `src/consent/`: `/authorize` handler that catches every `parseAuthRequest` error and answers
   400 without redirecting; sign-in if no session; consent page from `beginConsent` with client
   name (DCR marked self-declared), client ID, registration method, redirect URI, the profile
   picker (`default` preselected, nothing taken from request parameters) and a passkey assertion
   bound to the consent handle; `completeAuthorization` with `scope: ['mcp']`, props
   `{ profileId }`, then a `grant_meta` row in the same request; CSP `form-action` includes the
   redirect URI's origin so the post-approval redirect is not blocked. DCR rate limited and
   unapproved clients purged after 24 h. Check: scripted modern client (CIMD served by a local
   fixture over the dev allowlist) and legacy client (DCR) each get tokens for their chosen
   profile; every OAuth case of criterion 10 refused, including code reuse revoking the first
   tokens, the refresh rules of criterion 3, `scope=mcp profile:personal`, a `resource` change and
   a framed consent page; `conformance authorization --scenario authorization-code-grant` passes
   when driven by Playwright.
5. **Admin sessions, CLI, profiles, API-key connections, envelope crypto** ∥ 4, after 1–3
   (criteria 6, 7). `src/admin/`, `src/crypto/`, `cli/`: loopback CLI login, admin API (bearer
   admin session; harness tokens refused), `yugate login`, `profile create|list|add|remove`,
   `connection add <label> <url> [--profile p]… [--api-key-stdin | --no-auth]`, `connection list`
   (`--no-auth` is for servers that need no credential, such as the conformance reference server); label
   rules; envelope encryption module. Check: CLI integration tests against the local gateway;
   an MCP token at the admin API and an admin session at `/mcp` both get 401; label edge cases
   (`a`, 16 and 17 chars, `-a`, `a--b`, uppercase, existing); a credential ciphertext copied to
   another connection's row fails to decrypt; no canary in SQLite plaintext after adding `keyfix`.
6. **Gateway core** after 4–5 (criteria 5, 8, 9). `src/mcp/`: dual-era handler, grant → profile
   check against `grant_meta` (mismatch or missing row → 401), per-connection catalog cache
   (upstream `ttlMs` or 60 s) with exposed-name mapping, stable order (label, then upstream
   order), `tools/call` by catalog lookup in the profile, upstream client cache, progress
   forwarding, credential redaction (exact value and its base64 form) in results and errors,
   caps (10 MB per result, 500 tools and 2 MB per connection catalog), `Server-Timing`
   `total`/`upstream`, metadata-only structured log with an allowlist of fields. Check:
   end-to-end with `keyfix` in two profiles: exact `tools/list` sets per profile in both eras,
   out-of-profile call refused with zero fixture requests, echo-header error redacted, progress
   received; name-mapping unit tests (48 chars, `.`, collisions, determinism); the conformance
   runs of Signal step 1 pass with the baseline.
7. **OAuth upstream connections** after 6 (criteria 6, 9). `src/connections/`: discovery through
   the SDK client's OAuth helpers (PRM, AS metadata) under the egress guard; registration order
   pre-registered client (`--oauth-client-id`, secret from stdin, encrypted) → yugate's own CIMD
   document when the upstream supports it and the issuer is HTTPS → DCR → error; browser sign-in
   started by the CLI: start page sets a `__Host-` cookie, `state` and PKCE stored hashed, callback
   checks cookie, single use, 10 min, and `iss` against the expected issuer (required when
   advertised); RFC 8707 `resource` sent upstream; single-flight refresh per connection; failure
   marks `needs_signin`. Check: Signal step 2 in full (two accounts on one upstream, each profile
   sees its own account), a callback replayed, one from another browser, and one with a wrong
   `iss` all refused.
8. **Reconnect elicitation** after 7 (criterion 11). `InputRequiredResult` URL request for
   2026-07-28, `-32042` for 2025-11-25 clients that declared URL elicitation, plain error
   otherwise; reconnect page requires a passkey before starting step 7's flow; retry succeeds.
   Check: revoke `oauthfix-work` upstream, call from both clients, follow the URL in Playwright,
   retry returns the account.
9. **Full signal** after 8. `scripts/check-001.sh` runs fixtures, gateway, CLI setup, Signal steps
   1–5 in order and stops at the first failure; the secret scan reads every response body, log
   line, fixture recording and `.wrangler/state` file. Check: `scripts/check-001.sh` exits 0, twice
   in a row from a clean state.
10. **Deploy and live observation** after 9, needs the owner (criterion 12). Secrets
    (`YUGATE_KEK_K1`, `YUGATE_SETUP_SECRET`) via `wrangler secret put`, `secrets.required` in
    config so a deploy without them fails, custom domain, setup secret handed to the owner, owner
    registers the passkey, GitHub connection, the four harnesses. Check: the Signal observation
    passes and its Evidence (protocol revisions, registration, URL elicitation, longest name, CPU
    p50/p99) is recorded.

### Outside check

- The MCP conformance suite (another party's code) against the gateway in both eras, and its
  authorization-server scenarios against yugate's AS (Signal step 1).
- Real harnesses built by Anthropic, OpenAI and Google connecting to the deployed gateway
  (Signal observation), which also tests the consent page with a hand-pasted code (Antigravity).
- The secret scan and fixture request recorders: the fixtures, not yugate, report what reached
  them, so "no request made" is observed from outside the gateway.
- Cross-review by another vendor's model (pilot step 7) against this plan's Risks list.

### Target

Raised beyond what was asked (nothing on speed or revocation was asked):

- Gateway-added latency per warm `tools/call` (Server-Timing `total` minus `upstream`): p95 ≤ 10 ms
  locally (Signal step 5) and p95 ≤ 15 ms deployed, for a harness near the Durable Object's
  location. Takes: one DO hop, cached upstream client and catalog, no per-request JSON-schema
  compilation (low-level `Server`), no KV.
- CPU per MCP request: p99 ≤ 5 ms deployed, so the Free plan stays possible. Takes: the same,
  plus catalog cache so `tools/list` is a local read.
- Revocation: the very next request after a revoke fails (no propagation window), which 003's
  kill switch inherits instead of its "within one second". Takes: tokens checked in the DO, not KV.
- Tool names ≤ 48 characters (asked: valid MCP names, ≤ 128).
- Cold start (first request after the object is evicted): gateway-added ≤ 300 ms, recorded in the
  live observation.

### Risks (red team: OAuth and MCP attacker, SSRF attacker, credential thief)

| # | Attack | Cover | Test |
|---|---|---|---|
| R1 | Confused deputy: a DCR client named "Claude Code" with the attacker's redirect URI | Consent shows redirect URI and registration method, DCR names marked self-declared, https or loopback redirect only, passkey on every approval, no remembered consent | Step 4 |
| R2 | Token passthrough or audience confusion between `/mcp`, the admin API and upstreams | Separate token systems; library audience check; upstream requests built from scratch | Step 5, secret scan |
| R3 | Profile escalation by naming another profile's tool, or a profile in `scope`/params | Grant bound to profile in props and `grant_meta`; lookup only in the profile's catalog; scope fixed to `mcp` | Steps 4, 6 |
| R4 | Credential leak through upstream echo, logs or errors | Redaction of exact value and base64 form; log field allowlist; generic errors | Steps 6, 9 |
| R5 | SSRF via upstream URL, CIMD URL, upstream metadata or a redirect | Egress guard on every hop | Step 2 |
| R6 | Login CSRF: attacker's upstream account attached to the owner's connection | `state` single use, bound to a `__Host-` cookie, PKCE | Step 7 |
| R7 | Mix-up between upstream authorization servers | Expected issuer per flow, `iss` checked, per-flow redirect handling | Step 7 |
| R8 | First-passkey takeover by whoever reaches the URL first | Setup secret, consumed atomically, 410 after, rate limited | Step 3 |
| R9 | Passkey phishing or replay | WebAuthn origin and RP ID binding, user verification required, single-use challenges | Step 3 |
| R10 | Stolen refresh token | Rotation, one-predecessor window, hashed storage, immediate revoke, 30-day idle expiry | Step 4 |
| R11 | DCR or sign-in flooding fills storage or locks the owner out | Per-IP and global rate limits, unapproved clients purged, caps on pending flows | Steps 3, 4 |
| R12 | Clickjacking the consent page | `frame-ancestors 'none'`, `X-Frame-Options: DENY` | Step 4 |
| R13 | DNS rebinding against a local run; Host spoofing | Host and Origin check | Steps 1, 6 |
| R14 | Upstream response bombs | Size caps, timeouts, catalog caps | Step 6 |
| R15 | Dev allowlist or fixture resolver left on in production | Honoured only with a loopback issuer; non-loopback issuer with allowlist set → 500 | Step 2 |
| R16 | KEK theft or Cloudflare account takeover | KEK only in Workers secrets; envelope with AAD; residual: account takeover is total, so the account needs a hardware key (Needs) | Step 5 |
| R17 | Library bug or supply-chain change (oauth provider, SDK, simplewebauthn) | Exact versions, lockfile, `npm ci --ignore-scripts`, upgrades only with the AS tests and attack suite green | All |
| R18 | Concurrent refresh or code redemption racing inside the DO | In-DO mutex for token endpoint and completion; single-flight upstream refresh | Step 4 |
| R19 | Malicious upstream tool descriptions (prompt injection) | Not covered in 001: 003 pins tool definitions; product non-goal for result inspection | — |

**Residual SSRF risk.** Workers give code no DNS API and no way to connect to a checked IP, so the
DoH answer and the runtime's own lookup can differ (DNS rebinding between check and connect).
What is left: a hostname that answers public to DoH and private to the runtime within the cache
window. Its reach is limited because Worker egress leaves Cloudflare's network, not the owner's
LAN or a cloud metadata service; whether Workers `fetch` itself refuses private addresses is not
documented and is not relied on.

### Fields brought in

- **Distributed systems (consistency).** Workers KV is eventually consistent, so a revoked token
  could still pass at another location; the library's own docs call its KV replay marker "best
  effort". Changed the design: library on DO SQLite, mutex, single-flight refresh.
- **Key management.** Envelope encryption with key IDs and AAD binding instead of one key over
  all rows. Changed the design (rotation cheap in 003, ciphertext not movable).
- **Network security (SSRF).** One chokepoint instead of per-call checks, because two libraries
  fetch on their own and follow redirects. Changed the design.
- **Performance engineering.** Measured CPU (P5): the SDK client's schema validation dominates a
  150-tool list (~3 ms of 3.5 ms), so the gateway uses a low-level `Server`, caches catalogs and
  keeps upstream clients warm. Changed the design and set the Target.
- **Attacking field: red team (OAuth/MCP attacker).** Found R1–R19; added criterion 10 cases.

### Prototypes (throwaway, in `$TMPDIR`, 2026-12-06)

- **P1** `npm install @modelcontextprotocol/conformance@0.1.16` then `conformance list --spec-version 2026-07-28`
  → `Unknown spec version: 2026-07-28`. With `@0.2.0-alpha.12`: `list --server --requirements 2026-07-28`
  → 69 frozen scenarios (37 server); `--requirements 2025-11-25` → 48 (30 server); `list --authorization` →
  `authorization-server-metadata-endpoint`, `authorization-code-grant`; README: baselines accept
  `<scenario>:<check-id>`, a passing baselined entry fails as stale. The suite's server scenarios
  send no `Authorization` header and call fixture tools such as `test_simple_text`.
- **P2** Worker with `createMcpHandler(factory, { legacy: 'stateless' })` under
  `wrangler dev --local` (wrangler 4.171.0, workerd 2026-12-01), suite at alpha.12: 2025-11-25
  `server-initialize` 2/2, `ping` 2/2, `tools-list` 3/3, `server-session-lifecycle` skipped as
  stateless; 2026-07-28 `tools-list` 3/3, `server-stateless` 24/28 (the 4 failures call fixture
  tools), `caching` 4/7 (prompts and resources), `dns-rebinding-protection` 1/2 (no Host check in
  the SDK).
- **P3** `@cloudflare/workers-oauth-provider` 1.4.0 inside a SQLite-backed DO with a 30-line
  `OAUTH_KV` adapter: metadata has `S256` only and `authorization_response_iss_parameter_supported: true`;
  unauthenticated `/mcp` → 401 with `resource_metadata`; DCR works; redirect carries `code,state,iss`;
  wrong verifier → `invalid_grant`; second redemption → `invalid_grant` and the first access token
  then 401; token in query → 401; refresh: replaced token accepted once before its successor is
  used, refused after; revoke → the next request 401. An unknown `redirect_uri` made
  `parseAuthRequest` throw (our handler must answer 400). The library's CIMD fetch uses global
  `fetch` with default redirect following and relies on `global_fetch_strictly_public`.
- **P4** Same Worker: `globalThis.fetch` replaced at module scope intercepted every call and
  refused a blocked host; a DoH `fetch` failed locally (no DNS in the sandbox), so local runs need
  the DoH fixture; loopback was reachable under `workerd` with `global_fetch_strictly_public`.
- **P5** CPU in Node 24 (`process.cpuUsage`, same V8): server-only `tools/list` of 150 tools
  (182 KB) 0.60 ms, 400 tools 1.12 ms; parse + rename + stringify of an upstream list 0.52 ms
  (150) and 1.29 ms (400); `tools/call` client + server 0.41 ms; SHA-256 + AES-GCM decrypt of
  2 KB 0.03 ms; `verifyAuthenticationResponse` 0.29 ms; SDK client `listTools` + server for 150
  tools 3.50 ms. `@simplewebauthn/server` 14.1.0 registration and assertion verified under
  `workerd`, wrong origin refused.

## Evidence

Written by build: the commands run and their output, per acceptance criterion, and what was not verified.

## Review

Written by cross-review: findings with evidence, and the verdict.

## Shipped

Written by release: what was released, where, and the signal's result afterwards.
