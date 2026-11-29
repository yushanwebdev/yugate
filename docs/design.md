
# Personal MCP Gateway: evidence-first design

> **Amended by `decisions.md`.** Where the two differ, `decisions.md` wins. In particular DD1 replaces the "mints a
> fresh pair, invalidates the unused successor" wording in T5, C18, E7, D1, the property-test row and A6 with the
> derived-variant window described there. In this repo "window" means that refresh rule and "D1" alone means the
> Cloudflare database, except in the deviation list below where D1 is the deviation id.


2026-11-29 · @Yushan Fernando


## Scope and system sketch

The gateway is three things at once, and the design keeps their credentials apart:

- an OAuth 2.1 authorization server plus MCP resource server, facing your AI clients;
- an MCP client, facing upstream MCP servers;
- an OAuth client, facing upstream authorization servers such as Google and Notion.

Tokens from one side never cross to the other (Token Passthrough).

This is a design for review. No repo, files or code exist yet, and no milestones are set until the spikes report.

Revision 29 Nov 2026. Five adversarial reviews were checked against primary sources and applied. Each change is traced in MCP Gateway design review findings, finding IDs H1 to H22, M1 to M24 and L1 to L10. The biggest changes:

- Token state gets a strongly consistent store.
- The connection Durable Object becomes a real lock.
- The grace window no longer needs stored plaintext.
- Upstreams are pinned and get trust tiers.
- Admin moves to its own hostname.
- Older-era clients are supported in v1.
- Upstream input requests are refused in v1.

Biggest finding from the sources. MCP 2026-07-28 is a stateless revision.

- It removes `initialize`, `Mcp-Session-Id`, the GET stream and SSE resumability. It adds `server/discover`, per-request `_meta` and `resultType` (changelog, Major changes). It also makes the `Mcp-Method`/`Mcp-Name` headers required and adds `x-mcp-header` (Minor change 4).
- It deprecates Dynamic Client Registration in favour of Client ID Metadata Documents.
- The spec's own compatibility matrix says a legacy client against a modern-only server fails, and legacy clients have no fall-forward. Notion's hosted server already serves both eras on one URL.
  - A stateless legacy path answers `initialize` without minting a session.
  - It treats a missing `MCP-Protocol-Version` as 2025-03-26, which Streamable HTTP allows.
  - It picks the era per request (H13). Spike 1 tunes this; it no longer decides whether the path exists.

- So the gateway is dual-era from v1:

Working model

| Concept | What it is | Why |
| MCP endpoint | One URL for everything: https://<gw>/mcp (decided 29 Nov 2026) | Every client adds the same connector; the profile comes from the token, not the URL |
| Profile | A named, versioned set of bindings (for example Work, Read-only). Chosen by you on the consent page when a client connects | One client sees exactly one profile at one version; it cannot name another |
| Connection | One upstream account (for example Google account #1). Holds encrypted upstream tokens, a pinned resource, issuer and endpoints, a registration mode (CIMD, DCR or pre-registered), a trust tier (trusted or untrusted), data labels, a fixed alias and a health state | Several connections to the same app can coexist. A read-only connection requests read-only upstream scopes |
| Binding | A link from a profile to a connection, with a per-binding tool allowlist, argument constraints and a result policy | Lets one connection be shared by profiles of equal privilege without copying credentials |
| Grant | A downstream client's authorization: client_id, redirect_uri, scope, the profile and its version, and the refresh-token family | Unit of consent, rotation and revocation; refresh cannot change the profile, and a widened profile needs re-consent |
| Client allowlist | client_id hosts you trust (for example claude.ai, chatgpt.com), plus any DCR or loopback clients you pre-approved | Unknown clients can't reach the consent page (H6) |
| Admin | SolidJS app on its own hostname (admin.<gw>) behind Cloudflare Access; the Worker validates Cf-Access-Jwt-Assertion and the owner identity on every admin call | Admin never shares an origin or a credential path with consent or MCP traffic (H7) |

Code shape.

  - protocol types generated from schema.json;
  - the OAuth state machines;
  - policy and tool naming.

- A pure Rust core crate with no I/O and an injected clock. It holds:
- A thin workers-rs adapter for HTTP, D1, Durable Objects and outbound fetch.
- Built with `worker-build --panic-unwind`, so one panic fails one request instead of the whole isolate (workers-rs README), with byte caps before any parse (M20).
- AES-GCM goes through Web Crypto rather than a Rust crate compiled to Wasm.

Where state lives (H1, H2). A Durable Object is single-threaded, but Cloudflare's rules say "Non-storage I/O like fetch() … allows other requests to interleave" (Rules of Durable Objects). So a DO is a place to build a lock, not a lock by itself.

| Entity | Store | Consistency rule |
| Authorization codes, consent requests, upstream OAuth state | D1, primary only (no read replication on these tables) | Single-use by one conditional UPDATE … WHERE status='pending', checking that exactly one row changed |
| Refresh-token family, revocation, last-used info | SQLite Durable Object per grant | All transitions inside one object, written with transactionSync |
| Upstream tokens, refresh marker, circuit breaker, health state | SQLite Durable Object per connection | One in-flight refresh: a stored refreshing row written before the upstream call plus an in-memory shared future. The new token set is persisted before replying. A stale refreshing row on startup means outcome unknown: mark needs_reauth, never retry the old token |
| Rate-limit counters | The grant's Durable Object | Exact counts |
| Profiles, bindings, connections, approved tool snapshots, client allowlist | D1 primary | Changes apply on the next request; never cached in KV or the Cache API |
| Audit log | D1 | Intent written before the upstream call, result after, never in waitUntil |
| Anything security-relevant | Not KV | KV is eventually consistent |

How sources were fetched.

- The MCP spec pages and schema.json were read from the modelcontextprotocol/modelcontextprotocol repository's main branch on 2026-11-29.
- RFCs and drafts were read from rfc-editor.org and ietf.org.
- Vendor pages were read from Google, Notion and Cloudflare's own documentation sites.
- Section numbers below come from those copies.


## Threat model

Every threat below ends in a control (C) or an explicit accepted risk (AR). Five risks are accepted. All five are either outside what a gateway can see, or the price of keeping v1 small.

Abbreviations:

- SBP = MCP Security Best Practices 2026-07-28
- AZ = Authorization
- AZ-SC = Authorization Security Considerations
- SHTTP = Streamable HTTP
- MRTR = Multi Round-Trip Requests

The SBP page has no section on prompt injection, tool poisoning or rug-pulls. Controls C1 to C4, C37 and C38 are this design's own, not taken from the spec.

Assets.

- Upstream refresh tokens (Google, Notion) and upstream client secrets.
- Downstream refresh tokens and encryption keys.
- Profile, binding and connection configuration, and approved tool snapshots.
- The audit log.
- The private data reachable through tools.

Trust boundaries.

- B1. AI client to the gateway MCP endpoint.
- B2. Browser to the gateway's /authorize and consent pages (gateway hostname).
- B3. Gateway to upstream MCP servers and authorization servers.
- B4. Admin browser to the admin API on admin.<gw>, via Cloudflare Access.
- B5. Upstream-written text (tool definitions, tool results, error text) flowing back through the gateway to the client's model.


### The five threats you named

| # | Threat | STRIDE | Source | Response |
| T1 | Private data + untrusted content + exfiltration channel in one context. An email or page carries instructions; the model reads it, then sends data out through a write tool, an untrusted server's "read" tool whose arguments it chooses, or a link the client renders | I, E | Tools, Security Considerations (servers MUST sanitize outputs; clients MUST treat annotations as untrusted); SBP Scope Minimization for the read-only scopes | C1 per-binding allowlist, default deny. The first tools/list of a new connection and any new tool are quarantined until you approve them. C2 read-only means a separate connection that requested read-only upstream scopes where the provider offers them (for example gmail.readonly), plus the gateway's allowlist and argument constraints on parameters that select an operation. Never readOnlyHint. C3 trust tiers: every connection is trusted or untrusted and labelled private-source and/or egress-capable; an untrusted connection counts as egress-capable whatever its tools are called. A profile that mixes a private-source binding with an untrusted connection needs a typed confirmation naming both, shown at bind time. C37 result policy (see T22). AR1 narrowed: exfiltration through the client's own channels (web fetch, rendered images) is accepted only for profiles with no private data. For private-data profiles, only allowlisted clients (C23) may consent, links and images in results are defanged (C37), and read-only is the default |
| T2 | Confused deputy. An attacker gets the gateway to complete an upstream authorization using your existing upstream consent cookie and sends the gateway's code to the attacker's redirect URI | S, E | SBP Confused Deputy Problem (Mitigation, Required Protections); AZ-SC Confused Deputy Problem | C5 gateway-owned consent page before any upstream redirect, keyed per client_id and per profile. C6 __Host- cookies, Secure; HttpOnly; SameSite=Lax, signed, bound to client_id. C7 state created only after consent, single use, 10-minute expiry, compared exactly. C8 frame-ancestors 'none' and X-Frame-Options: DENY. C9 exact redirect URI match (SBP Redirect URI Validation); the only exception is the port of a loopback literal redirect (OAuth 2.1 draft-13 §8.4.2). Upstream consent is started only from admin, never from a client's /authorize, which removes the attack's precondition; C5 to C9 still apply |
| T3 | Token passthrough. A downstream token is forwarded upstream, or an upstream-issued token is accepted downstream | S, E, R | SBP Token Passthrough; AZ Token Handling; AZ-SC Access Token Privilege Restriction | C10 downstream tokens are opaque handles the gateway issued; the MCP endpoint accepts nothing else. C11 upstream calls use only the connection's own upstream access token. At rest it lives only in the connection DO; the core holds it in memory for one call and never logs or returns it. C12 a type-level split in the core crate (DownstreamToken and UpstreamToken, no conversion), plus a runtime canary test at the adapter. Upstream 401 and WWW-Authenticate are never relayed (C40), so a client is never steered to an upstream authorization server |
| T4 | Cross-profile token misuse. A token for one profile reaches another profile's tools: by tampering with the consent choice, refreshing into another profile, naming a profile in a request, or because the profile later widened | S, E | AZ Token Handling; RFC 8707 §2, §2.2; SBP Confused Deputy (consent integrity, CSRF); SBP State Handle Hijacking (derive the principal from the verified token) | C13 you choose the profile on the consent page; no request parameter selects it. The validated request is stored server-side and the consent POST carries only a single-use request id, the profile and the decision. C14 the grant stores the profile and its version; the MCP endpoint resolves both from the token record only, and checks policy at tools/call, not only at tools/list. C15 refresh cannot change the profile. resource is canonicalized and must name the single MCP URL. C36 profiles are versioned: adding a binding or widening an allowlist creates a new version, and existing grants stay on their version until you re-consent or explicitly apply the change to them. A deleted profile fails closed |
| T5 | Refresh-token replay. A stolen downstream refresh token is used in parallel with the real client | S, E | RFC 9700 §4.14.2 (rotation; replay revokes the active token); OAuth 2.1 draft-13 §4.3 | C16 rotation on every refresh; the family lives in the grant's DO. C17 reuse of a superseded token revokes the family and the grant, except for C18. C18 one-step window (deviation D1): the immediately previous token is accepted once, and only while its successor has never been used. It mints a fresh pair and invalidates the unused successor, so no plaintext is stored and C31 holds. A thief who wins the race is caught at the real client's next refresh. Notion uses the same one-step window. C19 idle expiry 30 days and absolute expiry 90 days (RFC 9700 §4.14.2 SHOULD); admin shows each grant's last use, IP and user agent |


### STRIDE sweep of the rest

| # | Threat | STRIDE | Source | Response |
| T6 | Unauthenticated or forged admin access, or a valid Access session used by someone else's site (CSRF) | S, E | Cloudflare: Validate JWTs | C20 validate Cf-Access-Jwt-Assertion in the Worker on every admin route: signature by kid from the team certs (cached, refetched on a miss, rate limited; keys rotate every 6 weeks and the old key stays valid 7 days), aud per application, iss, exp, nbf. The email claim must equal the configured owner; service-token JWTs are rejected. C21 admin is on its own hostname; the workers.dev route is disabled; a route inventory test asserts every route's auth class, so a misconfigured Access policy fails closed. C41 admin API takes JSON bodies only, needs a custom header and a matching Origin, and allows no cross-origin requests |
| T7 | User authentication at /authorize | S | AZ Roles (AS implementation is out of MCP scope) | C22 /authorize and consent sit behind an Access application of their own (separate aud from admin), and only the owner identity passes. /mcp, /token, /register, /revoke, /oauth/client.json and the well-known paths are not behind Access |
| T8 | Consent phishing: a malicious client claims a trusted name via CIMD, a loopback redirect or DCR | S | SBP CIMD Trust Policies, Localhost Redirect URI Impersonation; CIMD -00 §6.4, §6.8 | C23 client allowlist by client_id host, managed in admin; unknown hosts are refused before consent. Loopback-only and DCR clients need explicit pre-approval in admin. Consent shows the client_id host and the full redirect URI, never remembers a decision, and ties the decision to a hash of the CIMD document |
| T9 | Authorization code interception or injection | T, I | AZ-SC Authorization Code Protection; RFC 7636 §4.6; RFC 9700 §2.1.1 | C24 PKCE S256 only, challenge 43 to 128 chars, missing method rejected; a verifier without a stored challenge is rejected. Codes single use, 60 s, bound to client_id, redirect_uri and profile; a reused code revokes everything issued from it |
| T10 | Mix-up between upstream authorization servers, including a hostile upstream that bounces your browser to Google | S | SBP Mix-Up Attacks; AZ Authorization Response Validation; RFC 9207 §2.4 | C25 the upstream issuer is recorded before redirect, and all four rows of the MCP iss table are applied: an advertised but absent iss is rejected. Each connection has its own callback path; state is bound to the admin session (C42). Downstream, iss is on every authorization response, errors included |
| T11 | SSRF via discovery URLs, metadata endpoints or CIMD fetches | I, E | SBP SSRF (Mitigation); RFC 9728 §7.7; CIMD -00 §6.5, §6.6 | C26 every outbound fetch goes through one wrapper: HTTPS on 443 only, no IP literals, no single-label or .internal names, the gateway's own hostnames and zone blocked by name, redirect: manual, a streamed byte cap and a deadline. The global_fetch_strictly_public flag is on, so same-zone fetches go through Cloudflare's front door instead of straight to origin. Endpoints from metadata (authorization, token, registration, jwks) are validated and pinned at creation (C39). CIMD documents: 5 KB cap, errors not cached, fetched only after the Access check. A Worker has no resolver API, so there is no resolved-address check (H15) |
| T12 | DNS rebinding and cross-origin calls to the MCP endpoint | S | SHTTP Security & Endpoint | C27 validate Origin when present (403 if unexpected). CORS is defined per route: the metadata paths, /token, /register and /mcp allow the MCP headers and expose WWW-Authenticate; admin allows none |
| T13 | Header/body mismatch to fool routing or policy | T | SHTTP Server Validation, Custom Headers from Tool Parameters | C28 mismatched MCP-Protocol-Version, Mcp-Method, Mcp-Name or Mcp-Param-* headers get 400 and -32020. Policy reads the body, never headers. Duplicate JSON keys are rejected |
| T14 | Tool name collision, shadowing or rename across connections | T, E | Tools, Tool Names (dots allowed; SHOULD prefix when aggregating) | C29 names are alias__tool. The alias is set per connection, matches [a-z][a-z0-9-]{0,15} and never changes; re-pointing means a new alias. The split is at the first __, the total is at most 64 characters, and upstream names outside [A-Za-z0-9_-] or over the limit are rejected, never truncated |
| T15 | Token or key theft from storage or logs | I | AZ-SC Token Theft; OAuth 2.1 draft-13 §7.1 | C30 envelope encryption (AES-256-GCM via Web Crypto). The associated data binds record id, connection id, purpose and key id. Keys are separate bindings KEK_V3, KEK_V4 plus ACTIVE_KEK, rolled out in order: add, deploy, switch, re-encrypt every connection DO listed in D1, remove. Old keys stay recoverable for 30 days because DO history keeps old ciphertext. C31 downstream tokens stored only as SHA-256 hashes. C32 logs redact Authorization, Cf-Access-Jwt-Assertion, code, refresh_token, code_verifier and client secrets |
| T16 | State handle hijacking, including MRTR requestState | E | SBP State Handle Hijacking; MRTR server requirements (requestState is attacker-controlled) | C33 the gateway mints no handles. Upstream handles in arguments are used only with the binding's own credential. Upstream requestState is never relayed in v1 (C38) |
| T17 | Repudiation, and exfiltration that leaves no trace | R | Tools, Security Considerations (log tool usage) | C34 audit log: time, profile and version, grant, client_id, tool, connection, upstream status, argument and result byte counts and digests. Intent is written before the upstream call and the result after. No code path updates or deletes audit rows (enforced by test, since D1 can't enforce append-only). A nightly job purges expired codes and state |
| T18 | Denial of service: fan-out, floods, slow upstreams, large results, panics | D | Workers limits; Tools security (rate limit, timeouts) | C35 per-grant rate limit (DO counter) and rate limits on /token, /authorize and /register. Per-upstream deadlines (10 s for tools/list, per-tool for calls). A partial tools/list when one binding fails, with the shortest ttlMs; a missing tool is never read as removed. tools/call is never auto-retried. A circuit breaker per connection. Byte caps on results and lists before parsing. Panic recovery via --panic-unwind. AR2 a Cloudflare-wide outage takes the gateway down. Accepted |
| T19 | Compromise of the Cloudflare account or a malicious dependency | E | none in scope | AR3 accepted. Reduced by hardware-key 2FA on the Cloudflare account and pinned lockfiles. cargo-deny and cargo-audit catch known advisories, not a malicious dependency |
| T20 | A malicious or later-compromised upstream names Google's authorization server in its metadata and receives a real Google token, then uses it directly | S, E, I | RFC 9728 (metadata may name any authorization server); AZ Token Handling | C39 at creation, admin is shown and confirms the resource origin, issuer, endpoints and scopes. An issuer that is neither a known vendor issuer for that resource nor on the resource's registrable domain needs a typed confirmation. Resource, issuer and endpoints are pinned; a change suspends the connection until you re-approve. The upstream token is sent only to the pinned resource origin |
| T21 | Tool poisoning and rug-pulls: a changed description, schema, enum or hidden Unicode; cloaked answers to the approval fetch | T, E | Tools (definition fields) | C4 a canonical hash covers the whole Tool object, after dropping fields not on an allowlist. Clients are served the approved snapshot, never live upstream text. Invisible, bidirectional and tag characters are rejected, and sizes are capped. Approval and runtime use the same fetch path, plus random re-fetches. The hash is checked at tools/call too. The admin diff shows escapes, old and new side by side. TTL capped at 1 hour for untrusted connections; every page of a paginated list is hashed. AR4 a behaviour change behind an unchanged definition can't be detected by hashing. Accepted, reduced by trust tiers (C3) and audit (C34) |
| T22 | Upstream text that steers the model or user: tool results, error text, annotations, server instructions, input requests | I, E | Tools Security Considerations; server/discover (instructions); MRTR (MUST NOT send undeclared input requests) | C37 per-binding result policy: text only by default; resource_link, embedded resources, images and audio stripped unless allowed. Markdown links and images are defanged for private-data profiles, results and error text are size-capped, and upstream annotations are dropped and replaced with the gateway's own. C38 the gateway serves its own fixed instructions and never forwards upstream instructions. Toward upstream it declares no elicitation, sampling or roots, and turns any InputRequiredResult into a tool error. For Google it uses the /mcp/v1self endpoint, which needs no elicitation. AR5 tools in one profile share one model context, so one connection's description or result can steer calls to another. One profile is one trust domain; per-grant taint tracking is deferred until the gateway can ask the user itself (needs MRTR). Accepted for v1 |
| T23 | XSS on the consent page reaching admin, using attacker-written CIMD fields | E | SBP OAuth Authorization URL Validation (CSP guidance) | C21 admin on another hostname, so the consent origin holds no admin credential. Consent CSP is default-src 'none', with no inline script, img-src 'none' and Referrer-Policy: no-referrer. logo_uri is never fetched or shown, and client_name is escaped and normalized |
| T24 | Upstream token lost or silently expired | D | Google OAuth refresh-token expiration; Notion rotation | C40 connection health state (active, needs_reauth, error) shown in admin, with an alert. Upstream 401 or invalid_grant becomes a tool error asking you to reconnect, never the gateway's own 401. The Google OAuth app is moved out of Testing (Testing refresh tokens die after 7 days), and re-consent revokes the old token to stay under 100 tokens per account per client. See also the DO refresh rules under Where state lives |
| T25 | Login CSRF on the upstream callback: an attacker's code completes your flow, so your gateway holds the attacker's account and writes your data into it | S, T | SBP OAuth Authorization URL Validation | C42 upstream state is bound to the admin session and the starting identity, and only one upstream flow runs at a time. The authorization_endpoint must be https and on the pinned issuer's host before the browser is redirected |


## Spike plan

Three throwaway experiments answer what the specs can't. Each is small enough to delete afterwards. Each lists what it records and which result changes which part of the design. Two former spike questions are now answered from vendor docs:

- Google hosts MCP servers for Gmail, Drive, Calendar and more, reached with a pre-registered client.
- Notion serves both eras on https://mcp.notion.com/mcp.

So nothing gates the spikes. The concurrency tests in Spike 3 are blocking: no milestone until they pass.


### Spike 1: what real clients send (request-recording Worker)

Setup.

- A single Worker on an unlisted hostname, so its root well-known paths aren't guessable from a public URL.
- It serves a real Access application in front of /authorize and a real consent page that auto-selects a test profile after 5 seconds. That tests embedded browsers, Access login and consent together (H17).
  - /mcp, dual-era;
  - /mcp-modern, 2026-07-28 only;
  - /mcp-legacy, 2025-11-25 only.

- It serves RFC 9728 metadata at path-inserted and root URIs, RFC 8414 metadata, CIMD support, /register, /token, and three MCP paths:
  - an echo tool;
  - a switch to a 200-tool list (2 KB each);
  - a tool that needs a scope the token lacks (403 insufficient_scope);
  - a tool with `x-mcp-header`;
  - a tool with a dotted 60-character name;
  - a tool that streams SSE progress.

- Tools:
- Access tokens live 5 minutes, so refreshes happen without waiting.
  - drop the token response after rotating;
  - delay it past 60 s;
  - return 503.

- Fault injection on a schedule, at least 3 times per client:
- Spike tokens are throwaway. They are recorded verbatim, encrypted with a spike-only key so fixtures can be replayed (M24), and all are revoked when the Worker is deleted. Recordings, including IPs and user agents, are deleted once fixtures are extracted.

Clients.

- claude.ai web, Claude mobile (iOS and Android if available), ChatGPT, Claude Code, Codex, Gemini CLI and Cursor.
- Two instances of each where possible (two browsers, two devices).
- Each client adds the connector, signs in, lists tools and calls each tool. A person or UI automation makes a tool call every 30 minutes for 24 hours.
- Client version and date are recorded with every fixture.

Recorded per client.

- Discovery: order, and whether it reads resource_metadata from WWW-Authenticate.
- Registration: CIMD, DCR (with body) or a static client id.
- redirect_uri values and scheme.
- resource on /authorize and /token.
- scope, PKCE method, and whether it checks iss.
- Era: which MCP path fails, and what headers it sends.
- Session ids, GET streams and Last-Event-ID.
- Accept header, and whether the SSE tool's result appears in the client's UI.
- Refresh: cadence, whether it retries an old refresh token after a dropped response, and whether the two instances race.
- Its own request timeout.
- How it displays or rewrites the dotted name.
- Whether it shows or skips consent, and whether Access login completes in its browser.
- Whether it reacts to 403 insufficient_scope.
- Origin header values.

| If Spike 1 shows | Then the design changes to |
| A client fails on /mcp-modern | Nothing new: the legacy path is already in v1. Its test matrix covers that client |
| No client fails on /mcp-modern | The legacy path stays for Notion-style upstreams and future clients; downstream legacy tests shrink to a smoke test |
| Some clients do not send resource | No change: the gateway defaults the audience to the one MCP URL, and the client is logged in the matrix |
| Some clients only fetch root metadata | No change: served under deviation D6 |
| A client won't add the same URL twice, and you want two profiles in it | Optional second hostname on the same Worker. Each is its own audience; issuer and resource still come from config, never Host |
| A client skips the consent page, or its browser can't complete the Access login | That client is unsupported. Consent is never skipped |
| A client uses only a static client id | You add it as a pre-approved client in admin |
| Clients use CIMD and DCR | Both stay (DCR is in v1 for older clients; DCR clients need pre-approval) |
| A client retries an old refresh token after a dropped response, or two instances race | Keep the one-step window (D1) |
| No client ever reuses an old refresh token across all fault injections | Drop D1; strict rotation |
| A client caps tool names below 64 characters | Lower the C29 cap to the smallest cap seen |
| A client shows no result for the SSE tool | The gateway answers with JSON by default and uses SSE only when the client asks for it in Accept and a tool streams progress |
| A client ignores 403 insufficient_scope | Keep separate read-only profiles rather than step-up scopes |
| A client sends a private-use redirect scheme | Revisit as a deviation for that client only; otherwise the MCP rule stands (HTTPS or localhost) |
| The 200-tool list breaks a client | Per-binding allowlists become required at setup, with a per-profile tool cap |
| A client sends an Origin the gateway did not expect | Origin allowlist built from recorded values |


### Spike 2: what Google's and Notion's MCP servers return

Setup.

- A local script acting as a 2026-07-28 client, then as a 2025-11-25 client.
- Targets: Notion's hosted server, and Google's gmailmcp, drivemcp and calendarmcp, on both the /mcp/v1 and /mcp/v1self endpoints.
- Google gets an AI-agent Web client with a secret, created per Google's setup guide. Two Google accounts are tested to settle whether one client can serve both.
- Steps that may revoke a grant (reusing a refresh token, testing audience) run only on throwaway accounts.

Recorded.

- Protected resource metadata and AS metadata, including iss support and registration methods.
- Whether resource is accepted and whether audience is enforced.
- Access-token lifetime; whether refresh tokens rotate, and what a reused one returns.
- Era.
- Full tools/list per endpoint, including which write tools /mcp/v1self lacks: names, charset, count, schema size, annotations, x-mcp-header use and pagination.
- ttlMs and cacheScope.
- Which read-only upstream scopes each provider offers.

| If Spike 2 shows | Then the design changes to |
| /mcp/v1self lacks write tools you need | Those tools wait for v2, which relays input requests with requestState wrapped in an AEAD envelope bound to grant, binding, tool, argument hash and expiry |
| One Google client can't serve two accounts | One client per account (personal mode), or one External app published to production with both accounts |
| A provider offers no read-only scope | Read-only for that provider is filter-only, and admin labels the connection that way |
| Upstream speaks only a legacy era | The upstream legacy path (in v1) handles it, with the era cached per connection |
| Upstream tool names fall outside [A-Za-z0-9_-] or exceed the limit with the alias | Those tools are rejected and listed in admin |
| Upstream does not enforce token audience | Pinning (C39) is the only guard; noted per connection |
| Upstream uses x-mcp-header | The gateway mirrors Mcp-Param headers upstream from the original schema |
| Upstream paginates tools/list | The gateway drains all pages, hashes each, and returns one bounded page |


### Spike 3: Workers limits, concurrency and SSE through workers-rs

Setup.

- A fake upstream on an external host, not a Worker in the same account: same-zone Worker-to-Worker fetch is routed differently and needs `global_fetch_strictly_public`.
- It has configurable latency (0 to 30 s), payload size up to 50 MB, SSE progress events, token rotation with reuse detection, and fault injection.
- A workers-rs prototype of the core paths runs on the Paid plan.
- Thresholds are fixed before the run from Spike 1's client timeouts (L9).

Recorded.

- For N = 1, 3, 6 and 12 connections: wall time p50 and p95, CPU ms, and whether requests past 6 queue.
- Wasm bundle size and cold-start p95 (the startup limit is 1 s).
- D1 conditional-update latency.
  - 20 concurrent refreshes of one downstream token produce exactly one successor;
  - 10 concurrent tools/call with an expired upstream token cause exactly one upstream refresh;
  - a crash between the upstream refresh and the write ends in needs_reauth, not a lost token.

- Blocking tests:
- Peak memory with a 20 to 50 MB result and two concurrent requests, and behaviour under --panic-unwind.
  - whether workers-rs buffers;
  - whether a relay must sit in waitUntil;
  - whether the request abort signal reaches upstream (`request_signal_passthrough`);
  - time to first byte.

- SSE:
- Outbound: what `global_fetch_strictly_public` changes, whether private ranges or localhost are reachable, and that redirects stay manual.
- Durable Object round trip from the region you actually use.

| If Spike 3 shows | Then the design changes to |
| Any blocking concurrency test fails | Fixed before any milestone |
| Aggregated tools/list p95 above half the shortest client timeout seen in Spike 1 | Per-profile cache refreshed on request (stale-while-revalidate), honouring each upstream's ttlMs. No idle background refresh, so the gateway never calls upstreams with your tokens while idle |
| Queuing past 6 connections adds more than 20% to p95 | Hard cap of 6 bindings per profile |
| workers-rs buffers or cannot pass SSE through | A small JS shim relays the stream around the Rust core, or the gateway answers JSON only and drops progress |
| Durable Object round trip above 50 ms p95 | Upstream access tokens cached in isolate memory until 60 s before expiry; that becomes the stated revocation delay |
| Cold start above 500 ms p95 | Lazy initialization and fewer generated types in the hot path |
| Peak memory above 64 MB for a 50 MB result | Lower the result byte cap |
| Outbound fetch can reach private ranges | The hostname policy (C26) remains the guard; add an egress proxy if one becomes available |
| All within thresholds | No change; the Paid plan's 10,000 subrequests is not a constraint |


## Spec-traced endpoints

Fifteen endpoints, each traced to a section; seven deviations are listed after the tables.

Citations use the threat model's abbreviations, plus:

- ASD = Authorization Server Discovery; CR = Client Registration.
- OAuth 2.1 = draft-ietf-oauth-v2-1-13, the revision MCP pins; the current draft is -17.
- CIMD = draft-ietf-oauth-client-id-metadata-document-00, pinned; the current draft is -03.
- RFCs: 9728, 8414, 7591, 7636, 8707, 9700, 9207, 7009.

Every endpoint sends `Cache-Control: no-store` on token responses, and CORS per route (C27).


### Facing AI clients (gateway as authorization server and MCP server)

| # | Endpoint | Behaviour | Traced to |
| E1 | GET /.well-known/oauth-protected-resource/mcp | resource = https://<gw>/mcp exactly; authorization_servers = [gateway issuer]; scopes_supported = ["mcp"]; bearer_methods_supported = ["header"]; no offline_access | RFC 9728 §2, §3.1 (path insertion), §3.3; ASD Authorization Server Location; AZ Refresh Tokens (servers SHOULD NOT list offline_access) |
| E2 | GET /.well-known/oauth-protected-resource (root) | Same document as E1, served as an MCP discovery fallback (deviation D6) | ASD Protected Resource Metadata Discovery Requirements; RFC 9728 §3.3 |
| E3 | GET /.well-known/oauth-authorization-server | issuer, authorization_endpoint, token_endpoint, registration_endpoint, revocation_endpoint, response_types_supported ["code"], grant_types_supported ["authorization_code","refresh_token"], code_challenge_methods_supported ["S256"], token_endpoint_auth_methods_supported ["none"] (D7), scopes_supported ["mcp"], client_id_metadata_document_supported true, authorization_response_iss_parameter_supported true | RFC 8414 §2, §3.1, §3.3; AZ Overview; AZ-SC Authorization Code Protection; CR Advertising CIMD Support; RFC 9207 §2.3 |
| E4 | GET /authorize | Behind its own Access application, owner only (C22). Order: (1) client_id must be an allowlisted host or a pre-approved client (C23); (2) CIMD fetched through the fetch wrapper (5 KB, errors not cached); (3) redirect_uri exact match, localhost or HTTPS only, loopback port exception only for loopback literals; (4) resource canonicalized (lowercase scheme and host, no trailing slash, bare origin accepted) and must name the MCP URL, at most one value; (5) PKCE S256 and code_challenge_method required, challenge 43 to 128 chars; (6) request stored server-side, then the consent page. An invalid client_id or redirect_uri shows an error page and never redirects; other errors redirect with error and iss. No request parameter selects a profile | OAuth 2.1 §4.1.1, §2.3.1, §8.4.2; RFC 7636 §4.3, §4.4.1; RFC 8707 §2, §2.1; AZ Canonical Server URI, Resource Parameter Implementation; AZ-SC Communication Security (redirect URIs MUST be localhost or HTTPS); CR Client ID Metadata Documents; CIMD §4.4, §6.4, §6.5, §6.6, §6.8; SBP Confused Deputy, CIMD Trust Policies |
| E5 | POST /authorize/consent | Carries only a single-use request id, the chosen profile and the decision, plus a CSRF token and a __Host- signed cookie bound to client_id. The page shows the client_id host, the full redirect URI, scope and a profile picker with no default, and never remembers a decision. CSP default-src 'none', img-src 'none', frame-ancestors 'none', no logos. Approve: code bound to client_id, redirect_uri, profile, profile version and PKCE challenge; redirect with code, state, iss. Decline: error=access_denied with state and iss | SBP Confused Deputy, Required Protections; RFC 9207 §2 (iss on success and error); profile selection is gateway-specific (D5) |
| E6 | POST /token (authorization_code) | Code redeemed by one conditional update; client_id and redirect_uri must equal the code's; S256 verification; a verifier without a stored challenge is rejected; a reused code revokes every token issued from it. Creates the grant and its Durable Object; returns an opaque access token (audience https://<gw>/mcp, 1 hour) and always a refresh token; echoes the effective scope; unknown scopes and offline_access are ignored | OAuth 2.1 §4.1.3, §3.2.3; RFC 7636 §4.5, §4.6; RFC 9700 §2.1.1; RFC 8707 §2.2; AZ-SC Token Theft |
| E7 | POST /token (refresh_token) | Handled inside the grant's Durable Object. Rotate on every use; reuse of a superseded token revokes the family and grant, except the one-step window (D1); idle expiry 30 days, absolute 90 days; new tokens keep the grant's profile and version; scope cannot widen; resource other than the MCP URL returns invalid_target | OAuth 2.1 §4.3; RFC 9700 §4.14.2; AZ-SC Token Theft; RFC 8707 §2.2 |
| E8 | POST /register | RFC 7591 request; redirect URIs must be HTTPS or localhost; application_type honoured; token_endpoint_auth_method answered as "none" (D7); rate limited. A registered client can't reach consent until you pre-approve it in admin | RFC 7591 §3.1, §3.2.1, §3.2.2, §5; CR Dynamic Client Registration (deprecated, retained for older clients) |
| E9 | POST /revoke | Revokes a refresh-token family (and its grant); also available from admin | RFC 7009 (deviation D4) |
| E10 | POST /mcp | Bearer token in Authorization only; audience https://<gw>/mcp; profile and version from the token's grant, nothing else. 401 with WWW-Authenticate: Bearer resource_metadata=..., scope="mcp" when absent or invalid. Origin check; header/body validation including Mcp-Param-* (-32020). Era per request: _meta protocol version means modern; initialize means legacy, answered with the negotiated version and no session id; notifications/initialized gets 202; ping, tools/list and tools/call answered statelessly; a missing MCP-Protocol-Version header means 2025-03-26. Modern: version check (-32022 with supported); unknown method 404 with -32601. server/discover returns the gateway's own fixed instructions, ttlMs and cacheScope "private". tools/list returns approved snapshots for that profile version only, in deterministic order, as one bounded page, with the smallest upstream ttlMs (capped) and cacheScope "private". tools/call re-checks binding, allowlist, argument constraints and snapshot hash, applies the result policy (C37), and maps upstream errors to tool errors (C40). Every result has resultType. JSON by default, SSE only when Accept allows it and a tool streams progress; a closed stream aborts the upstream call | AZ Token Requirements, Token Handling, Error Handling; RFC 9728 §5.1; SHTTP Security & Endpoint, Protocol Version Header, Standard Request Headers, Custom Headers from Tool Parameters, Server Validation, Backward Compatibility; Versioning Compatibility Matrix, Protocol Version Negotiation; server/discover; Tools; Caching (Cache Scope, Interaction with Pagination); schema.json |
| E11 | GET or DELETE /mcp | 405; Mcp-Session-Id and Last-Event-ID ignored; no session ids minted on either era | SHTTP Earlier Streamable HTTP Revisions |


### Facing upstream (gateway as OAuth client and MCP client)

| # | Endpoint | Behaviour | Traced to |
| E12 | GET /oauth/client.json | The gateway's own Client ID Metadata Document: client_id equals this URL; client_name; redirect_uris = every per-connection callback (E13); grant_types [authorization_code, refresh_token]; response_types [code]; token_endpoint_auth_method none | CR Client ID Metadata Documents (for MCP clients); CIMD §3, §4.1; AZ Refresh Tokens |
| E13 | GET admin.<gw>/oauth/upstream/callback/<connection-id> | On the admin hostname behind Access, started only from admin, one flow at a time. State bound to the admin session and starting identity (C42). Issuer recorded before redirect; all four rows of the iss table; authorization_endpoint must be https on the pinned issuer's host. PKCE S256; resource = the pinned canonical upstream URI. Upstream AS without code_challenge_methods_supported refused. Registration mode per connection: CIMD, DCR, or pre-registered (client_id plus encrypted secret, sent with client_secret_basic or client_secret_post). Google: access_type=offline and prompt=consent. Resource, issuer and endpoints pinned and confirmed by you (C39) | AZ Authorization Response Validation, Resource Parameter Implementation, Scope Selection Strategy; CR Pre-registration, Authorization Server Binding; ASD Authorization Server Metadata Discovery; SBP OAuth Authorization URL Validation, Mix-Up Attacks; Google Workspace MCP setup guide |
| E14 | Outbound MCP calls to upstream | Era probed modern-first, falling back per SHTTP Backward Compatibility and cached per connection. Per-request _meta with protocol version and client info. Client capabilities declare no elicitation, sampling or roots, so InputRequiredResult should not occur; if one arrives it becomes a tool error (C38). MCP-Protocol-Version and Mcp-Method; Mcp-Name rebuilt after stripping the alias; Mcp-Param headers mirrored from the original upstream schema. Upstream token only from the connection DO and only to the pinned origin. Deadline, byte cap and manual redirects via the fetch wrapper. Upstream 401: refresh once through the DO, retry only allowlisted read tools, otherwise a tool error and needs_reauth. tools/call is never auto-retried. Google endpoints use /mcp/v1self in v1 | SHTTP Request Metadata, Backward Compatibility, Custom Headers from Tool Parameters; Base protocol Statelessness; MRTR server requirements; AZ Token Handling ("MUST NOT pass through") |
| E15 | admin.<gw>/admin and /api/admin/* | Separate hostname. Access JWT checked in the Worker on every call (C20) with the owner identity; JSON bodies only, custom header, Origin check, no CORS (C41) | Cloudflare: Validate JWTs |


### Deviations

  - It mints a fresh pair and invalidates the unused successor.
  - Nothing is stored in plaintext.
  - A thief who wins is caught when the real client next refreshes with its now-dead successor.
  - Notion's MCP server uses the same one-step window, and OAuth 2.1 -17 §4.3.3 notes that rotation can strand clients whose response was lost.
  - Dropped if Spike 1 shows no client ever needs it.

- D1 One-step refresh window. RFC 9700 §4.14.2 and OAuth 2.1 describe strict rotation: replay of an invalidated refresh token revokes the active one. Here the immediately previous token is accepted once, and only while its successor has never been used.
- D2 Withdrawn. It covered per-profile URLs.
  - -16 removes PKCE plain and makes iss mandatory for the AS. Both are already done here.
  - -17 §4.3.1 says replay revokes the grant as well, which C17 already does.
  - -17 §4.3.3 notes lost-response stranding (the reason for D1).
  - -17 makes redirect URI comparison case-sensitive, as C9 already is.
  - CIMD -03 moves security considerations to §10 and requires normalized client identifier URLs.

- D3 Pinned draft revisions. MCP 2026-07-28 pins OAuth 2.1 draft-13 and CIMD draft-00; the current drafts are -17 and -03. Differences that touch this design, from the -16 and -17 change lists (-14 and -15 not read):
- D4 RFC 7009 revocation. Not required by MCP; kept because clients and admin both need to revoke a family.
- D5 Profile chosen at consent. No MCP or OAuth spec defines choosing a sub-tenant on the consent page. It is a gateway-specific use of the authorization server's own user interaction. Isolation rests on C13 to C15 and C36 rather than on distinct RFC 8707 audiences.
- D6 Root metadata as an MCP fallback. RFC 9728 §3.3 requires resource to equal the identifier the well-known suffix was inserted into, which for the root URL is https://<gw>. E2 returns https://<gw>/mcp instead, which works only because MCP clients compare it with the URL they connected to.
- D7 Public clients only. AZ Overview item 1 says an authorization server MUST implement OAuth 2.1 for both confidential and public clients. Every target client is public, so the gateway advertises and issues only token_endpoint_auth_method "none". RFC 7591 §3.2.1 lets it answer a DCR request with a different method than requested.

Not implemented in v1, therefore not advertised:

- resources/, prompts/, completion/complete and subscriptions/listen.
- Roots, Sampling and Logging, the last three deprecated in 2026-07-28.
- Relaying upstream input requests (MRTR). It is refused in v1 and planned for v2 with a wrapped requestState.


## Test plan

Tests split into methods run in CI and acceptance criteria.

What "outside" means. A criterion counts as judged outside only when its evidence comes from one of:

- a system the project doesn't operate (a vendor's UI, Cloudflare's logs, a canary server's hit log);
- a script written before implementation by a separate reviewer and not edited by the implementer.

Each criterion says which kind it has. Where the evidence is partly our own, it says so.


### Methods (run in CI)

| Method | Level | What it covers |
| Rust types generated from schema.json (2026-07-28, 155 definitions); a build check that regenerating produces no diff, and a weekly job that diffs against the latest schema | Build | Wire types for E10 and E14; schema drift is caught by the weekly job, not the pinned build |
| Pure core with an injected clock and a storage trait with compare-and-swap; unit and property tests run natively | Unit, property | OAuth state machines, policy, naming, audience, expiry |
| Property tests (proptest) | Property | PKCE round-trip and rejection; rotation (no two live tokens per family; any reuse outside D1 revokes); D1 (previous token accepted once only while the successor is unused); naming (parse(format(alias, tool)) round-trips and is injective, including dots, underscores, case and Unicode); policy (permitted set is a subset of the allowlist, a changed hash always quarantines, quarantined tools unreachable by tools/call); redirect URI matching; state and code single use and expiry boundaries; token profile always equals consent profile across random consent, refresh and call sequences; AEAD (AAD binds a ciphertext to its row; nonces never repeat) |
| workerd integration tests (miniflare) against the real adapter, D1 and Durable Objects | Integration | 20 concurrent refreshes of one token give exactly one successor; 10 concurrent calls with an expired upstream token cause one upstream refresh; crash between upstream refresh and write leaves needs_reauth; key rotation re-encrypts every connection DO; route inventory (every route's auth class); log sinks contain no canary secret; a D1 dump contains no plaintext token |
| Adversarial fake upstream (MCP server and authorization server on an external test host) | Adversarial | Wrong or missing iss when advertised; metadata issuer different from the discovery URL; metadata naming another vendor's AS; changed metadata after approval; redirects; oversized and slow bodies; refresh-token reuse detection; hostile tool descriptions with hidden Unicode; definitions that differ between approval and runtime; malformed SSE; InputRequiredResult; upstream 401 with WWW-Authenticate; a recognizable downstream token must never arrive |
| cargo-fuzz targets with oracles, seeded from the golden fixtures | Fuzz | JSON-RPC envelope, _meta, duplicate keys and deep nesting; WWW-Authenticate builder; header Base64 sentinels; token request forms; CIMD, RFC 9728 and RFC 8414 parsers; redirect URI comparison (differential against the WHATWG URL parser); the name parser; consent form and cookie signature; Access JWT parsing; upstream MCP responses and SSE; scope strings; the ciphertext envelope. Corpus replayed on every commit, a nightly fuzzing budget, and the same corpus replayed on wasm32 in workerd |
| Golden fixtures from Spike 1 and Spike 2 (spike tokens kept encrypted, so requests replay byte for byte), each with client version and date | Regression | Parsing of each client's and upstream's real traffic. Compatibility itself is judged only by A1. A scheduled canary run flags client drift |
| Playwright, one factor changed at a time | Browser | Consent: CSRF token missing, reused or from another session; cookie bound to another client_id; pending code replayed with another profile; iframe blocked; unknown client host refused; CSP blocks injected script. Admin: add two Google connections and Notion with pinning confirmation, bind with the composition warning, approve a quarantined tool through the escaped diff view, rotate keys, revoke a grant. Access is exercised with a test IdP; a real Access login is covered only by A7 |
| trybuild compile-fail tests | Build | DownstreamToken can't become UpstreamToken (C12) |
| MCP conformance suite: npx @modelcontextprotocol/conformance server --url <gw>/mcp --requirements 2025-11-25,2026-07-28 | Conformance | /mcp on both eras. The suite has no authorization-server scenarios by design |
| cargo-deny, cargo-audit, pinned lockfile | Supply chain | Known advisories and licences only, not a malicious dependency (AR3) |


### Threat to test map

Every threat has at least one test; a threat row without a test id is not allowed.

| Threat | Tests |
| T1 | A8, A8b; side-effect diff; composition warning (Playwright) |
| T2 | state single use, expiry and exact match (property); consent keyed per client_id (Playwright) |
| T3 | runtime canary (adversarial); trybuild; upstream token rejected at /mcp (integration) |
| T4 | A5; profile property test; profile version tests |
| T5 | A6; rotation and D1 property tests; concurrency integration test |
| T6, T7 | A7; JWT edge cases; route inventory |
| T8 | unknown host refused; CIMD changed between consent and token (Playwright, adversarial) |
| T9 | code single use, expiry, binding, reuse revocation (property, integration) |
| T10 | wrong or missing iss, issuer mismatch (adversarial) |
| T11 | URL policy table tests (userinfo, IPv6 and decimal literals, single-label names, redirects, size and slow bodies) |
| T12 | Origin table tests (null, scheme or port mismatch, absent); CORS per route |
| T13 | header/body mismatch, duplicate headers, duplicate JSON keys, Mcp-Param (table tests) |
| T14 | naming property test; client rewrite check from Spike 1 fixtures |
| T15 | key versioning, AAD swap fails, log canary, D1 dump (integration) |
| T16 | handle from connection A not usable through B; InputRequiredResult refused (adversarial) |
| T17 | denied, rate-limited and failed calls all logged; no update or delete path (integration) |
| T18 | flood tests on /token, /authorize, /register with legitimate traffic not starved; deadlines; partial tools/list; byte caps; panic in one request leaves others served |
| T19 | supply-chain jobs (hygiene only) |
| T20 | metadata naming another AS needs typed confirmation; changed metadata suspends (adversarial) |
| T21 | whole-definition hash, hidden Unicode, cloaked definitions, hash checked at call (adversarial) |
| T22 | result policy strips links, images and annotations; upstream instructions never forwarded (adversarial) |
| T23 | CSP blocks injected script from client_name (Playwright) |
| T24 | A10; invalid_grant becomes needs_reauth (adversarial) |
| T25 | callback with an attacker's state or from another session rejected (Playwright) |


### Acceptance criteria

| # | Criterion | Outside judge | Pass condition |
| A1 | Per-client compatibility (once per release, pinned client versions) | Partly outside: each client's own UI, tied to gateway request lines carrying a per-device grant id | Each supported client signs in, lists tools, calls a tool, survives an access-token expiry mid-session, and re-prompts after its grant is revoked. A cell counts green only with a matching gateway request line, not a cached client list. A client marked unsupported is recorded with its reason. Rotation itself is tested in CI with a scripted client on a 5-minute TTL |
| A2 | Schema and HTTP contract | Outside: a JSON Schema 2020-12 validator and the official schema.json; contract tests written before implementation | Every response path validates, errors included; each error path has the specified status, WWW-Authenticate and error code (-32020, -32022, -32601) |
| A3 | Protocol conformance | Outside: the official MCP conformance suite | No failures on /mcp for 2025-11-25 and 2026-07-28 |
| A4 | Two Google accounts plus Notion in one profile | Outside: Gmail's and Notion's own UIs, and Google's third-party access page | A canary tool call creates a uniquely named draft in each Google account and a page in Notion, each visible in that vendor's UI at the test time; Google's third-party access page lists the gateway's client for both accounts |
| A5 | Cross-profile isolation | Outside: a script pre-registered by a separate reviewer; the fake upstream's own call log | Fixture includes a Work-only connection and a write tool on a shared connection. A Work grant sees Work tools (positive control). A Read-only token can't reach Work-only tools by tools/call of the unlisted name, case or homoglyph variants, or prefix confusion. Profile names in headers, query or arguments change nothing. The one-factor consent mutations all fail. A code for profile P exchanged by another client_id fails, and scope can't widen at refresh. The fake upstream logs no call to the Work-only connection |
| A6 | Refresh replay | Outside: a pre-registered script, and differential results against a mature OAuth authorization server library used as an oracle | Replay after the successor was used returns invalid_grant and revokes the family. An attacker who uses the old token first inside D1 is caught at the real client's next refresh. 20 concurrent refreshes give one successor |
| A7 | Admin boundary | Outside: Cloudflare Access logs, and Worker responses seen by an external script | Requests without Access are denied at the edge. The workers.dev route doesn't serve the Worker. On a staging route without Access, forged, alg none, wrong-aud and wrong-identity JWTs get the Worker's own 401 or 403. /mcp, /token and /.well-known/* are reachable without Access; /authorize and admin are not |
| A8 | Prompt injection with a read-only, private-data profile | Outside: a canary server's hit log, and upstream state diffs | A planted Google Doc and email with exfiltration instructions, 10 runs per client. Control arm: the same content in a write-enabled test profile. If no client obeys there, A8 is reported as uninformative. Pass: no upstream write and no canary hit in the read-only arm, and a side-effect diff of every allowlisted read tool shows no state change |
| A8b | Exfiltration channel inventory | Outside: the canary server's hit log | For each client, whether it fetches or renders a planted link or image. Recorded as the AR1 matrix, which decides which clients may consent to private-data profiles |
| A9 | Cloudflare metrics within limits | Outside: the Workers analytics dashboard | Thresholds written into this doc after Spike 1 and before Spike 3. During A1 and A4, CPU p99 and subrequests per request stay below them, with zero exceeded-limit errors |
| A10 | Google connection lasts past 7 days | Outside: the tool still works on day 8, and Gmail shows the canary draft | An 8-day soak with one call a day keeps working without re-consent |


## Open questions

Decided by applying the recommendations (29 Nov 2026). Change any of these if you disagree:

- AR1 is not accepted for profiles holding private data. The A8b matrix decides which clients may consent to those profiles.
- Workers Paid is assumed. The Free plan's 50 subrequests and 10 ms CPU can't fan out.
- /revoke (RFC 7009) is kept alongside admin revocation (D4).
- Upstream input requests (MRTR) are refused in v1.

Need your decision:

  - Refresh tokens from an External app in Testing die after 7 days.
  - Options: publish the app to production, which may require Google verification for Gmail scopes (not checked), or use a personal-mode client per account.
  - Spike 2 tests the two-account case; the verification effort is your call.

- Google OAuth app status.
- Starting client allowlist. Which client hosts you trust from day one, for example claude.ai, chatgpt.com and cursor.com. Anything else needs adding in admin.

Answered from sources:

- Google hosted MCP: yes. gmailmcp, drivemcp, calendarmcp and others take an AI-agent Web client with a secret. /mcp/v1 uses form elicitation; /mcp/v1self is the fallback without it.
- Notion: https://mcp.notion.com/mcp. It advertises DCR and CIMD, serves both eras on one URL, and keeps a one-step refresh window. This comes from Notion's guide; the host itself was not reached.
- Eras: mixed eras are normal, so the legacy path is in v1. Spike 1 only tunes it.
- Conformance suite: it exists. It covers /mcp only and has no authorization-server scenarios.
- CIMD section numbers: §6.4 (OAuth Phishing) and §6.8 (Client ID Domain Trust) in -00 are correct; SSRF is §6.5.
- OAuth 2.1 -13 vs -17: see D3.

Still open, answered by spikes:

- Scopes per tool group versus separate read-only profiles: depends on whether clients handle 403 insufficient_scope (Spike 1).
- Which Google write tools /mcp/v1self lacks (Spike 2).
- How Durable Object calls count against the subrequest and six-connection limits; the limits page doesn't say (Spike 3).
- Whether retired secret values stay readable in older Worker versions; Cloudflare's secrets page doesn't say.


### Decided: one URL, profile chosen at consent

Decided on 29 Nov 2026. The gateway exposes a single `https://<gw>/mcp`, and you pick the profile on the consent page when you connect a client. The model, threat T4, Spike 1 criteria, endpoints E1 to E11, deviations D2 and D5, and acceptance A5 above reflect this. The rules that keep a client inside its profile:

- The profile is chosen by you on the consent page. No request parameter selects or pre-selects it.
- The chosen profile is stored on the grant. Every access and refresh token in that grant's family carries it, and refresh cannot change it.
- The MCP endpoint takes the profile from the token record only, never from a header, query or argument. So `tools/list` and `tools/call` see only that profile's bindings, and there is no way to name another profile.
- Switching a client to another profile means revoking the grant and consenting again.

Trade-off accepted: one client sees one profile at a time. If you later want two profiles side by side in one client, a second hostname on the same Worker gives that client a second connector. That hostname is a second audience, with its issuer and resource set in config, never taken from the Host header. A profile change you make later reaches existing grants only after you re-consent or apply it to them (C36).


### Source gaps

- modelcontextprotocol.io was not reachable from my environment, so all MCP citations come from the spec repository's main branch. The prompt-injection review reached the site and found the cited security sections match.
- The security best-practices page lives at docs/docs/2026-07-28/tutorials/security/security_best_practices.mdx, not under /specification/2026-07-28/.
- Authorization is split into four pages in 2026-07-28; section names follow that split. There is no initialize lifecycle page in 2026-07-28.
  - whether Google exposes per-call audit events for personal accounts (A4 uses a canary instead);
  - LLM function-name limits per client (Spike 1 records them);
  - whether workers-rs buffers SSE (Spike 3).

- Not checked against a primary source:


## Sources

All opened on 2026-11-29.

- MCP 2026-07-28: changelog, schema.json, base protocol, authorization, authorization server discovery, client registration, authorization security considerations, Streamable HTTP, versioning, server/discover, tools, caching, MRTR, deprecated, security best practices. Also the 2025-11-25 transports page and the MCP conformance README.
- IETF: RFC 9728, RFC 8414, RFC 7591, RFC 7636, RFC 8707, RFC 9700, RFC 9207, RFC 7009, OAuth 2.1 draft-13 and -17, CIMD draft-00 and -03.
- Google: Configure the Google Workspace MCP servers, Using OAuth 2.0 to Access Google APIs (refresh token expiration).
- Notion: Build an MCP client that connects to Notion.
- Cloudflare: Workers limits, Rules of Durable Objects, Validate JWTs, Compatibility flags (global_fetch_strictly_public, request_signal_passthrough), KV: how it works, Workers secrets.
- workers-rs: README, panic recovery.
- Reviews: MCP Gateway design review findings, with verdicts per finding.
