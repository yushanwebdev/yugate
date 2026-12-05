# Research 001: one gateway endpoint (raw material for deepen step 2)

Gathered 2026-12-06 for `docs/work/001-one-gateway-endpoint.md`. Facts with sources; short quotes where
wording matters. **unverified** = not confirmed from a fetched source. No design decisions here.

Spec base: `https://modelcontextprotocol.io/specification/2026-07-28` (abbreviated `spec/` below).

---

## 1. MCP spec 2026-07-28

### 1a. Transport and versioning
- **No protocol sessions.** "Remove protocol-level sessions and the `Mcp-Session-Id` header from the
  Streamable HTTP transport." (`spec/changelog`, Major 1)
- **No `initialize` handshake.** "Every request now carries its protocol version and client capabilities in
  `_meta`." Version mismatch returns `UnsupportedProtocolVersionError`, code `-32022`, with `data.supported`.
  (`spec/changelog` Major 2; `spec/basic/versioning`)
- **`server/discover` is mandatory:** "servers MUST implement this RPC." (`spec/changelog` Major 3)
- **Legacy** = "`2025-11-25` and earlier" (establish a session with `initialize`). **Dual-era** = supports both.
  (`spec/basic/versioning`). The 2025-11-25 `initialize` details were not fetched.
- **Streamable HTTP:** each message is an HTTP POST to one endpoint; replies are JSON or a request-scoped SSE
  stream. GET stream endpoint removed. Clients send `Accept: application/json, text/event-stream` and request
  metadata headers. Notifications get `202`. (`spec/basic/transports/streamable-http`)
- **Origin check:** "Servers MUST validate the `Origin` header on all incoming connections"; invalid Origin gets
  `403`. Locally, bind 127.0.0.1. (same page)
- **SSE resumability removed.** "clients MUST re-issue it as a new request with a new request ID." (changelog Major 9)
- **Subscriptions:** `subscriptions/listen` replaces the GET stream and `resources/subscribe` (changelog Major 4).
- **Removed:** `ping`, `logging/setLevel`, `notifications/roots/list_changed` (changelog Major 5).
- **Deprecated:** Roots, Sampling, Logging; HTTP+SSE; DCR (changelog "Deprecated"). Registry at `spec/deprecated`
  (not fetched).

### 1b. Authorization (`spec/basic/authorization`, `.../client-registration`, `.../authorization-server-discovery`)
- **PRM required.** "MCP servers MUST implement OAuth 2.0 Protected Resource Metadata (RFC9728)." Clients MUST
  use it for AS discovery.
- **Registration.** "Authorization servers and MCP clients SHOULD support OAuth Client ID Metadata Documents."
  DCR is "deprecated... It remains available for backwards compatibility." (changelog Deprecated 4)
- **Client priority:** 1 pre-registered; 2 CIMD if AS metadata has `client_id_metadata_document_supported: true`;
  3 DCR if `registration_endpoint`; 4 prompt the user. (`client-registration`)
- **CIMD rules:** document MUST include `client_id`, `client_name`, `redirect_uris`; "`client_id` ... MUST match the
  document URL exactly." Clients MAY use `private_key_jwt`. (`client-registration`)
- **DCR** clients MUST set `application_type` (changelog Minor 8).
- **Issuer binding:** clients "MUST key persisted credentials by the issuer identifier... MUST re-register when
  the authorization server changes." (changelog Minor 9)
- **RFC 9207 `iss`:** "Authorization servers SHOULD include the `iss` parameter"; clients "MUST validate a present
  `iss` against the recorded issuer before redeeming." Authorization page: a future revision is "expected to upgrade"
  this to MUST.
  - **unverified:** the AS metadata flag `authorization_response_iss_parameter_supported` (named in the work file;
    not in fetched text).
- **RFC 8707:** "MCP clients MUST implement Resource Indicators"; send the canonical server URI as `resource`.
- **Audience:** "MCP servers MUST validate that access tokens were issued specifically for them." Invalid or
  expired tokens get `401`. "MCP servers MUST NOT accept or transit any other tokens." (`spec/basic/authorization`)
- **Refresh:** clients "MUST NOT assume refresh tokens will be issued." Rotation is not a spec MUST in fetched text.
- **PKCE S256:** **unverified in spec text.** No "S256" or "code_challenge" in the fetched pages. The flow diagram
  says clients "Generate PKCE parameters". Cloudflare's library requires S256 "as MCP requires" (see 3c).
- **Step-up:** servers SHOULD send `scope` in `WWW-Authenticate`; MUST account for scope hierarchies.

### 1c. URL-mode elicitation and MRTR
- **MRTR:** "Servers return an `InputRequiredResult` (`resultType: "input_required"`) whose `inputRequests` field
  carries the requests... Clients respond with `inputResponses` on a retry of the original request." (changelog Major 7)
- Every result carries `resultType` (`"complete"` or `"input_required"`). Missing means `"complete"` for earlier servers.
  (changelog Major 8)
- **URL-mode:** `notifications/elicitation/complete` and `elicitationId` removed. "the client learns the outcome... by
  retrying the original request." Servers encode their own id in `requestState`. (changelog Minor 11)
- **unverified:** MRTR and URL-mode page (`spec/basic/patterns/mrtr`) not fetched; field names are from the changelog.

### 1d. Tool names (`spec/server/tools#tool-names`)
- **SHOULD** (not MUST): 1 to 128 characters, case-sensitive.
- Allowed: "uppercase and lowercase ASCII letters (A-Z, a-z), digits (0-9), underscore (_), hyphen (-), and dot (.)".
  No spaces or commas.
- "Tool names SHOULD be unique within a server." Aggregators "SHOULD implement a disambiguation strategy such as
  prefixing tool names with a server identifier."
- Changelog Minor 03: `tools/list` SHOULD be in deterministic order. Minor 05: `tools/list` carries `ttlMs` and
  `cacheScope`. Minor 04: POSTs carry `Mcp-Method` and `Mcp-Name` headers.

### 1e. Security best practices (`spec` security page is under `https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices`)
- **Confused deputy:** "MCP proxy servers MUST implement per-client consent." Consent registry per user keyed by
  `client_id`, checked before the third-party flow; consent page names the client, scopes and `redirect_uri`;
  page protected by `frame-ancestors` or `X-Frame-Options: DENY`; consent cookie `__Host-`, `Secure`, `HttpOnly`,
  `SameSite=Lax`, bound to `client_id`. `redirect_uri` must match exactly. `state` is random, single-use, about 10
  minutes. "The consent cookie or session... MUST NOT be set until after the user has approved the consent screen."
- **Token passthrough** forbidden: "MCP servers MUST NOT accept any tokens that were not explicitly issued for the MCP server."
- **SSRF:** clients "SHOULD block requests to private and reserved IP address ranges as recommended by RFC 9728
  Section 7.7"; "SHOULD require HTTPS"; redirects: "consider disabling automatic redirect following and validating
  each hop"; encoding tricks ("octal, hex, IPv4-mapped IPv6") defeat custom parsers. Written for clients; applying it
  to yugate's CIMD and upstream fetches is the planner's call.
- **State handles:** "MCP servers MUST NOT treat possession of a state handle as authentication." Handles SHOULD be
  "secure, non-deterministic."

---

## 2. MCP conformance suite

Repo `https://github.com/modelcontextprotocol/conformance`. npm `@modelcontextprotocol/conformance` **0.1.16**.
README from raw GitHub and the npm readme.

```
npx @modelcontextprotocol/conformance server --url http://localhost:3000/mcp
npx @modelcontextprotocol/conformance server --url <url> --scenario server-initialize
npx @modelcontextprotocol/conformance list
npx @modelcontextprotocol/conformance client --command "<cmd>" --suite auth
```
- Client suites: `all`, `core`, `extensions`, `backcompat`, `auth`, `metadata`, `draft`, `sep-835`.
- `--spec-version <version>`: "e.g., `2025-11-25`, `2026-07-28`".
- **Skip is exit 0:** "a scenario's applicability window skips the scenario (exit 0) unless `--force` is passed."
  The check script must detect skips.
- `--requirements <revision>`: "Run exactly what a spec revision requires, frozen at its release." Covers only
  "an MCP server acting as an OAuth resource server, and an MCP client acting as an OAuth client. It deliberately
  covers no authorization-server scenarios."
- `--expected-failures <path>`: YAML baseline.
- Scenarios run at "their revision's wire version" (2025-11-25 stateful; 2026 draft uses per-request `_meta`).
- **unverified:** exact server-side resource-server scenario names. Get them with `... conformance list` (not run here).

**Implication (fact):** no conformance coverage for yugate as the authorization server.

---

## 3. SDKs and Cloudflare packages

### 3a. MCP TypeScript SDK (`https://github.com/modelcontextprotocol/typescript-sdk`, README raw)
- "This is the `main` branch: v2 of the SDK (`@modelcontextprotocol/server`, `@modelcontextprotocol/client`),
  the stable release line, implementing the 2026-07-28 MCP spec."
- npm: `@modelcontextprotocol/server` **2.4.0**, `@modelcontextprotocol/client` **2.4.0**,
  `@modelcontextprotocol/node` **2.1.2** (Node HTTP Streamable HTTP wrapper). v1: `@modelcontextprotocol/sdk` **1.32.2**
  (v1.x branch, fixes for six months after 2026-07-27).
- Client libraries include "transports, high-level helpers, OAuth helpers" (remote client use).
- **unverified:** URL-mode elicitation and MRTR helpers in v2.

### 3b. Cloudflare Agents SDK (`agents` npm **0.35.0**)
- `createMcpHandler(factory, options?)` "creates a callable stateless MCP request handler from an MCP SDK v2 server
  factory", import `agents/mcp/server`. (`https://developers.cloudflare.com/agents/model-context-protocol/apis/handler-api/`, search excerpt)
- `McpAgent` is **deprecated** ("The deprecated API is documented in the `McpAgent` reference").
- **unverified:** whether `createMcpHandler` does OAuth. Cloudflare points OAuth to 3c.

### 3c. `@cloudflare/workers-oauth-provider` (npm **1.4.0**, published 2026-11-25; GitHub `d2949f30`; search excerpts)
- Two roles: `OAuthAuthorizationServer` (`resources`, `scopesSupported`, `clientIdMetadataDocumentEnabled`) and
  `OAuthResourceServer` (`resourceMetadata`, `requiredScopes`, `validateToken`). Combined form: `OAuthProvider`.
- Needs KV `OAUTH_KV`, and the `global_fetch_strictly_public` flag "if it accepts Client ID Metadata Documents".
- Claims: "MCP authorization 2026-07-28, OAuth 2.1, and RFCs 6750, 7009, 7591, 7636, 8414, 8693, 8707, 9207 and 9728, plus CIMD."
- **CIMD is opt-in**, default off. With the option on and no compat flag it throws. Token-endpoint CIMD failures return
  generic `invalid_client`.
- **PKCE:** "Public clients must use PKCE... and only the S256 method is accepted, as MCP requires."
- **Refresh rotation grace window:** "Refresh tokens rotate on use. The immediately previous token remains valid until
  its replacement is first used." (The work file says "rotates on every use".)
- **Lifetime:** `refreshTokenTTL` default 30 days from code exchange. Opt-in `refreshTokenIdleTTL` slides it.
- **Resource binding:** "Every authorization grant and access token is bound to exactly one registered resource."
  Access token audience "contains that resource alone". Refresh cannot retarget the resource (`invalid_target`).
- **Re-approval:** `completeAuthorization()` `revokeExistingGrants` defaults **true** ("revokes existing grants for the
  same user+client"). Relevant to profile changes.
- **Code reuse** revokes tokens from the first exchange (RFC 6749 §10.5).
- **Storage:** "Tokens, codes and secrets are stored only as hashes; `props` are encrypted with a key only the token
  holder can unwrap."
- **Dev:** `http` allowed only for loopback hosts.
- **unverified:** whether the library checks `iss` on its own responses; whether `private_key_jwt` for CIMD (issue #264,
  PR #398) is merged.

### 3d. wrangler
- npm **4.171.0**. `wrangler dev --local` behavior **not re-checked here** (the work file cites Cloudflare docs checked 2026-12-06).
- `wrangler secret put <KEY>` creates a version and deploys now; `wrangler versions secret put` uploads only.

---

## 4. Cloudflare platform limits

### 4a. Durable Objects (`https://developers.cloudflare.com/durable-objects/platform/pricing/`, updated 2026-11-13)

| | Workers Free | Workers Paid |
|---|---|---|
| Requests | 100,000 / day | 1M / month, + $0.15 / million |
| Duration | 13,000 GB-s / day | 400,000 GB-s / month, + $12.50 / million GB-s |
| SQLite rows read | 5M / day | 25B / month included |
| SQLite rows written | 100,000 / day | 50M / month included |
| SQL stored data | 5 GB total | 5 GB-month included, + $0.20 / GB-month |

- "Workers Free plan can only create and access SQLite-backed Durable Objects." Key-value DOs are Paid only.
- Over the free limit, "further operations of that type will fail with an error." Resets 00:00 UTC.
- Each RPC method call on a stub is one billed request. Duration is billed at 128 MB per object while active or
  non-hibernatable.

### 4b. Workers limits (`https://developers.cloudflare.com/workers/platform/limits/`)

| | Free | Paid |
|---|---|---|
| Requests | 100,000 / day | no limit |
| **CPU time** | **10 ms** | **5 min** |
| Memory | 128 MB | 128 MB |
| Subrequests | 50 / request | 10,000 / request |
| Simultaneous outgoing connections / request | 6 | 6 |
| Env vars | 64 / Worker | 128 / Worker |

- Request URL 16 KB; request headers 128 KB; response body "No enforced limit."
- CPU time is not wall time. **unverified** that upstream `fetch` waiting is free of CPU charge (inferred from the metric name).

### 4c. Secrets (`https://developers.cloudflare.com/workers/configuration/secrets/`)
- "a type of binding that allow you to attach encrypted text values to your Worker." Not visible after definition.
- Local: `.dev.vars` (or `.env`), dotenv syntax, next to the Wrangler config. `.dev.vars.<env>` replaces `.dev.vars` if present.
- `secrets.required` makes `wrangler deploy` fail when a secret is missing. Up to 100 per bulk upload.
- A variable and a secret cannot share a name in one version.

### 4d. WebCrypto (`https://developers.cloudflare.com/workers/runtime-apis/web-crypto/`)
- Supported: AES-GCM (encrypt, decrypt, generateKey, import, export, wrap), AES-KW, AES-CTR, AES-CBC; HMAC; HKDF and
  PBKDF2 (`deriveBits`/`deriveKey`); SHA-1/256/384/512; ECDSA P-256/384/521; Ed25519; X25519; `timingSafeEqual`.
  `secp256k1` not supported.

### 4e. Outbound fetch and private addresses
- **unverified:** whether Workers global `fetch()` refuses RFC 1918, loopback or link-local destinations. The fetched
  docs do not say.
- `global_fetch_strictly_public`: "the global `fetch()` function will strictly route requests as if they were made on
  the public Internet." (GitHub copy of the Cloudflare docs, search excerpt.)
- Community thread `https://community.cloudflare.com/t/workers-global-fetch-connection-time-private-address-and-dns-rebinding-policy/975978`
  asks the same question and has no authoritative answer in the excerpt. **Treat SSRF protection as yugate's job** (resolve,
  check every address, check each redirect hop).
- A `fetch()` to a hostname in the Worker's own CNAME zone can return `530`/`1016` (`.../workers/runtime-apis/fetch/`).

### 4f. DNS over HTTPS from a Worker
- `https://cloudflare-dns.com/dns-query`. JSON: `GET`, `Accept: application/dns-json`, `name` and `type` params.
  Wire: `POST` with `application/dns-message`. No auth. HTTP/2 recommended. (`https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/`)
- With `nodejs_compat`, `node:dns` `resolve4` uses DoH via 1.1.1.1 and counts as a subrequest. Compatibility dates
  2026-08-04+ enable `nodejs_compat` by default. (`.../workers/runtime-apis/nodejs/dns/`)
- **unverified:** a plain `fetch()` to `cloudflare-dns.com` from a live Worker (not run).

### 4g. Plan note
The owner's plan is **not stated** in the work file. Free: 10 ms CPU and 50 subrequests per request. Paid: 5 min CPU and
10,000 subrequests. Per-call JWT checks, AES-GCM decrypts and JSON proxying are CPU time. `wrangler dev --local` runs under
`workerd` and will not show the production CPU cap.

---

## 5. Passkeys on Workers and virtual-authenticator tests

### 5a. WebAuthn server (`https://simplewebauthn.dev/docs/packages/server`)
- `@simplewebauthn/server` **14.1.0**; `@simplewebauthn/browser` **14.0.0** (npm).
- Functions: `generateRegistrationOptions`, `verifyRegistrationResponse`, `generateAuthenticationOptions`, `verifyAuthenticationResponse`.
- `verifyRegistrationResponse`: `expectedChallenge` (string or function), `expectedOrigin` and `expectedRPID` (string or array),
  `requireUserPresence` and `requireUserVerification` (default true), `supportedAlgorithmIDs` (default EdDSA, ES256, RS256).
- Store after registration: credential `id`, `publicKey`, `counter`, `transports`, `deviceType`, `backedUp`.
  "Touch ID on macOS, to always return `0`" for the counter, so counter checks do not help there.
- Workers example in the wild: `https://github.com/FabioDiCeglie/Passkey` (Hono on Workers with `@simplewebauthn/server`; search excerpt).
- **unverified:** `@simplewebauthn/server` 14.1.0 under `workerd` (not run).
- The one-time setup secret for the first passkey is yugate's own logic, not a library feature.

### 5b. Virtual authenticator
- CDP: `WebAuthn.enable`, then `WebAuthn.addVirtualAuthenticator` with `protocol: "ctap2"`, `transport: "internal"`,
  `hasResidentKey: true`, `hasUserVerification: true`, `isUserVerified: true`, `automaticPresenceSimulation: true`.
  Setup via `context.newCDPSession(page)`. Chrome recommends `enableUI: false` for automation.
  (`https://docs.authsignal.com/knowledge-base/testing/e2e-passkeys`; `https://qaskills.sh/blog/playwright-webauthn-virtual-authenticator-testing`)
- Failure injection: `WebAuthn.setUserVerified` (`isUserVerified: false`), `WebAuthn.setResponseOverrideBits`
  (`isBogusSignature: true`). Useful for "bad assertion refused".
- Seed a credential: `WebAuthn.addCredential` (pocket-id test utils: `packages/tests/utils/passkey.util.ts`).
- Playwright issue #43921: no cross-browser PRF/largeBlob config; use Chromium CDP. Closed as not planned.
- **unverified:** headless run in the repo's test runner (not run).

---

## 6. Prior art

| Product | Multi-connection, profiles, credential isolation | Lesson for yugate |
|---|---|---|
| **Docker MCP Gateway** (`https://docs.docker.com/ai/mcp-catalog-and-toolkit/mcp-gateway/`) | Gateway "handles server lifecycle, routing, and authentication across all servers in your profiles"; "injects any required credentials"; harness picks a profile with `--profile`. Invite-only for AI Governance (per page). | Profile as the unit of exposure, gateway-held credentials: same model. Its profile is a process flag, not a per-grant choice. |
| **MetaMCP** (`https://github.com/metatool-ai/metamcp`) | Aggregator with namespaces and endpoints (model not fully read). Recent commits: owner checks on OAuth tokens ("tokens hidden from non-owners"), "Redact env/header/bearer secrets of public servers for non-admins". | Secrets leak through read endpoints, not only the tool path: test every read path for write-only credentials. |
| **Cloudflare MCP server portals** (`https://developers.cloudflare.com/cloudflare-one/access-controls/ai-controls/mcp-portals/`) | One portal URL for many upstreams behind Access; supports unauthenticated and OAuth upstreams; tool aliases at portal level; "Code Mode" collapses tools to search and execute; non-browser clients get `401` with `WWW-Authenticate`. | Closest shape. Per-portal tool aliases match a per-profile name map (003). Code Mode is an option for large `tools/list`. |
| **mcp-proxy** (`https://github.com/sparfenyuk/mcp-proxy`) | Bridges Streamable HTTP and stdio; named servers. Commit: "reject unsafe URL path-segment names for named servers". | Stdio is out of scope. Validate labels before they become URL segments or tool-name prefixes. |
| **Smithery**, **Pomerium MCP** | **Not researched.** | **unverified**. |

Shared pattern: one endpoint for the harness, credentials held by the gateway, exposure by group. Not documented in
fetched text for any of the four: yugate's own OAuth AS role.

---

## 7. Harness support (protocol revision: **unverified** for all four)

### 7a. Claude Code (`https://code.claude.com/docs/en/mcp`, fetched)
- `claude mcp add --transport http <name> <url>`. Static header: `--header "Authorization: Bearer ..."`.
- Pre-registered: `claude mcp add --transport http --client-id <id> --client-secret --callback-port 8080 <name> <url>`.
- Callback: random free port by default; `--callback-port` fixes it.
- **CIMD:** "Claude Code also supports servers that use a Client ID Metadata Document (CIMD) instead of Dynamic Client
  Registration, and discovers these automatically."
- **DCR:** supported. Error text "does not support dynamic client registration" means neither mechanism is available.
- Sign-in with `/mcp`. `claude mcp list` shows "✔ Connected", "! Needs authentication", "✘ Failed to connect".
  Removing a server deletes its OAuth tokens and client registration.
- **unverified:** URL-mode elicitation support.

### 7b. Claude Desktop, custom connectors (`https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp`, search excerpt)
- Enter the URL "exactly as the provider documents it". OAuth choices: "Claude's OAuth client (CIMD)", "Automatic
  registration (DCR)", "Your own OAuth client" (client ID and secret; redirect `https://claude.ai/api/mcp/auth_callback`).
- "Claude connects to your remote MCP server from Anthropic's cloud infrastructure, rather than from your local device."
  The gateway must be publicly reachable. Free plan: one custom connector.
- **unverified:** whether the desktop app uses this same connector back end; protocol revision; URL-mode elicitation.

### 7c. Codex CLI (official MCP page not reached; sources: `https://learn.chatgpt.com/docs/config-file/config-reference` (search), corsair.dev, meetzest.com, tembo.io (third-party))
- `codex mcp add <name> --url <url>`. Per corsair.dev: "Detected OAuth support. Starting OAuth flow…".
- `codex mcp login <name>` (`--no-browser`, `--scopes read,write`).
- Pre-registered: `codex mcp add <name> --url <url> --oauth-client-id <id> --oauth-client-secret "$SECRET"` (meetzest.com).
- config.toml: `[mcp_servers.<id>] url = "..."`, `bearer_token_env_var`, `http_headers`, `tool_timeout_sec`,
  `enabled_tools`, `disabled_tools`. `auth = "oauth"` (default) or `"chatgpt"`.
- **unverified:** CIMD and DCR support; callback URL and port; protocol revision (a Tembo post says the docs mirror 2025-06-18; third-party).

### 7d. Antigravity (`https://antigravity.google/docs/mcp/`, search excerpt; full page not fetched)
- **CIMD:** "(local surfaces only)": App, CLI and IDE 2.6.0+. Not used by Remote Agents. Triggered by
  `"client_id_metadata_document_supported": true`.
  Hosted doc: `client_id` `https://antigravity.google/oauth/client-metadata.json`, redirect `https://antigravity.google/oauth-callback`,
  `token_endpoint_auth_method: "none"`.
- **DCR:** supported; `client_name` `Google Antigravity` (local) or `Google Antigravity Remote`.
- **Manual:** `mcp_config.json` takes `oauth.clientId`, optional `oauth.clientSecret`, and `headers`.
- Sign-in: Customizations → Installed → MCP Servers → **Authenticate**, then "copy the authorization code, paste it into the
  input dialog". **Design note:** the owner pastes the code by hand, so the consent and callback flow must work with a
  copied code.
- Remote Agents redirect: `https://antigravity.google.com/oauth/callback`; pre-registered or DCR only.
- **unverified:** protocol revision; URL-mode elicitation; `mcp_config.json` path (a forum post says `~/.gemini/config/mcp_config.json`).

### 7e. Summary

| Harness | Remote MCP | CIMD | DCR | URL-mode elicitation | Protocol rev | Config |
|---|---|---|---|---|---|---|
| Claude Code | yes | yes, auto | yes | unverified | unverified | `claude mcp add --transport http <name> <url>` |
| Claude Desktop | yes (from Anthropic cloud) | yes ("Claude's OAuth client") | yes | unverified | unverified | Customize → Connectors → Add custom connector |
| Codex CLI | yes | unverified | unverified (OAuth flow runs) | unverified | unverified | `codex mcp add <name> --url <url>` |
| Antigravity | yes | yes (local, 2.6.0+) | yes | unverified | unverified | `mcp_config.json` `serverUrl`; Customizations → Authenticate |

Callback URLs to allow: `https://claude.ai/api/mcp/auth_callback` (Desktop); `https://antigravity.google/oauth-callback` and
`https://antigravity.google.com/oauth/callback` (Antigravity); `http://localhost:<port>/callback` (Claude Code); Codex **unverified**.

---

## Summary for the planner

1. **Conformance exit 0 can mean "skipped".** Outside its window a scenario skips with exit 0 unless `--force`. The check script must assert it ran.
2. **Conformance covers no authorization server.** yugate's AS (criterion 1, PKCE, consent, DCR intake) needs its own tests.
3. **Stateless protocol.** No sessions, no GET stream. Durable Objects are needed for grants, tokens, connections and profiles, not MCP sessions.
4. **Tool-name rules are SHOULD.** `A-Za-z0-9_.-`, 1–128 chars. Label prefix plus tool name must fit 128.
5. **Refresh rotation is a grace window** in the library, not single-use. Needs an explicit decision.
6. **Workers CPU is 10 ms on Free.** Plan unknown. Paid is 5 min.
7. **Private-IP refusal is not documented** for Workers. Implement and test it in yugate.
8. **Antigravity pastes the code by hand.** Consent and callback must work with a copied code.
9. **`McpAgent` is deprecated.** The stateless path is `createMcpHandler` with an SDK v2 factory.
10. **`revokeExistingGrants` defaults true** in the library: re-approval replaces the grant, which fits profile changes.

## Questions for the planner (with recommendation)

- **Q1: Use `@cloudflare/workers-oauth-provider` or hand-roll the AS?** Recommend the library for PKCE, grants, refresh and
  resource binding, with yugate's own passkey and consent pages. Check its `iss` behavior before relying on it.
- **Q2: Accept the refresh grace window?** Recommend yes, and state it in the work file: a strict single-use rule breaks
  clients that lose a refresh response.
- **Q3: Which plan to deploy on?** Recommend Paid. Free's 10 ms CPU is tight for per-call JWT and AES-GCM. The owner decides cost.
- **Q4: Scenario names.** Recommend running `npx @modelcontextprotocol/conformance list` at build time and pinning the
  scenario list in `scripts/check-001.sh`, so a skip fails the script.
- **Q5: Harness protocol revisions.** Recommend recording each harness's `server/discover` or `initialize` traffic during the
  live observation, since no fetched doc states them.

## Could not verify
- Protocol revision of all four harnesses; URL-mode elicitation in any of them.
- Codex CIMD/DCR and callback; Antigravity full doc and config path; Claude Desktop protocol revision.
- MRTR and URL-mode schema (`spec/basic/patterns/mrtr` not fetched); spec's own PKCE S256 text.
- AS metadata flag `authorization_response_iss_parameter_supported`.
- Workers `fetch()` to private addresses; DoH from `fetch()` in a live Worker.
- `@simplewebauthn/server` on `workerd`; headless virtual-authenticator run; `wrangler dev --local` re-check.
- `@modelcontextprotocol/server` 2.4.0 MRTR or URL-mode helpers; `private_key_jwt` for CIMD (PR #398 merge status).
- Conformance server-side resource-server scenario names.
- Smithery and Pomerium MCP prior art.

## Commands run
- `npm view <pkg> version` for the packages above. The first run failed on a root-owned `~/.npm` cache (EPERM); re-ran with
  `--cache $TMPDIR/npmcache`, which worked. Did **not** run `sudo chown`.
- `npm view @modelcontextprotocol/conformance readme` (empty; used raw GitHub README instead).
- Local grep and text extraction of Firecrawl results under `$TMPDIR` (no network).
- `mkdir -p docs/research`.
- Did **not** run `npx @modelcontextprotocol/conformance` or `wrangler`.

Firecrawl: scrapes of the spec pages named above, the conformance and SDK GitHub pages and READMEs, Cloudflare DO pricing,
Workers limits, secrets and Web Crypto, Docker, MetaMCP, mcp-proxy, MCP portals and Claude Code docs. Developer searches on
the SDK, workers-oauth-provider, Workers private-IP fetch, Agents SDK, simplewebauthn, Playwright CDP and Cloudflare DoH.
Web searches on Codex, Claude Desktop connectors and Antigravity.

No plan written. Only `docs/research/001-gateway.md` created. Not committed.
