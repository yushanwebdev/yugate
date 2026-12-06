---
status: shipped # open | building | shipped | dropped
created: 2026-12-06
shipped: 2026-12-06 # YYYY-MM-DD, set by release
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
needs no Cloudflare account, no Cloudflare login and no network access to Cloudflare. It starts
fixture upstream MCP servers, one protected by OAuth and one by an API key, plus a fixture that
serves Client ID Metadata Documents and a fixture that only records requests, and sets up through
the `yugate` command line:

- connections `oauthfix-work` and `oauthfix-home` to the same OAuth fixture, each signed in as
  a different fixture account and so holding a different canary credential, and `keyfix` to the
  API-key fixture with a third canary key;
- profiles `work` (`oauthfix-work`, `keyfix`) and `personal` (`oauthfix-home`, `keyfix`), so
  one connection is in two profiles;
- for step 1 only, connection `conf` to the conformance suite's reference server, alone in profile
  `conf`.

The fixtures are reached under test HTTPS names (`https://oauthfix.test`, `https://keyfix.test`,
`https://cimd.test`, `https://elsewhere.test`), which the gateway's egress guard maps to the local
fixture ports only because its issuer is a loopback URL, so the production rules (HTTPS only, port
443, no IP literals) are the rules under test. A local DNS-over-HTTPS fixture answers the
gateway's address lookups, so the private-address cases run without network access.

Each fixture tool returns the fixture account it was called as, never the credential, and each
fixture records every request it receives. The script then runs, stopping at the first failure:

1. The official MCP conformance suite, `@modelcontextprotocol/conformance` 0.2.0-alpha.12 as an
   exact devDependency installed by `npm ci --ignore-scripts` from the lockfile and run from
   `node_modules/.bin/conformance` (never `npx`; the npm `latest` tag, 0.1.16, does not know
   revision 2026-07-28). Before it starts, the script checks the vendored reference server's files
   against the SHA-256 hashes and commit recorded in `test/fixtures/conformance-ref/SOURCE`. Its
   server scenarios send no token and call the suite's own reference tools, so they run through a
   test adapter (`scripts/conformance/adapter`) that adds a valid bearer token for profile `conf`
   and maps the reference tool names to their `conf__` names, with the reference server connected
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
   authorization-server behaviour; yugate's own tests (steps 4 and 6 of the Plan) cover it.
2. The end-to-end test, with three scripted clients that each sign in with a virtual WebAuthn
   authenticator and approve the consent page: a modern client (2026-07-28, registers through a
   Client ID Metadata Document at `https://cimd.test/modern.json`, declares URL-mode elicitation)
   for profile `work`; a legacy client (2025-11-25 `initialize`, Dynamic Client Registration,
   declares URL-mode elicitation) for profile `personal`; and an older legacy client (2025-06-18
   `initialize`, Dynamic Client Registration) also for profile `personal`.
   - Each client's `tools/list` holds exactly the tools of its profile's connections.
   - Each client calls one tool on each connection in its profile, and the `oauthfix-*` tool
     returns the fixture account that connection is signed in as.
   - Each client calls a tool of the other profile's `oauthfix-*` connection by its exact name and
     is refused, and the fixture records no request for that call.
   - Profile change: the owner runs `yugate profile remove personal keyfix`; both `personal`
     clients' next `tools/list` lacks `keyfix` tools and a call to one is refused with no fixture
     request; the owner adds it back.
   - Progress: the modern client calls the `keyfix` slow tool and receives its progress
     notifications while a concurrent call from the legacy client receives none of them.
   - Reconnect: the OAuth fixture revokes both connections' upstream tokens. The modern client's
     next `oauthfix-work` call returns an `InputRequiredResult` with a URL request; Playwright opens
     the URL, passes the passkey check and signs in again, and the client's retry returns the work
     account. The 2025-11-25 client gets error -32042 for `oauthfix-home`, follows it the same
     way and its retry returns the personal account. The 2025-06-18 client, revoked again, gets an
     error naming `oauthfix-home` and the command `yugate connection signin oauthfix-home`.
3. The attack suite: every case listed under acceptance criterion 10 is refused as described there.
4. The availability test: the cases of acceptance criterion 13.
5. The secret scan: none of the three canary secrets (also in base64, base64url, URL-encoded and
   JSON-escaped form), the key-encryption key, the setup secret, any admin or browser session,
   CLI login code, upstream client secret, PKCE verifier, or any token yugate issued during the
   run appears in any response sent to a client, in any log line (including the library's own
   console output), in any fixture recording other than the one it was meant for, or as plaintext
   anywhere in the gateway's stored data (the Durable Object's SQLite files under
   `.wrangler/state`). Exempt only the place each secret is meant to go: a token in the `/token`
   response to the client that asked for it, the admin session in the CLI's session file, the
   canary in requests to its own fixture.
6. The latency guard: over 200 warm `tools/call` requests to `keyfix` (JSON responses), the
   gateway's own added time (its `Server-Timing` `total` minus `upstream`) has p95 at or under
   10 ms locally.
7. Coverage: every case names the criterion it checks in `scripts/check-001/criteria.tsv`, and the
   script fails if any criterion other than 12 has no case that ran and passed. Criterion 12 is
   checked by `scripts/check-001.sh --deployed <url>` (below).

Pass: exit code 0. Fail: any other exit code, with the failing step and case printed.

Observation, recorded in Evidence once the gateway is deployed to the owner's subdomain on
Cloudflare: `scripts/check-001.sh --deployed https://<subdomain>` exits 0, which checks over the
internet the 401 challenge and metadata, 403 for a foreign `Host` and `Origin`, that setup answers
410, that the deployed egress probe passed (Plan step 11), that `yugate grant list --json` shows
each target harness (criterion 12) approved for `default` with a successful GitHub tool call, and
the deployed latency and cold-start figures of the Plan's Target. In each target harness the owner
adds the one URL and approves it once for the `default` profile, and then `claude mcp list` and
`codex mcp list` show yugate as connected, and each target harness returns a result from a GitHub
tool called through yugate. For each harness, Evidence also records from yugate's request metadata
log: the protocol revision it spoke (`server/discover` with a 2026-07-28 `_meta`, or `initialize`
with which version), how it registered (Client ID Metadata Document or Dynamic Client
Registration), whether it declared URL-mode elicitation, and the longest tool name it accepted;
and from Workers observability, the p50 and p99 CPU time per MCP request over the observation.
Pass: all target harnesses do. Fail: any one does not.

## Acceptance criteria

- [x] 1. A harness given only the gateway URL can find out how to sign in: an unauthenticated
      request gets HTTP 401 with a `WWW-Authenticate` header naming the Protected Resource
      Metadata document (RFC 9728), and that document names an authorization server whose
      metadata (RFC 8414) advertises PKCE `S256` and `authorization_response_iss_parameter_supported`.
- [x] 2. The owner signs in with a passkey that yugate itself registers and verifies; yugate is its
      own OAuth authorization server. There is no password, no outside identity provider and no
      other way in. The first passkey can be registered only with a one-time setup secret created
      at deploy, and only once: setup is gone for good after the first passkey, also after a
      restore. After that, adding a passkey needs a sign-in with an existing one in the last 5
      minutes.
- [x] 3. Before any harness gets a token, yugate shows the owner a consent page naming the
      harness, its client ID, how it registered (a client name from Dynamic Client Registration is
      marked as self-declared; for a Client ID Metadata Document, the host that serves it) and the
      exact redirect URI, all as plain text, listing the owner's other active approvals of the same
      client ID with a choice to revoke them, and asking the owner to pick one of their profiles
      for it (`default` selected at first). Approving takes a passkey assertion made for exactly
      that consent, profile and revocation choice. Only after approval does the harness get a
      short-lived (1 hour) access token bound to the gateway as audience (RFC 8707 `resource`) and
      to the chosen profile, and a refresh token that rotates on every use and keeps that same
      profile. The refresh token just replaced is accepted once more within 10 minutes of being
      replaced, so a harness that lost a refresh response can retry; presenting it again or later,
      or presenting any older refresh token, revokes the whole grant. A grant ends after 30 days
      unused and 90 days after approval at the latest. The authorization response carries `iss`
      (RFC 9207). Each approval is its own grant, also when two installations of a harness share
      one Client ID Metadata Document URL; the owner lists and revokes grants with `yugate grant
      list` and `yugate grant revoke <id>`, and a harness changes profile only by being revoked
      and approved again.
- [x] 4. A harness that registers with a Client ID Metadata Document works. A harness that only
      supports Dynamic Client Registration (deprecated in 2026-07-28 but still the only option for
      some harnesses) also works, and still has to pass the owner consent page of criterion 3.
- [x] 5. Harnesses on protocol 2026-07-28 are served statelessly, and harnesses on 2025-11-25 or
      2025-06-18 are served through the `initialize` handshake, also without protocol sessions
      (no `Mcp-Session-Id`), on the same URL. A request whose `Host` is not the gateway's own, or
      whose `Origin` is present and not the gateway's own, gets 403 on every endpoint.
- [x] 6. The owner adds a connection from the `yugate` command line (the admin panel is 002),
      which acts only after the owner signs in with a passkey through the browser (the command
      line opens the browser and receives the result on a loopback address with PKCE; its
      15-minute admin session is never accepted at the MCP endpoint, no harness token is accepted
      by the admin API, and a command that changes anything needs a passkey sign-in in the last 10
      minutes). A connection takes an upstream server's URL and a label (1 to 16 lowercase
      letters, digits and single inner hyphens, unique, fixed once created); before it is saved,
      the command line shows its tools and the other connections of the profiles it joins and asks
      the owner to confirm. An OAuth server is signed in to through a browser sign-in that the
      command line starts and that first checks the owner's passkey; an API-key server takes its
      key once. The same upstream server can be connected more than once under different labels,
      each with its own credential, e.g. `github-work` and `github-personal`. yugate keeps each
      connection credential (access token, refresh token, client secret, API key) encrypted at
      rest under its own data key, with the ciphertext bound to its connection and kind so it
      cannot be moved to another; the data key is wrapped by a key-encryption key held as a
      Workers secret and recorded by key ID, so 003 can rotate the key by rewrapping data keys
      without touching any ciphertext. yugate refreshes upstream tokens itself, one refresh at a
      time per connection, and discards a refresh that finishes after the connection was signed in
      again, so adding another harness needs no upstream sign-in.
- [x] 7. A profile is a named set of connections, managed from the `yugate` command line. A
      `default` profile always exists. The owner can create a profile and add a connection to it or
      remove one; a new connection joins the profiles named when it is added, or `default` if none
      is named. One connection can be in several profiles.
- [x] 8. `tools/list` returns the tools of every connection in the harness's profile, and only
      those, in a stable order, marked for private caching (`cacheScope: "private"`, `ttlMs: 0`
      on 2026-07-28). Each tool name is `<label>__<upstream tool name>`, so names never collide,
      also across two connections of the same upstream server. Every name matches
      `^[A-Za-z0-9_-]{1,48}$`: other characters become `_`, and a name that would be longer, or
      that would collide after that change, is shortened with a hash of the upstream name. Once
      given, an exposed name does not change while its upstream tool exists. 48 leaves room for a
      harness's own `mcp__<server>__` prefix inside the 64-character limit that Claude Desktop and
      model APIs apply. A call names a tool only by this exposed name; yugate looks it up in the
      profile's tool list and never parses it. Each tool's description starts with `[<label>] `,
      has invisible and bidirectional-control characters removed and is cut at 4 KB.
- [x] 9. `tools/call` reaches the connection named in the tool name, with that connection's own
      credential, only when that connection is in the harness's profile at the moment the request
      is sent upstream. The harness's token is never sent upstream (a call whose arguments contain
      it is refused). Connection credentials never reach a harness: yugate redacts every
      credential of the connection, in its exact, base64, base64url, URL-encoded and JSON-escaped
      forms, from results, structured content, errors, progress messages and tool definitions; an
      upstream that deliberately disguises its own credential some other way is not covered.
      Upstream progress notifications reach only the call that caused them.
- [x] 10. These attacks are refused, each by its own case in the attack suite:
      - Tokens: a token issued for another audience (401); an expired or revoked token (401), also
        when deleting the revoked grant's stored tokens failed part-way; a token in the query
        string (rejected); an admin session presented at the MCP endpoint, or a harness token
        presented to the admin API (401); a refresh or token request that asks for another profile
        or another `resource` (rejected); a refresh token presented after its replacement was
        used, or the just-replaced one presented a second time or more than 10 minutes after it
        was replaced (rejected, and the grant revoked); a grant used more than 90 days after
        approval (rejected).
      - Authorization: an authorization request whose redirect URI differs from the registered one
        (rejected before any redirect); an authorization code redeemed without the right PKCE
        verifier, or redeemed twice (rejected, and the second redemption revokes what the first
        issued); an authorization request that names a profile or connection itself, in `scope` or
        any other parameter (the token covers only the profile the owner picked); an authorization
        request from a browser without an owner session (no outbound request is made, also for a
        Client ID Metadata Document URL); a consent approval whose passkey assertion was made for
        another consent, profile or revocation choice, or that is posted from another origin
        (refused); client metadata containing HTML (shown as text); a consent page loaded in a
        frame (blocked by `frame-ancestors`).
      - Owner sign-in: a second first-passkey registration with the setup secret (refused), also
        when two setups complete at the same time (exactly one passkey is stored); a command-line
        login with a malformed port, a wrong PKCE verifier, or an expired or reused code (refused;
        a reused code revokes the session it issued); a changing admin command more than 10
        minutes after the last passkey sign-in (refused until the owner signs in again).
      - Upstream sign-in: a callback with a missing or reused `state`, one arriving in a different
        browser from the one that started the sign-in, one on another connection's callback path,
        or one whose `iss` is wrong, or missing when the upstream advertises it (rejected); a
        sign-in or reconnect link used twice or for another connection, or a modified
        `requestState` (refused).
      - Egress: a Client ID Metadata Document, upstream server or upstream metadata URL whose host
        is an IP literal or whose address, as yugate's own DoH lookup resolves it, is private,
        loopback, link-local or other special-purpose, or that redirects to one (refused at that
        hop, no request made to it; DNS rebinding between that lookup and Cloudflare's connection
        is a recorded residual risk); an
        upstream server URL that is not HTTPS or not on port 443 (refused); an address lookup that
        fails, is truncated or returns nothing (refused); a redirect in answer to a request that
        carries a credential (not followed: no request reaches the redirect target); a credential-free
        discovery request redirected to another origin (followed without any credential header).
      - Calls: a call to a tool of a connection outside the harness's profile (refused, no request
        made upstream), also when the connection leaves the profile while the call waits for a
        credential refresh; a call whose arguments contain the harness's own gateway token
        (refused, nothing sent upstream); a request with a foreign `Host` or `Origin` (403); an
        upstream result, error, progress message or tool definition that contains the connection's
        credential (the credential is redacted).
- [x] 11. When a connection's credential is missing or can no longer be refreshed, a call to that
      connection's tool returns a URL-mode elicitation to harnesses that declared URL-mode
      elicitation: an `InputRequiredResult` with a URL request on 2026-07-28 (declared in that
      request's `_meta`), or the URL-elicitation-required error, -32042, on 2025-11-25 (declared at
      `initialize`, which yugate remembers per grant). Its link is single-use, expires after 10
      minutes, works only for that connection and grant, and opens a yugate page that shows the
      connection's label and upstream URL, checks it is the owner with a passkey, and then runs the
      sign-in for that connection; the harness's retry then succeeds. Other harnesses, and every
      2025-06-18 harness, get an error naming the connection and the `yugate connection signin
      <label>` command. A harness never gets a link for a connection outside its profile.
- [x] 12. The gateway is deployed as a Cloudflare Worker with Durable Objects on a subdomain of the
      owner's Cloudflare domain, over HTTPS, and the target harnesses (Claude Code, Codex CLI,
      Claude Desktop, Antigravity) each connect with the one URL, are approved for the `default`
      profile and call a GitHub tool. The setup secret is deleted from the Worker after the first
      passkey is registered.
      (Met for Claude Code, Codex CLI and Antigravity; the owner dropped Claude Desktop, 2026-12-06.)
- [x] 13. Anonymous or slow traffic cannot lock the owner out: while four Client ID Metadata
      Document fetches hang and twenty tool calls stream, the owner signs in, approves a harness
      and revokes a grant, each answered within 2 seconds; a request refused by the Worker's own
      checks (foreign `Host` or `Origin`, unknown path or method, oversized body, missing or
      malformed bearer token at `/mcp`) never reaches the Durable Object; and requests beyond a
      route's limit get 429 or 503 with `Retry-After` without writing to storage.

## Out of scope

- The admin panel, managing connections and profiles in a browser, and the activity log (002).
- Tool-change detection, allow, ask or deny per tool, per-call approval, the kill switch, backup
  and key rotation (003).
- More than one profile per harness, a separate URL per profile, and moving a harness to another
  profile without approving it again.
- Remembered consent: every approval takes a passkey assertion.
- Upstream servers that run as local `stdio` commands; only remote (Streamable HTTP) upstream
  servers, on HTTPS port 443.
- MCP resources, prompts and completions from upstream servers; tools only in this slice. Tool
  icons, `_meta`, resource links and embedded resources in upstream results are not forwarded
  (resource content is replaced by a text note naming it).
- Sampling, Roots and Logging (deprecated in 2026-07-28), the Tasks extension and MCP Apps.
- Passing an upstream server's own requests for input (elicitation, sampling, roots, an upstream
  `InputRequiredResult`) through to the harness; such a call returns an error naming the
  connection. yugate's own reconnect elicitation (criterion 11) is in scope.
- `subscriptions/listen` and list-changed notifications; harnesses see profile changes on their
  next `tools/list`.
- Browser-based harnesses: every request with a foreign `Origin` gets 403 (criterion 5).
- Inspecting tool descriptions or results for prompt injection beyond criterion 8's character
  stripping and length cap (product non-goal; 003 pins tool definitions).
- Hosting anywhere other than Cloudflare Workers.
- Cursor and Gemini CLI as live-check targets.
- More than one user.

## Needs

- A Cloudflare account with Workers and Durable Objects, for deploy and the live observation only
  (the check script runs without it): **missing**, owner: user. Protect it with a hardware key or
  passkey: whoever controls the account controls yugate's secrets and code.
- Which Cloudflare plan, Workers Free or Workers Paid (USD 5 a month): **present: Workers Free
  (owner decision 2026-12-06)**, owner: user. Needed only at deploy.
- The owner's answer on egress to private addresses (Decisions, O2): **present: option A
  (owner decision 2026-12-06)**, owner: user. Changes only criterion 10's wording and step 11's
  gate, not the build of steps 1 to 10.
- The subdomain of the owner's Cloudflare domain that will serve yugate, e.g. `gate.<owner-domain>`:
  **missing**, owner: user; needed only at deploy, not for build or tests.
- A passkey authenticator (Touch ID or a security key) for the owner: **present** (macOS), owner: user.
- GitHub account and, if GitHub's MCP server needs it, a GitHub OAuth App registered with callback
  URL `https://<subdomain>/connections/callback` (yugate uses one sub-path per connection, which
  GitHub accepts under the registered URL): **missing**, owner: user.
- An API key for one API-key upstream server used in the live check (recommended: Firecrawl):
  **missing**, owner: user.
- Target harnesses installed: Claude Code 2.1.337 and Codex CLI 0.174.0 **present**; Claude Desktop
  and Antigravity apps **present**; owner sign-in in each for the observation: **missing**, owner: user.
- Node 24 and npm for the build, fixtures and conformance suite: **present**, owner: build.
- Wrangler (with `workerd` and Miniflare) from npm, for local runs and deploy: **present** (npm
  reachable), owner: build.
- Fixture upstream servers: an OAuth one with two fixture accounts that supports Dynamic Client
  Registration and a pre-registered client, strict single-use refresh tokens, `iss` on or off and
  advertised or not, and response barriers the tests can hold and release; an API-key one with
  tools that echo its credential (raw and encoded) into a result, error, progress message,
  structured content and tool description, a slow tool that sends progress, and a tool with
  invisible characters and a 10 KB description; a Client ID Metadata Document fixture (normal,
  slow, HTML in `client_name`, changeable); a request-recording origin at
  `https://elsewhere.test`; three canary secrets: **missing**, owner: build.
- A fixture DNS-over-HTTPS resolver answering test hostnames with private, loopback, link-local,
  IPv4-mapped, NAT64, 6to4, Teredo and public addresses, CNAME chains, error, truncated and empty
  answers: **missing**, owner: build.
- The conformance suite's reference server (`examples/servers/typescript/everything-server.ts` in
  github.com/modelcontextprotocol/conformance, at the commit tagged for 0.2.0-alpha.12), vendored
  under `test/fixtures/conformance-ref/` with its licence and a `SOURCE` file of commit and file
  hashes: **missing**, owner: build.
- A headless Chromium with a CDP virtual WebAuthn authenticator (Playwright from npm), for the
  passkey, consent and upstream sign-in pages: **present** (npm reachable), owner: build.
- The key-encryption key for connection credentials (32 random bytes, key ID `k1`), as a Workers
  secret at deploy and a throwaway key in `.dev.vars` for local runs: **missing**, owner: build.
- The one-time setup secret for the owner's first passkey (32 random bytes, base64url), put as a
  Workers secret at deploy, handed to the owner, deleted after the first passkey: **missing**,
  owner: build.
- Two Rate Limiting binding namespace IDs (integers unique in the owner's Cloudflare account) for
  the Worker's edge limits: **missing**, owner: build; needed only at deploy.
- Network access to npm for `@modelcontextprotocol/conformance@0.2.0-alpha.12` (a pre-release;
  checked 2026-12-06: `latest` is 0.1.16, which rejects `--spec-version 2026-07-28`): **present**,
  owner: build.
- Library facts this relies on (checked 2026-12-06 by prototype under `workerd` and by reading and
  running the installed 1.4.0 source, see Plan prototypes P3 and P6):
  `@modelcontextprotocol/server` 2.4.0 `createMcpHandler(factory, { legacy: 'stateless' })` serves
  both eras on one fetch handler, builds 2026-07-28 URL elicitation with
  `inputRequired.elicitUrl(...)`, passes a thrown `UrlElicitationRequiredError` (-32042) through
  unchanged on 2025-era requests, and keeps no `initialize` capabilities in stateless legacy
  serving; `@cloudflare/workers-oauth-provider` 1.4.0 runs inside a Durable Object over a SQLite
  store shaped like its `OAUTH_KV` binding (it calls only `get` as JSON, `put` with `expiration`,
  `expirationTtl` and `metadata`, `list` reading key metadata and cursors, and `delete`),
  advertises `S256` only and `authorization_response_iss_parameter_supported`, returns `iss`,
  fetches a Client ID Metadata Document inside `parseAuthRequest`, `completeAuthorization` and
  the token endpoint's client lookup, keeps old grants on re-approval of a Client ID Metadata
  Document client by default, returns only `{ redirectTo }` from `completeAuthorization`, and
  always saves the presented refresh token as the predecessor; `@simplewebauthn/server` 14.1.0
  registers and verifies passkeys under `workerd`: **present**.
- Cloudflare facts this relies on (checked 2026-12-06 against developers.cloudflare.com):
  `wrangler dev` runs the Worker in a local `workerd` process through Miniflare with bindings,
  Durable Objects among them, simulated locally by default; `wrangler dev --local` turns off every
  remote binding and works when not logged in; `observability.logs.invocation_logs: false` turns
  off invocation logs; the Rate Limiting binding (`ratelimits`, period 10 or 60 s, approximate and
  per location) is generally available: **present** (public docs).
- MCP spec facts this relies on (checked 2026-12-06 against revisions 2026-07-28 and 2025-11-25):
  Streamable HTTP with no protocol sessions and per-request `_meta` version and capabilities;
  `server/discover`; dual-era backward compatibility with `initialize`-based 2025-11-25 and
  2025-06-18; OAuth 2.1 with PKCE `S256`; Protected Resource Metadata (RFC 9728); authorization
  server metadata (RFC 8414) or OIDC discovery; Client ID Metadata Documents (preferred) with
  Dynamic Client Registration deprecated but allowed; resource indicators (RFC 8707) and audience
  validation; `iss` in authorization responses (RFC 9207); no token passthrough; per-client consent
  for proxy servers; `InputRequiredResult` (`resultType: "input_required"`, `inputRequests`,
  integrity-protected `requestState` with principal, expiry and request binding) carrying a
  URL-mode `elicitation/create` with no `elicitationId` on 2026-07-28; error -32042 with
  `data.elicitations[]` (`mode: "url"`, `elicitationId`, `url`, `message`) on 2025-11-25;
  `cacheScope` `"public"` or `"private"`; SSRF protections from the Security Best Practices:
  **present** (public spec).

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
- 2026-12-06 · Gate (O1) · Cloudflare plan → **Workers Free**. Accepted risk: anyone can exhaust the account's 100,000 requests/day and lock the owner out until 00:00 UTC (R11); profiles stay under about 12 connections and 300 tools for the 10 ms CPU limit; a p99 above 7 ms in the live observation is the signal to upgrade.
- 2026-12-06 · Gate (O2) · Private-address guarantee → **A: refused as yugate's own DNS lookup resolves it**. Criterion 10's egress case is worded that way; the DNS-rebinding residual risk is recorded; step 11's probe records what Cloudflare's network actually reaches. (User asked for a plain explanation first; given.)
- 2026-12-06 · Gate · GitHub repo → **new public repo** under yushanwebdev (`yugate`), via the `github-me` SSH alias. Created at release (stage 5).
- 2026-12-06 · Pilot · Step 1 builder questions: rate limits 20/min per IP and route for `/register` and `/authorize`, 60/min for `/token` — **kept**; Rate Limiting namespace ids confirmed at deploy (step 11). AGENTS.md rules as the builder wrote them — **kept**.
- 2026-12-06 · Pilot · Step 2 builder questions: the `node:dns` backup resolver is not independent of DoH in workerd → **kept for now; step 11 treats a failed deployed DoH probe as a blocker needing a new decision**, not an automatic switch. Public IPv4 embedded in mapped/NAT64/6to4/Teredo IPv6 → **refused** (stricter reading of "embedded IPv4 checked"). ADR-0005's `redirect: 'error'` → `'manual'` + 200-only (workerd rejects `'error'` without a flag): **ADR wording change pending human review** (AGENTS.md rule), raised at the next gate.
- 2026-12-06 · Pilot · Step 3 builder questions: `npm run dev` moves to a `localhost` issuer (passkeys reject an IP RP ID) → **yes, done in step 4/5** with the AGENTS.md "Run the app" line. Browser sessions get a **12-hour absolute lifetime** (matches admin sessions; strengthens, so no owner gate). In-object rate limit on `/login/options` → **yes, with step 7's in-memory buckets**.
- 2026-12-06 · Pilot · Step 5 builder questions: `--api-key-header <name>` for non-Bearer API-key upstreams → **yes, small follow-up before the live check (step 11)**. product.md glossary "not in code yet" markers → **updated at the merge of steps 4 and 5**. Admin routes for grants etc. carry ids **in the JSON body** (exact-path router stays).
- 2026-12-06 · Pilot · Step 4 builder questions: `default` profile id is `'default'` (step 5 seeds it) → **confirmed**. Deleting a profile revokes its grants in the same transaction (ADR-0003) → **yes; profile deletion ships in 002**. Conformance `authorization` runs without `--scenario` → **Plan wording updated**. DCR limits (30 registrations/IP/hour, delete-on-cap of unapproved clients older than 24 h) → **kept**; the 24-hour purge alarm and revocation-cleanup retry → **assigned to step 6**.
- 2026-12-06 · Pilot · Step 6 builder questions: `yugate grant revoke` takes **exact grant ids only** (no prefixes; a prefix invites revoking the wrong grant). The grant list shows the client name cut to 40 characters and stripped of control characters, with the client id in `--json` only → **kept**. After a lost response and its one retry, the undelivered token counts as older and revokes the grant if presented → **kept**. The wrapper also refuses a `profile` parameter and any scope but `mcp`, and the alarm also ends grants past their lifetime and sweeps expired `oauth_kv` rows → **kept** (they strengthen). Until step 7, a revoked grant whose cleanup failed still passes the library's token check at `/mcp` → **step 7 closes it**.
- 2026-12-06 · Pilot · Step 7 builder questions: `src/log/logger.ts` is a shared file builders may extend (its allowlist is where new log fields go; ADR-0013 still applies) → **yes**. `Mcp-Param-*` header mirroring towards upstreams → **deferred** (no `x-mcp-header` tool in the reference server; the five checks stay baselined); upstream calls use `client.request`, not `callTool`. The egress DNS lookup may run after the authorization point (a removed connection gets one name resolution, never a request) → **accepted**. The conformance missing-scenario assertion was never seen failing → **step 10 makes it fail once**.
- 2026-12-06 · Pilot · Step 8 builder deviations: sign-in is `POST /admin/connections/signin` with `{label}` in the body → **kept** (ids in bodies). A `prefix: true` route type for `/connections/callback/<id>` and `/oauth/client/<id>.json`, matching exactly one path segment after the prefix → **accepted** (per-connection callbacks need the id in the path; the exact-path rule holds for every other route). Only a finished flow clears the `__Host-` flow cookie → **kept** (a stranger's refused request must not wipe the owner's cookie). CIMD towards an upstream is covered only by a unit case (no HTTPS local issuer) → **step 11's live check is where it is first seen for real**.
- 2026-12-06 · Pilot · Step 9 builder questions: the Signal's label `oauthfix-personal` is 17 characters, over criterion 6's 16 → **Signal (and 002) renamed to `oauthfix-home`**; the label limit stays. `requestState` sealing derives its key by HKDF from the current KEK inside `src/mcp/reconnect.ts` → **move behind an exported `deriveSubkey` in `src/crypto/` in step 10**. Reconnect tickets also require a live grant whose profile still holds the connection, and links are capped at 10 per minute per grant (plain error past it) → **kept** (they strengthen; the cap protects the Free plan's write quota).
- 2026-12-06 · Pilot · Review round 1 fixes: an OAuth connection is saved in **no profile** until `yugate connection confirm <label>` shows its tools after sign-in and the owner confirms (criterion 6); `connection add` prints the sign-in step and exits (running it inside `add` would block the e2e drivers) → **kept**. `POST /admin/connections` for OAuth returns `profiles: []` (the CLI is its only consumer; nothing deployed) → **accepted**. Upstream protocol errors are forwarded with their code and a generic message, never the upstream's text or data (prose can carry a link) → **kept**. An owner's already-begun approval uses its own budget, not a CIMD slot (criterion 13) → **kept**. `/token` refuses any repeated key, any empty client-auth parameter, a non-form body, Basic auth mixed with body client params, and `client_assertion` without `client_id` → **kept**. Retired refresh hashes are kept until the grant ends (criteria 3 and 10) → **kept; ADR-0006 wording ("eight") goes to the owner**, with the stale comment in `005-grants.ts`.
- 2026-12-06 · Pilot · Review round 2 fixes: an OAuth connection's profiles are fixed at `add` (`pending_profiles`); `confirm` needs a single-use preview token bound to generation, catalog hash and profiles, and a trigger refuses any membership for a pending connection → **kept**. The stale catalog fallback serves nothing when the KEK is missing (fail closed) → **kept**. Log fields carry `connectionId`, never the label → **kept**. `/token` parses with `formData()` and forwards only the body it re-encoded; identical repeated `resource` values pass to the library, differing ones are refused → **kept**.
- 2026-12-06 · Gate (review) · Round 3 findings → **fix R3-1, R3-2, R3-4 and R3-5 with failing-first tests, verified by the full check, no fourth review round**. R3-3 (a reused code revokes its grant before an assertion-only retry is authenticated) → **kept as is** (pilot: RFC 6749 §4.1.2 says to revoke on code reuse; the same holds on the `client_id` path).
- 2026-12-06 · Gate (review) · ADR wording → **approved**: ADR-0005's DoH lookup uses `redirect: 'manual'` with any answer but 200 refused; ADR-0006 keeps retired refresh hashes until the grant ends.
- 2026-12-06 · Gate (release) · Deploy timing → **PR first, deploy after**: the PR opens with criterion 12 pending; step 11 (account, subdomain, secrets, first passkey, live check) runs on the reviewed code with the owner.
- 2026-12-06 · Gate 6 · PR #1 → **merged by the owner's instruction ("merge it and deploy")**, both CI checks green.
- 2026-12-06 · Gate (deploy) · Hostname → **custom domain `gate.yushanweb.dev`** (the account's only zone), not workers.dev: the issuer and passkey RP ID must not change later.
- 2026-12-06 · Pilot · Step 11 tooling built on `feat/001-deploy` (probe, `--deployed`, `npm run deploy`, `docs/deploy.md`) → **kept**; the issuer and Custom Domain are passed by `npm run deploy`, not `wrangler.jsonc`, so local runs keep a loopback issuer and a bare `wrangler deploy` fails closed. Secrets are put by the owner in their own shell, so the key-encryption key never passes through an agent.
- 2026-12-06 · Gate (deploy) · Claude Desktop → **dropped from criterion 12** ("no need to worry about claude desktop"): it never reached yugate's consent page; criterion 12 is met for the other three harnesses.
- 2026-12-06 · Gate (deploy) · Speed Target missed live (cold start 435 ms against 300 ms; warm overhead p95 131 ms against 15 ms, measured from Sri Lanka, far from the Durable Object) → **tick criterion 12, record both figures, follow up in [004](004-speed-from-anywhere.md)**. 001 ships.
- 2026-12-06 · Gate (deploy) · PR #2 (deploy tooling, probe, fixed `--deployed` check) → **merge when CI is green**.

## Plan

Written by deepen on 2026-12-06 (step 3, plan); revised the same day to answer both red teams
(`docs/research/001-redteam-gpt.md`, `docs/research/001-redteam-gemini.md`; see Red team below).
Choices recorded here or in `docs/decisions/`.

### What it must do

Let the one owner give any MCP harness a single URL and, after one passkey-approved consent, let
that harness list and call exactly the tools of the profile the owner picked, while only yugate
holds and uses each connection's credential. Limits: no harness token ever leaves yugate; nothing
outside the profile is listed, called or even contacted; every outbound request passes one egress
check, and no credential follows a redirect; all state lives in one Cloudflare Durable Object,
which anonymous traffic cannot monopolise; both protocol eras on one URL.

### Shape

```
harness ──HTTPS──> Worker (edge admission: Host/Origin, path+method, body caps, bearer shape, rate limits)
                     └─> Durable Object "Gateway" (one instance, named "owner")
                          ├─ OAuthProvider (workers-oauth-provider 1.4.0) over SQLite table oauth_kv,
                          │    wrapped: /authorize gate, consent completion hook, /token pre- and post-checks (ADR-0009)
                          ├─ pages: setup, passkey sign-in, consent, CLI login, upstream sign-in, reconnect
                          ├─ admin API (CLI; admin sessions only, step-up for changes)
                          ├─ /mcp: createMcpHandler(legacy:'stateless') + low-level Server
                          │    token → grant_meta (revoked? expired? profile) → catalog lookup → [003 policy stage]
                          │    → credential (envelope decrypt, single-flight refresh, generation CAS)
                          │    → authorization point (re-check grant, membership, generation) → upstream → redact → reply
                          ├─ keyed locks, concurrency budgets, in-memory rate buckets (ADR-0010)
                          └─ egress guard: replaces globalThis.fetch; anonymous and credentialed policies (ADR-0005)
```

The Worker rejects what it can without waking the object (ADR-0010); everything else happens in
one object with strongly consistent SQLite; `agents` (`McpAgent`, deprecated) is not used.

### Choices

| # | Choice | Decision | Why (one line) | Evidence |
|---|---|---|---|---|
| Q1 | Library or hand-rolled authorization server | `@cloudflare/workers-oauth-provider` 1.4.0 inside the Durable Object on a SQLite `OAUTH_KV` adapter, **wrapped** at `/authorize`, consent completion and `/token`; the library internals yugate reads are pinned by contract tests | Keeps reviewed PKCE, CIMD, DCR, `iss` and resource binding; the wrapper adds what 1.4.0 lacks (refresh reuse detection, durable revocation, anonymous-fetch gate) | P3, P6; ADR-0001, ADR-0009 |
| Q2 | Refresh rotation | Library rotation plus yugate's rule: the just-replaced token is accepted once within 10 minutes; a second or late presentation, or any older token, revokes the grant; grant ends 30 days unused and 90 days after approval | 1.4.0 accepts the predecessor indefinitely and keeps it as predecessor, so a thief can mint tokens forever (P6); RFC 9700 §4.14.2 reuse detection | P6; ADR-0006 |
| Q3 | Workers Free or Paid | **Workers Free** (owner decision 2026-12-06, O1) | Free's daily request quota is an anonymous lockout lever; CPU cliff | P5; Red team R-M2 |
| Q4 | Conformance | Exact devDependency `0.2.0-alpha.12`, `npm ci --ignore-scripts`, run from `node_modules/.bin`; adapter, per-check baseline, allowed skips, missing-scenario and stale-entry failures; vendored reference server hash-checked | `latest` has no 2026-07-28; `npx` bypasses the lockfile | P1, P2; ADR-0008 |
| Q4b | AS coverage | Own tests for every AS behaviour plus the suite's two AS scenarios; they run in every `check-001.sh`, so a library upgrade reruns them | The suite covers no authorization server | P1 |
| Q5 | Harness protocol facts | Logged per request; recorded in Evidence by the live observation | No fetched doc states any harness's revision | — |
| Edge | Admission before the object | Worker answers 403/404/405/413 and the bare 401 challenge itself; Rate Limiting binding per client IP on `/register`, `/authorize`, `/setup`, `/cli/login`, `/token`; in-object token buckets in memory, never SQLite writes for rejections | Anonymous floods must not wake the object or write rows | Docs (rate-limit binding); ADR-0010 |
| Locks | Serialising OAuth writes | Keyed locks: per grant at `/token` (key from the presented code or refresh token), per consent handle at completion; wait at most 5 s, then 503 `temporarily_unavailable`; no global mutex | 1.4.0 fetches CIMD inside the token endpoint's client lookup (P6), so a global lock lets one slow document stall every refresh | P6; ADR-0010 |
| Authorize | Outbound fetch gate | `/authorize` without an owner browser session only checks syntax and shows passkey sign-in; `parseAuthRequest` (which fetches CIMD) runs only after sign-in. `/token` rejects a code or refresh token whose grant does not exist before the library's client lookup | Anonymous requests must cause no outbound request | P6; ADR-0010 |
| Consent | Approval binding | Library `beginConsent`/`approveConsent` (cookie-bound, single use); profile and revocation choice made first, then a one-use passkey challenge bound to SHA-256 of (consent handle, profile, client_id, redirect URI, resource, code challenge, revocation list); approval posted with `fetch()` and followed by `location.assign`, so CSP stays `form-action 'self'`; client metadata rendered as escaped text, no remote assets | Stops cross-tab swaps and lookalike-name tricks; no CSP built from client data | P6; ADR-0003 |
| Grants | Unit of approval and revocation | Every approval is its own grant; `revokeExistingGrants: false` always; grant id read from the code the library returns and cross-checked against a yugate `grantRef` stored in the grant's metadata and props; durable `grant_meta.revoked_at` checked at `/mcp` and `/token`, set before the library's cleanup, cleanup retried by the alarm | 1.4.0 keeps CIMD grants by default and revokes others best-effort after issuing the new code (P6) | P6; ADR-0003 |
| SSRF | Egress | One chokepoint with two policies. Anonymous (CIMD, PRM, AS metadata): GET only, no credential headers, redirects followed by the guard up to 3, each hop checked, headers rebuilt. Credentialed (MCP calls, token requests): `redirect: 'manual'`, any 3xx is an error, destination must equal the connection's recorded origin or token endpoint. Per hop: `https:`, port 443, normalised hostname, no IP literals or special-use names, A and AAAA by DoH all public (IPv6 only inside `2000::/3` minus special ranges; embedded IPv4 checked), CNAME chain names checked, DoH errors fail closed; streaming byte caps and timeouts by request class | A credential must never reach a host it was not issued for; libraries fetch on their own | P4; ADR-0005 |
| Store | Durable Objects and tables | One SQLite-backed DO class `Gateway`, one instance `owner`, tables below | Atomic cross-table writes; fits Free duration | P3; ADR-0001 |
| Crypto | Credentials at rest | One row per (connection, kind); AES-256-GCM with AAD `yugate/cred/v1:<connection id>:<kind>`; the data key wrapped with AES-256-GCM under the KEK with AAD `yugate/dek/v1:<connection id>:<kek id>` | KEK ID in the credential AAD broke rotation and AES-KW takes no AAD; one blob per connection could drop the client secret on refresh | P7; ADR-0004 |
| CLI | How `yugate` authenticates | Loopback sign-in: CLI binds `127.0.0.1:<port>` first, opens `/cli/login` (port `^[0-9]{4,5}$` in 1024–65535, URL built and asserted `http://127.0.0.1:<port>/callback`), passkey assertion on a page that shows the port, one-time code (60 s, S256, bound to the browser session) redeemed for an admin session (15 min idle, 12 h absolute, `auth_at`); reuse revokes the session; session kept in a 0600 file in a 0700 directory | Admin and harness credentials stay disjoint; a stray local listener cannot mint a session | ADR-0002 |
| Names | Tool-name prefix | `<label>__<tool>`; exposed names `^[A-Za-z0-9_-]{1,48}$`; too long or colliding → cut + `_` + hex of SHA-256(upstream name), lengthened 6 → 8 → 10 until unique in the connection; the mapping is stored and sticky | A six-hex suffix can collide; reordering must never remap a name | ADR-0007 |
| Eras | Dual protocol on one URL | `createMcpHandler(factory, { legacy: 'stateless' })`, low-level `Server` per request with `tools/list` and `tools/call`; GET/DELETE → 405; yugate's Host/Origin check | Both eras answered (P2) | P2 |
| Reconnect | URL elicitation per era | 2026-07-28: `inputRequired({ inputRequests: { reconnect: inputRequired.elicitUrl(...) }, requestState })` when the request's `_meta` declares URL elicitation; 2025-11-25: yugate throws `UrlElicitationRequiredError` when the grant's remembered `initialize` declared it; else a plain error. `requestState` is AES-GCM sealed with grant, connection, tool digest and 10-min expiry | Stateless legacy instances know no `initialize` capabilities (P8) | P8; ADR-0011 |
| Upstream | Client side | SDK `Client` per (connection, generation) in memory, credential injected per request through yugate's credentialed `fetch`; per-invocation progress tokens; requests built from scratch; upstream input requests → error | Warm calls cost one round trip; progress cannot cross calls | ADR-0012 |
| Upstream auth | Signing in to upstream servers | Per-connection callback `/connections/callback/<connection id>` (and per-connection CIMD document `/oauth/client/<connection id>.json` when used); flow row bound to connection, generation, issuer, token endpoint, client registration, resource; `state` hashed, PKCE verifier encrypted and deleted on use; `iss` required when advertised, must match when present; started from the CLI by a single-use ticket and a passkey check | A shared callback cannot stop mix-up without `iss`; a hashed verifier cannot be redeemed | ADR-0012 |
| Profile | Binding a grant to a profile | Chosen only on the consent page; in the grant's encrypted props and in `grant_meta`, both checked on every request; scope always exactly `mcp` | Client-controlled parameters never widen reach | ADR-0003 |
| Telemetry | Logs | `console.*` replaced at module load by an allowlisted structured logger; library `onError` set to it with codes only; top-level error boundary; `observability.logs.invocation_logs: false` | 1.4.0 writes CIMD failures and errors with `console.warn` (P6); invocation logs carry callback URLs with codes | P6; ADR-0013 |
| Tokens | Lifetimes | Access token 1 h; grant idle 30 days (`refreshTokenIdleTTL`), absolute 90 days (yugate); consent needs a passkey each time | Revocation is immediate anyway | P3, P6 |

**Storage layout** (DO SQLite, schema version in `meta`):
`oauth_kv(k PK, v, exp, meta)` (the library's clients, grants, hashed tokens and codes);
`grant_meta(grant_id PK, grant_ref UNIQUE, client_id, profile_id, client_name, redirect_uri,
registration 'cimd'|'dcr', created_at, last_seen_at, last_tool_ok_at, rotated_at,
predecessor_used, revoked_at, revoke_reason, cleanup_done_at)`;
`retired_refresh(grant_id, token_hash, retired_at, PK both)` (last 8 per grant);
`client_caps(grant_id PK, protocol_version, url_elicitation, updated_at)`;
`passkeys(cred_id PK, public_key, counter, transports, backed_up, label, created_at, last_used_at)`;
`challenges(id PK, purpose, challenge, binding_hash, bound_cookie_hash, expires_at)`;
`setup(id=1, consumed_at)`; `browser_sessions(token_hash PK, created_at, last_used_at, auth_at,
expires_at)`; `admin_sessions(token_hash PK, kind 'cli'|'panel', created_at, last_used_at, auth_at,
expires_at, from_code_hash)`; `cli_logins(code_hash PK, code_challenge, port, state_hash,
browser_session_hash, expires_at, used_at)`; `profiles(id PK, name UNIQUE)` with `default` seeded;
`profile_connections(profile_id, connection_id, PK both)`; `connections(id PK, label UNIQUE,
upstream_url, auth_kind 'oauth'|'api_key'|'none', status, generation, issuer,
authorization_endpoint, token_endpoint, registration 'pre'|'cimd'|'dcr', oauth_client_id,
token_auth_method, redirect_uri, resource, api_key_header, trust_ack_at, created_at)`;
`credentials(connection_id, kind 'access_token'|'refresh_token'|'client_secret'|'api_key',
generation, kek_id, dek_iv, wrapped_dek, iv, ciphertext, expires_at, updated_at, PK both)`;
`tool_catalog(connection_id, upstream_name, exposed_name, definition_json, definition_sha256,
fetched_at, PK(connection_id, upstream_name), UNIQUE(connection_id, exposed_name))` (003 adds
`approved_sha256` and policy tables); `upstream_flows(state_hash PK, connection_id, generation,
issuer, token_endpoint, oauth_client_id, redirect_uri, resource, verifier_iv, verifier_ct,
browser_cookie_hash, expires_at, used_at)`; `tickets(ticket_hash PK, purpose 'signin'|'reconnect',
connection_id, grant_id, generation, expires_at, used_at)`; `settings(key PK, value)` (003's kill
switch). Rate buckets, locks, concurrency counters and the DoH cache live in memory only. An alarm
sweeps expired rows, finishes revocation cleanups, and deletes Dynamic Client Registration clients
older than 24 hours that no grant references.

### Steps

Build order. Each step ends in a check that passes or fails. Steps marked ∥ touch disjoint
directories and can run at the same time. Paths are proposals for the builder. Each area exports
its own routes and `src/gateway.ts` mounts them, one line per area, so that file is the only one
parallel builders share. Every check is a case in `scripts/check-001.sh` with its criterion in
`scripts/check-001/criteria.tsv` (see Criteria coverage).

1. **Skeleton, edge admission, discovery** (criteria 1, 5, 13). `src/worker.ts`, `src/gateway.ts`,
   `src/db/`, `src/oauth/provider.ts`, `src/log/`, `wrangler.jsonc`, `scripts/`, `package.json`:
   Worker edge checks (Host, Origin, path and method allowlist, body caps 1 MB at `/mcp` and
   16 KB elsewhere, `/mcp` without a bearer of the library's token shape → the 401 challenge built
   in the Worker), Rate Limiting bindings (skipped when unbound); `Gateway` DO, migrations; the
   `oauth_kv` adapter on synchronous SQLite (`get` as JSON, `put` with `expiration`,
   `expirationTtl` and `metadata`, `list` with prefix, limit, cursor and key metadata, `delete`);
   `OAuthProvider` mounted with resource `<issuer>/mcp`, scope `mcp`, CIMD and DCR on,
   `global_fetch_strictly_public`; allowlisted logger replacing `console.*`, library `onError`,
   top-level error boundary, `invocation_logs: false`; exact pins, `npm ci --ignore-scripts`,
   conformance as a devDependency; Vitest with `@cloudflare/vitest-pool-workers`;
   `scripts/check-001.sh` running the stages that exist, with `criteria.tsv`. Check: adapter
   contract tests (absolute and relative expiry, metadata round trip in `list`, paging past 1,000
   keys); library-contract tests of ADR-0009 (code and token shape `owner:<grantId>:<secret>`,
   grant key, `refreshTokenId`/`previousRefreshTokenId` as SHA-256 hex, `completeAuthorization`
   result keys); unauthenticated `POST /mcp` gets 401 with `resource_metadata` and the object's
   request counter stays 0; foreign Host or Origin gets 403 on `/mcp`, `/token` and `/register`;
   PRM and AS metadata; `conformance authorization --scenario authorization-server-metadata-endpoint`
   passes; a thrown error inside the object yields a generic 500 and one allowlisted log line.
2. **Egress guard** ∥ 3 ∥ F (criterion 10, egress cases). `src/egress/`: global `fetch` replaced
   at module load (the original kept only for the DoH URL); anonymous and credentialed policies;
   hostname normalisation (lower case, one trailing dot removed, IDNA by the URL parser), port 443,
   no userinfo or IP literals, special-use names, own host; DoH client (`redirect: 'error'`,
   status 0, not truncated, at least one answer, CNAME chain names checked, 3 s timeout,
   LRU of 512 names, min(TTL, 300 s), no caching of errors or TTL 0); IPv4 RFC 6890 ranges, IPv6
   allowed only in `2000::/3` minus `2001::/23`, `2001:db8::/32`, `2002::/16`, `3fff::/20`, with
   embedded IPv4 (mapped, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4, Teredo) checked;
   streaming byte caps (64 KB metadata and DoH, 64 KB token responses, 2 MB a `tools/list` page,
   4 MB a tool result, 24 MB buffered across the object); timeouts by class (10 s discovery and
   token; tool calls 10 s to first byte, 60 s idle, 300 s total); a second resolver backend on
   `node:dns` behind the same interface; the dev mapping of exact `https://*.test` origins and the
   fixture DoH URL to loopback ports, honoured only with a loopback issuer (500 to everything
   otherwise). Check: a table of at least 60 URLs and DoH answers where every refused case makes no
   request to its target; two-origin redirect cases (a credentialed request to `keyfix.test`
   answered 307 to `elsewhere.test` → error and zero requests recorded at `elsewhere.test`; an
   anonymous metadata GET redirected there → followed and the recorded request has no
   `Authorization` or `Cookie`); a chunked 200 MB body aborted at its cap; a test that
   `globalThis.fetch` is the guard after module load; a lint rule forbidding `cloudflare:sockets`.
3. **Owner passkeys and browser sessions** ∥ 2 ∥ F (criterion 2). `src/passkeys/`, `src/pages/`:
   setup page (secret by POST body only, `no-store`, timing-safe compare, 5 tries per 15 minutes
   per client IP and 100 an hour overall, in memory); setup completion re-checks in the same
   transaction that `setup.consumed_at` is empty and no passkey exists, stores the passkey, sets
   `consumed_at`, deletes pending setup challenges; setup answers 410 once `consumed_at` is set or
   a passkey exists, and 503 when no passkey exists and the secret is unset; sign-in with
   discoverable credentials, `userVerification: required`, RP ID = issuer host, single-use 5-min
   challenges bound to a `__Host-` pre-auth cookie, creating a browser session (`__Host-yg_b`,
   15 min idle, accepted only by pages); add-passkey needing `auth_at` under 5 minutes; every
   browser POST requires `Origin` equal to the issuer and `Sec-Fetch-Site: same-origin` when sent;
   pages ship `@simplewebauthn/browser` same-origin under `default-src 'none'` with
   `frame-ancestors 'none'`. Check: Playwright with a virtual authenticator: setup works once,
   then 410; two setup completions racing store exactly one passkey; a wrong secret is limited for
   that IP and not for another; sign-in works; adding a second passkey works after a fresh sign-in
   and is refused when stale or without one; bogus signature, user verification off, wrong origin,
   replayed challenge and a cross-origin POST are each refused.
F. **Fixtures** ∥ 2 ∥ 3. `test/fixtures/`: `oauthfix`, `keyfix`, `cimdfix`, `elsewhere` (records
   only), `dohfix`, the vendored conformance reference server with `SOURCE`, canary secrets
   generated per run, as listed in Needs, each with a control API to hold and release responses.
   Check: each fixture's own smoke test; recorders' output is machine-readable; `SOURCE` hashes
   verify.
4. **Harness authorization: authorize, consent, completion** ∥ 5, after 1–3 (criteria 3, 4, 10
   authorization cases). `src/oauth/authorize.ts`, `src/consent/`: `/authorize` without a browser
   session checks syntax only and shows sign-in (no `parseAuthRequest`, so no outbound request);
   with one, `parseAuthRequest` (errors → 400, never a redirect), `describeConsent`,
   `beginConsent`; consent page (escaped text, CIMD host or "self-declared" for DCR, exact
   redirect URI, other active grants of the same client ID with revoke checkboxes, checked by
   default for DCR and unchecked for CIMD, profile picker with `default` preselected and nothing
   taken from request parameters); bound challenge; passkey assertion; `approveConsent`;
   `completeAuthorization` with `revokeExistingGrants: false`, `scope: ['mcp']`, props
   `{ profileId, grantRef }`, metadata `{ grantRef }`; grant id from the returned code checked
   against the stored grant's `grantRef`, then one transaction inserts `grant_meta` and sets
   `revoked_at` on the chosen old grants before the JSON `{ redirectTo }` is sent; per-handle lock;
   CIMD concurrency budget of 4; DCR per-IP limit and a cap of 100 unapproved clients. Check:
   modern client (CIMD at `https://cimd.test/modern.json`, verifying local CIMD under `workerd`
   first) and legacy client (DCR) get tokens for their chosen profiles; anonymous `/authorize`
   with a slow CIMD URL → zero `cimdfix` requests; cross-tab challenge swap, foreign-origin POST,
   HTML in `client_name`, CIMD document changed between parse and approval each refused or shown
   as text; two installations sharing one CIMD client ID hold two grants; a re-approval with the
   revoke box checked leaves the old grant's access token refused before the new code is
   redeemable; framed consent blocked; `scope=mcp profile:personal` ignored; redirect URI mismatch
   400; the `conformance authorization` suite, run without `--scenario` because the pinned suite
   cannot run `authorization-code-grant` alone, passes when driven by Playwright.
5. **Admin sessions, CLI, profiles, API-key connections, envelope crypto** ∥ 4, after 1–3
   (criteria 6, 7). `src/admin/`, `src/crypto/`, `cli/`: CLI loopback login as in Choices; admin
   API (bearer admin session only; harness tokens refused; changing calls need `auth_at` within
   10 minutes, else 401 `step_up_required`); `yugate login`, `profile create|list|add|remove`,
   `connection add <label> <url> [--profile p]… [--api-key-stdin | --no-auth] [--yes]` (shows
   discovered tools and the other connections of the joined profiles and asks to confirm),
   `connection list`; label rules; envelope module per ADR-0004. Check: CLI integration tests
   against the local gateway; an MCP token at the admin API and an admin session at `/mcp` both
   get 401; malformed ports (`80@evil.test`, `0`, `65536`, `abc`), wrong verifier, expired code,
   reused code (and its session then 401) and stale step-up are refused; the session file is 0600
   in a 0700 directory and refused if wider; label edge cases (`a`, 16 and 17 chars, `-a`, `a--b`,
   uppercase, existing); rewrap k1 → k2 leaves ciphertext unchanged and decryptable; a swapped
   `kek_id` label, a ciphertext copied to another connection and a whole record copied to another
   connection each fail; a missing KEK fails that connection closed with the key ID named; no
   canary in SQLite plaintext after adding `keyfix`.
6. **Token endpoint wrapper, revocation, grant commands** after 4–5 (criteria 3, 10 token cases).
   `src/oauth/token.ts`, `src/oauth/grants.ts`, `src/admin/grants.ts`, `cli/grant.ts`: `/token`
   pre-check under the per-grant lock (shape, grant exists, `grant_meta` present, not revoked,
   under 90 days; refresh reuse rule of Choices Q2 using `retired_refresh`), the library call,
   post-check (still not revoked; rotation recorded); durable revocation (`revoked_at` first, then
   the library's `revokeGrant`, alarm retries until no `token:owner:<grantId>:` key and no grant
   key remain); `yugate grant list [--json]` and `yugate grant revoke <id>`, admin API
   `GET /admin/grants` and `DELETE /admin/grants/<id>`. Check: the refresh matrix (predecessor
   once within 10 min accepted; second time revokes; after 10 min revokes; older token revokes; a
   thief using the predecessor and the harness then using its current token revokes the grant and
   both lose access; a lost response retried works); absolute lifetime with an injected clock;
   code reuse revokes the first tokens; `resource` change and another profile refused; revoking
   one of two installations sharing a CIMD client ID leaves the other working; an injected adapter
   failure half-way through cleanup still leaves access and refresh refused and the alarm finishes;
   a grant with 1,001 access tokens revoked with none left; `yugate grant revoke` twice is
   harmless.
7. **Gateway core** after 6 (criteria 5, 8, 9, 13). `src/mcp/`: dual-era handler; per request:
   token → `grant_meta` (revoked, 90 days, `grant_ref` and profile matching props; else 401) →
   catalog lookup in the profile → credential → authorization point (grant not revoked,
   connection still in the profile, generation unchanged) immediately before dispatch; calls
   already dispatched when a connection leaves the profile finish; `client_caps` recorded at each
   2025-era `initialize`; catalog per connection (upstream `ttlMs` or 60 s; last good catalog
   served up to 24 h when an upstream fails, else omitted and logged) with sticky exposed names,
   description prefix, character stripping and 4 KB cap, forwarded fields only `name`, `title`,
   `description`, `inputSchema`, `outputSchema`, `annotations`; `tools/list` with `cacheScope:
   "private"`, `ttlMs: 0`; `tools/call` refused when its serialised arguments contain the presented
   bearer token; per-invocation upstream progress tokens; redaction of every credential of the
   connection in five forms from results, `structuredContent`, errors, progress and definitions;
   resource content replaced by a text note; concurrency budgets (32 calls, 4 cold catalog fetches,
   fan-out of 12 connections); `Server-Timing` on JSON responses only; metadata-only log. Check:
   end-to-end with `keyfix` in two profiles for all three revisions (exact sets, out-of-profile
   call refused with zero fixture requests, removal then list and call); a barrier holds a
   credential refresh while the connection is removed from the profile, then the call is refused
   with no upstream request; two concurrent slow calls each get only their own progress; canaries
   in a description, progress message, SSE event, structured content and error are redacted in
   every encoding; a call carrying the gateway token in an argument is refused with nothing
   recorded; name-mapping tests (48 chars, `.`, collisions needing 8 hex, reordering keeps names);
   availability: with 4 hung CIMD fetches and 20 streaming calls the owner's sign-in, an approval
   and a revoke each answer within 2 s; the conformance runs of Signal step 1 pass with the
   baseline.
8. **OAuth upstream connections** after 7 (criteria 6, 9, 10 upstream cases). `src/connections/`:
   discovery through the SDK client's OAuth helpers with the anonymous policy; registration order
   pre-registered client (`--oauth-client-id`, secret from stdin, stored as its own credential
   row) → yugate's per-connection CIMD document when the upstream supports it and the issuer is
   HTTPS → DCR with the per-connection callback → error; non-secret OAuth metadata stored on
   `connections`; `yugate connection signin <label>` posts to `/admin/connections/<id>/signin`
   (admin session) for a single-use 5-min ticket URL, the ticket page shows label and upstream URL
   and needs a passkey assertion, then sets a `__Host-` flow cookie and redirects upstream;
   callback per connection checks cookie, `state` (hashed, single use, 10 min), connection and
   generation, `iss` (required when advertised, equal when present); verifier decrypted and
   deleted on use; token requests with the credentialed policy to the recorded token endpoint;
   single-flight refresh per (connection, generation) that refreshes only when the failing token
   is still current, and writes only if the generation is unchanged (compare-and-set); an upstream
   `invalid_grant` marks `needs_signin`. Check: Signal step 2's two accounts on one upstream; a
   callback replayed, from another browser, on the other connection's path, with a wrong `iss`
   and with no `iss` while advertised are all refused; a flow finished after the object restarts
   (verifier persisted) succeeds; a refresh held by a barrier until after a re-sign-in is
   discarded; two concurrent 401s cause one upstream refresh and the fixture's strict single-use
   refresh token is never presented twice; a token endpoint answering 307 to `elsewhere.test`
   gets no request there.
9. **Reconnect elicitation** after 8 (criterion 11). `src/mcp/reconnect.ts`, `src/pages/reconnect`:
   per ADR-0011; reconnect ticket (single use, 10 min, bound to connection, grant and generation)
   reusing step 8's sign-in page. Check: the era matrix (2026-07-28 with and without URL
   elicitation in `_meta`; 2025-11-25 with and without it at `initialize`; 2025-06-18) gives the
   URL request, -32042 or the plain error with the command; the `personal` client calling an
   `oauthfix-work` tool gets "unknown tool" and no link; a used ticket, a ticket for another
   connection and a modified `requestState` are refused; the retry after reconnect returns the
   account.
10. **Full signal** after 9. `scripts/check-001.sh` runs fixtures, gateway, CLI setup and Signal
    steps 1–7 in order and stops at the first failure; the secret scan reads every response body,
    log line, fixture recording and `.wrangler/state` file. Check: `scripts/check-001.sh` exits 0,
    twice in a row from a clean state, and the coverage step reports every criterion except 12.
11. **Deploy and live observation** after 10, needs the owner (criterion 12). First a throwaway
    probe Worker (`scripts/egress-probe/`, deleted afterwards) records from the deployed network:
    whether a DoH `fetch` to `https://cloudflare-dns.com/dns-query` works (else yugate switches to
    the `node:dns` backend), and what an unguarded `fetch` does for hostnames that resolve to
    loopback, RFC 1918 and link-local addresses (the evidence for the O2 decision, option A). Then
    secrets (`YUGATE_KEK_K1` in `secrets.required`; `YUGATE_SETUP_SECRET` put, not required),
    custom domain, Rate Limiting namespace IDs, setup secret handed to the owner, owner registers
    the passkey, `wrangler secret delete YUGATE_SETUP_SECRET`, GitHub connection, the four
    harnesses. Check: `scripts/check-001.sh --deployed https://<subdomain>` exits 0 and the
    Signal observation passes, with its Evidence recorded.

### Criteria coverage

Every criterion has a case in `scripts/check-001.sh` (R-M12):

| Criterion | Signal step | Built and first checked in Plan step |
|---|---|---|
| 1 discovery | 1 (AS metadata scenario), 3 (401 challenge) | 1 |
| 2 passkeys, setup, add passkey | 2 (sign-in), 3 (setup and add-passkey cases) | 3 |
| 3 consent, tokens, refresh, grants | 2, 3 (consent and token cases) | 4, 6 |
| 4 CIMD and DCR | 2 (modern CIMD, legacy DCR) | 4 |
| 5 eras, Host/Origin | 1, 2 (three revisions), 3 | 1, 7 |
| 6 CLI, connections, crypto, refresh | 2 (setup through the CLI, two accounts), 3, 5 (scan) | 5, 8 |
| 7 profiles | 2 (two profiles, removal and re-add) | 5 |
| 8 tool list and names | 1, 2 | 7 |
| 9 calls, redaction, progress | 2 (calls, progress), 3 (redaction), 5 (scan) | 7 |
| 10 attacks | 3 | 2–9 |
| 11 reconnect | 2 (reconnect), 3 (link misuse) | 9 |
| 12 deployed, four harnesses | `--deployed` mode and the observation | 11 |
| 13 availability | 4 | 1, 7 |

### Outside check

- The MCP conformance suite (another party's code) against the gateway in both eras, and its
  authorization-server scenarios against yugate's AS (Signal step 1).
- Real harnesses built by Anthropic, OpenAI and Google connecting to the deployed gateway
  (Signal observation), which also tests the consent page with a hand-pasted code (Antigravity).
- The secret scan and fixture request recorders: the fixtures, not yugate, report what reached
  them, so "no request made" is observed from outside the gateway.
- The deployed egress probe (step 11): Cloudflare's network, not yugate's code, shows what an
  unguarded fetch can reach.
- Cross-review by another vendor's model (pilot step 7) against this plan's Risks list.

### Target

Raised beyond what was asked (nothing on speed or revocation was asked):

- Gateway-added latency per warm `tools/call` (Server-Timing `total` minus `upstream`, JSON
  responses): p95 ≤ 10 ms locally (Signal step 6) and p95 ≤ 15 ms deployed for a client near the
  Durable Object's location, measured by `check-001.sh --deployed` over 200 calls. Takes: one DO
  hop, cached upstream client and catalog, no per-request JSON-schema compilation, no KV.
- CPU per MCP request: p99 ≤ 5 ms deployed (Workers observability), so the Free plan stays
  possible. Takes: the same, plus catalog cache so `tools/list` is a local read.
- Revocation: the very next request after a revoke fails (no propagation window), also when the
  library's cleanup fails; 003's kill switch inherits this. Takes: tokens and `grant_meta` checked
  in the DO.
- Owner actions under load: sign-in, approval and revoke each ≤ 2 s while four CIMD fetches hang
  and twenty calls stream (criterion 13). Takes: keyed locks, budgets, edge admission.
- Tool names ≤ 48 characters (asked: valid MCP names, ≤ 128).
- Cold start (first request after the object is evicted): gateway-added ≤ 300 ms, measured by
  `check-001.sh --deployed` after 15 idle minutes.

### Risks (red team: OAuth and MCP attacker, SSRF attacker, credential thief, hostile client)

| # | Attack | Cover | Test |
|---|---|---|---|
| R1 | Confused deputy: a DCR client named "Claude Code", or a lookalike CIMD document, with the attacker's redirect URI | Consent shows redirect URI, CIMD host or self-declared marker as escaped text; https or loopback redirect only (loopback any port, RFC 8252 §7.3); passkey bound to the exact consent; no remembered consent | Step 4 |
| R2 | Token passthrough or audience confusion between `/mcp`, the admin API, pages and upstreams | Three separate session kinds (ADR-0002); library audience check; upstream requests built from scratch; gateway token in arguments refused | Steps 5, 7; secret scan |
| R3 | Profile escalation by naming another profile's tool, or a profile in `scope`/params | Grant bound to profile in props and `grant_meta`; lookup only in the profile's catalog; scope fixed to `mcp`; authorization point before dispatch | Steps 4, 7 |
| R4 | Credential leak through upstream echo, catalog, progress, logs or errors | Redaction in five forms on every forwarded field; allowlisted logger, library `onError`, error boundary, invocation logs off. Residual: an upstream that disguises its own credential another way | Steps 1, 7; secret scan |
| R5 | SSRF via upstream URL, CIMD URL, upstream metadata or a redirect | Egress guard on every hop; anonymous fetches only after owner sign-in. Residual: see "Residual SSRF risk" (O2, decided as option A) | Steps 2, 4, 11 |
| R6 | Login CSRF: attacker's upstream account attached to the owner's connection | `state` hashed, single use, bound to a `__Host-` cookie, PKCE, flow started only after a passkey check | Step 8 |
| R7 | Mix-up between upstream authorization servers | Per-connection callback path; flow bound to issuer and token endpoint; `iss` required when advertised | Step 8 |
| R8 | First-passkey takeover, or setup locked out by scanners | Setup secret (256-bit), consumed transactionally, gone forever after; per-IP limit with a global ceiling; secret deleted after use | Steps 3, 11 |
| R9 | Passkey phishing or replay | Origin and RP ID binding, user verification, single-use challenges bound to purpose and content | Steps 3, 4 |
| R10 | Stolen refresh token | Rotation, one retry within 10 min, reuse revokes the grant, 30-day idle and 90-day absolute expiry, hashed storage, immediate revoke | Step 6 |
| R11 | DCR, sign-in or CIMD flooding fills storage, burns quota or locks the owner out | Edge admission, rate limits without storage writes, unapproved-client cap and purge, no anonymous CIMD fetch. Residual on Free, **accepted by the owner** (O1, 2026-12-06): the account's daily request quota; profiles stay under about 12 connections and 300 tools; a p99 above 7 ms is the signal to upgrade | Steps 1, 4, 7 |
| R12 | Clickjacking the consent page | `frame-ancestors 'none'`, `X-Frame-Options: DENY` | Step 4 |
| R13 | DNS rebinding against a local run; Host spoofing | Host and Origin check at the edge | Step 1 |
| R14 | Upstream response bombs | Streaming byte caps per request and per object, timeouts by class, catalog caps | Steps 2, 7 |
| R15 | Dev mapping or fixture resolver left on in production | Honoured only with a loopback issuer; non-loopback issuer with it set → 500 | Step 2 |
| R16 | KEK theft or Cloudflare account takeover | KEK only in Workers secrets; envelope with AAD. Residual: account takeover is total (hardware key in Needs); after a KEK exposure, rotation alone is not enough, upstream credentials must be replaced (ADR-0004) | Step 5 |
| R17 | Library bug or supply-chain change | Exact versions, lockfile, `npm ci --ignore-scripts`, conformance from the lockfile, vendored server hash-checked, library-contract tests and the whole check on every upgrade | Steps 1, 10 |
| R18 | Concurrent refresh, redemption, revocation or reconnect racing inside the DO | Keyed locks; durable revocation marker; generation compare-and-set; single-flight refresh with token check; interleavings tested with fixture barriers | Steps 6, 7, 8 |
| R19 | Malicious upstream tool descriptions steering the harness to other tools in the profile | Partial: label prefix, invisible-character stripping, 4 KB cap, confirmation at `connection add` showing co-members; no upstream input requests forwarded. Residual: text injection itself (product non-goal; 003 pins definitions) | Steps 5, 7 |
| R20 | A credential follows a redirect to another host | Credentialed policy never follows redirects; destination pinned to the connection's origin or token endpoint | Steps 2, 8 |
| R21 | Re-approval leaves an old profile's grant alive | Per-approval grants, revoke choice on the consent page, `yugate grant revoke`, durable marker | Steps 4, 6 |
| R22 | Reconnect link or `requestState` replayed or retargeted | Single-use tickets bound to connection, grant and generation; sealed `requestState` with expiry | Step 9 |
| R23 | Local process steals the CLI login | Strict port, fixed loopback URL, passkey on the login page showing the port, 60 s single-use code, reuse revokes; session file permissions | Step 5 |

**Residual SSRF risk.** Workers give code no DNS API and no way to connect to a checked IP, so the
DoH answer and the runtime's own lookup can differ (DNS rebinding between check and connect).
Cloudflare documents no connection-time private-address block (two community questions from
November and December 2026 have no answer). What is left: a hostname that answers public to DoH
and private to the runtime within the cache window, reaching whatever Cloudflare's egress can
reach. Step 11's probe records that reach. The owner decided O2 as option A (2026-12-06):
criterion 10 states the guarantee for the address yugate's own DoH lookup resolves, and the
rebinding gap above is the recorded residual risk.

### Red team

Both reports were answered on 2026-12-06. Library claims were checked by reading and running the
installed `@cloudflare/workers-oauth-provider` 1.4.0 and `@modelcontextprotocol/server` 2.4.0
(P6, P8).

| ID | Severity | Verdict | Where covered |
|---|---|---|---|
| R-G1 | High | Fixed | Choices SSRF; step 2 two-origin cases, step 8 token-endpoint redirect; criterion 10 egress; ADR-0005 |
| R-G2 | High | Fixed (confirmed by P6: predecessor replayed 3 times, successor then refused, expiry slid) | Choices Q2; step 6 refresh matrix; criterion 3, 10; ADR-0006, ADR-0009 |
| R-G3 | High | Fixed (confirmed by P6) | Choices Grants; steps 4, 6; criterion 3; ADR-0003 |
| R-G4 | High | Partly fixed: DoH hardened and fail-closed, deployed probe; the guarantee is option A of O2 (owner decision 2026-12-06) | Step 2, step 11; Residual SSRF risk; ADR-0005 |
| R-G5 | High | Fixed | Choices Consent; step 4 checks; criterion 3, 10; ADR-0003 |
| R-G6 | High | Fixed | Choices Upstream auth; step 8; criterion 10 upstream sign-in; ADR-0012 |
| R-G7 | High | Fixed | Shape; step 7 (authorization point, progress tokens, private cache scope), step 8 (generation compare-and-set, lost refresh); ADR-0012 |
| R-G8 | High | Fixed, with the stated limit for disguised echoes | Choices Telemetry; steps 1, 7; criterion 9; Signal step 5; ADR-0013 |
| R-G9 | High | Fixed | Choices Edge, Locks, Authorize; steps 1, 4, 7; criterion 13; ADR-0010 |
| R-G10 | Medium | Fixed | Steps 3, 5; criterion 2, 10 owner sign-in; ADR-0002 |
| R-G11 | Medium | Fixed (P7) | Choices Crypto; step 5; criterion 6; ADR-0004 |
| R-G12 | Medium | Fixed (confirmed by P8: stateless legacy holds no capabilities) | Choices Reconnect; steps 7, 9; criterion 11; ADR-0011 |
| R-G13 | Medium | Fixed | Signal steps 1, 2 (2025-06-18 client), `--deployed`; steps 1, 10, 11; Target; ADR-0008 |
| R-G14 | Medium | Partly fixed: provenance, stripping, confirmation, sticky names; text injection stays a product non-goal | Choices Names; steps 5, 7; criterion 8; R19; ADR-0007 |
| R-M1 | Critical | Fixed (P7); its `getWithMetadata` aside does not apply | Choices Crypto; step 5; ADR-0004 |
| R-M2 | Critical | Fixed (confirmed by P6: CIMD fetched inside `parseAuthRequest`); quota exposure accepted by the owner on Free (O1, R11) | Choices Edge, Authorize; steps 1, 4; criterion 10, 13; ADR-0010 |
| R-M3 | High | Fixed | Choices SSRF; step 2; ADR-0005 |
| R-M4 | High | Fixed, except: rejected that the adapter needs `getWithMetadata` (1.4.0 calls only `get`, `put`, `list`, `delete`, P6) and that `clientRegistrationTTL` would expire approved DCR clients after 24 h (the default is 90 days with renewal; yugate never sets 24 h, the alarm purges only unreferenced clients) | Choices Grants; steps 1, 4, 6; criterion 3; ADR-0003, ADR-0009 |
| R-M5 | High | Fixed | Choices Upstream auth; step 8; ADR-0012 |
| R-M6 | High | Fixed (Keychain declined: storing via `security -w <value>` exposes the token in the process list; a 0600 file in a 0700 directory is used instead) | Choices CLI; step 5; criterion 10; ADR-0002 |
| R-M7 | High | Fixed | Choices Locks, SSRF timeouts; steps 2, 7, 8; ADR-0010 |
| R-M8 | Medium | Fixed | Step 3, step 11; criterion 2, 12 |
| R-M9 | Medium | Fixed | Choices Consent; steps 3, 4, 9; ADR-0002 |
| R-M10 | Medium | Fixed | Steps 1, 7; Signal step 5; ADR-0013 |
| R-M11 | Medium | Fixed: (1) dev HTTPS mapping for CIMD and fixtures, checked first in step 4; (2) MRTR shape read from the spec and SDK (P8); (3) deployed DoH probe and `node:dns` backend; (4) devDependency, never `npx` | Signal; steps 2, 4, 9, 11; ADR-0005, ADR-0008, ADR-0011 |
| R-M12 | Medium | Fixed | Criteria coverage; Signal steps 2, 4, 7; step 10 |
| R-M13 | Low | Fixed | Step 7; criterion 8; R19 |

CIMD multi-device semantics (R-M4 and R-G3 together): each approval is its own grant with its own
ID, which is the unit of revocation, and a durable marker makes revocation immediate. This keeps
Gemini's per-installation grants and GPT's exact-ID revocation; they do not conflict. Revoking all
grants of a CIMD client ID at once was rejected because every installation of Claude Code shares
one, so approving a laptop would log out a desktop.

### Questions for the owner

- **O1 · Cloudflare plan (money). Decided 2026-12-06: Workers Free** (see Decisions). Accepted
  residual R11: the account's daily request quota can lock the owner out until 00:00 UTC. The
  10 ms CPU and 50-subrequest limits keep a profile under about 12 connections and 300 tools; a
  p99 above 7 ms in the live observation is the signal to upgrade. The Rate Limiting binding page
  names no plan restriction (2026-12-06); if it turns out unavailable on Free, the Worker skips it
  and in-object limits remain.
- **O2 · Private-address guarantee (security). Decided 2026-12-06: option A** (see Decisions).
  Criterion 10 states the guarantee for the address yugate's own DoH lookup returns; the
  DNS-rebinding gap between that lookup and Cloudflare's connection is recorded in the Residual
  SSRF risk note; step 11's probe records what Cloudflare's network actually reaches. Options B
  (pinned-address transport) and C (criterion as written) were not chosen.

### Fields brought in

- **Distributed systems (consistency and concurrency).** KV's eventual consistency moved the
  library to DO SQLite; the red team's interleavings (refresh after reconnect, removal during a
  refresh, revocation during cleanup) added keyed locks, generation compare-and-set and an
  authorization point before dispatch. Changed the design.
- **Key management.** Envelope encryption with key IDs and AAD on immutable identifiers; the data
  key wrapped with AES-GCM so its KEK ID is authenticated. Changed the design.
- **Network security (SSRF).** One chokepoint with anonymous and credentialed policies. Changed the
  design.
- **Performance and availability engineering.** Measured CPU (P5); admission before the object,
  budgets and no global lock (criterion 13). Changed the design and set the Target.
- **Observability and privacy.** The library and the platform log on their own; allowlisted
  logger and invocation logs off. Changed the design.
- **Attacking field: red team (OAuth/MCP attacker, two outside reviewers).** Found R1–R23; added
  criterion 10 cases and criterion 13.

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
  then 401; token in query → 401; revoke → the next request 401. An unknown `redirect_uri` made
  `parseAuthRequest` throw (our handler must answer 400). P3 exercised DCR only.
- **P4** Same Worker: `globalThis.fetch` replaced at module scope intercepted every call and
  refused a blocked host; a DoH `fetch` failed locally (no DNS in the sandbox), so local runs need
  the DoH fixture; loopback was reachable under `workerd` with `global_fetch_strictly_public`.
- **P5** CPU in Node 24 (`process.cpuUsage`, same V8): server-only `tools/list` of 150 tools
  (182 KB) 0.60 ms, 400 tools 1.12 ms; parse + rename + stringify of an upstream list 0.52 ms
  (150) and 1.29 ms (400); `tools/call` client + server 0.41 ms; SHA-256 + AES-GCM decrypt of
  2 KB 0.03 ms; `verifyAuthenticationResponse` 0.29 ms; SDK client `listTools` + server for 150
  tools 3.50 ms. `@simplewebauthn/server` 14.1.0 registration and assertion verified under
  `workerd`, wrong origin refused.
- **P6** Installed `@cloudflare/workers-oauth-provider@1.4.0` (`--ignore-scripts`), read
  `dist/oauth-provider.js`, and ran it in Node 24 with the `cloudflare:workers` import stubbed, an
  in-memory KV and a mapped `fetch`. Source: `handleRefreshTokenGrant` sets
  `previousRefreshTokenId = providedTokenHash` on every refresh (l. 3923) and slides `expiresAt`
  with `refreshTokenIdleTTL` (l. 3909); `completeAuthorization` uses
  `options.revokeExistingGrants ?? !isCimdClient` (l. 5760), writes the new grant, then revokes old
  ones inside `Promise.allSettled` with errors swallowed, and returns `{ redirectTo }` only;
  `parseAuthRequest` calls `lookupClient` first (l. 5681), which fetches a CIMD URL; the token
  endpoint does one client lookup before the grant read and write (l. 3308) and none after; CIMD
  ids must be `https:` with a path (l. 1304–1335), fetched with default redirect following, 5 KB
  and 10 s caps; failures logged by `console.warn` with the client ID (l. 4837) and the default
  `onError` writes `console.warn`; `withCorsHeaders` reflects any `Origin` on metadata, `/token`,
  `/register` and the API route without `Allow-Credentials`; `ctx.auth` holds `token`, `audience`,
  `expiresAt`, `scope`, `userId`, `clientId` (no grant ID); the library calls only `get`, `put`,
  `list`, `delete` on `OAUTH_KV`; `clientRegistrationTTL` defaults to 90 days with renewal. Run
  output: `completeAuthorization keys: [ 'redirectTo' ] | code parts: 3 | grant id from code
  matches stored grant: true | CIMD fetches during /authorize: 3`; `grants after CIMD
  re-approval: 2 | old work access token still works: 200`; `thief replays of predecessor P: 200
  200 200 | legit N1 after thief: 400`; `grant expiresAt slid to ~now+30d: 2592000`; `DCR: …
  after re-approval: 1 | first DCR token now: 401`; `current id == sha256(new RT): true | previous
  id == sha256(presented RT): true`; `/token preflight ACAO: https://evil.test | ACAC: null`.
- **P7** WebCrypto in Node 24: credential sealed with AES-GCM under a data key (AAD
  `yugate/cred/v1:<conn>:api_key`), data key wrapped with AES-GCM under k1 then rewrapped under k2
  (AAD `yugate/dek/v1:<conn>:<kek id>`): ciphertext unchanged and decrypts; the wrapped key with its
  KEK-ID label swapped is refused; the ciphertext opened as another connection is refused.
- **P8** `@modelcontextprotocol/server@2.4.0` types and source: `InputRequiredResult { resultType:
  'input_required', inputRequests?, requestState? }`, builder `inputRequired()` with
  `inputRequired.elicitUrl(params without mode and elicitationId)`; `ProtocolErrorCode.UrlElicitationRequired
  = -32042` and `UrlElicitationRequiredError(elicitations)`; on a 2026-07-28 request a thrown -32042
  becomes an internal error, on a 2025-era request it is rethrown unchanged; "Per-request instances
  that never saw an initialize (stateless legacy) hold nothing, so gates refuse there." Spec pages
  (Firecrawl, 2026-12-06): MRTR server requirements 4–7 (integrity-protect `requestState`, bind
  principal, expiry and request; only declared input request kinds); 2025-11-25 -32042 with
  `data.elicitations`; 2026-07-28 URL mode without `elicitationId`; caching `cacheScope`
  `"public"`/`"private"`, `ttlMs >= 0`.

## Evidence

Written by build: the commands run and their output, per acceptance criterion, and what was not verified.

### Plan step 1 (2026-12-06): skeleton, edge admission, discovery, logger, KV adapter, library contract

**Check first.** With stubs in place (`worker.fetch` answering 501, the adapter throwing, the logger
empty), `vitest run` gave `Tests  29 failed | 1 passed (30)`. Examples:
`[edge-401] expected 501 to be 401`, `[discovery-prm] expected 501 to be 200`,
`[kv-get] Error: not implemented`, `[lib-shape] Error: not implemented`,
`[log-boundary-object] no such table: oauth_kv`. The one early pass, `[log-invocation-off]`, reads
`wrangler.jsonc`, which was written first. It and two checks added after the code
(`[edge-object-host-origin]`, `[edge-challenge-parity]`) were then seen to fail by breaking what they
check: `expected true to be false`, `expected [ 400, 404 ] to deeply equal [ 403, 403 ]`, and a
challenge without `scope="mcp"`.

**`scripts/check-001.sh`** (exit 0, run by `python3 scripts/check-docs.py run` after
`npm ci --ignore-scripts`):

```
== install
== static
== tests
 ✓ test/discovery.test.ts (2 tests)
 ✓ test/logger.test.ts (6 tests)
 ✓ test/library-contract.test.ts (5 tests)
 ✓ test/oauth-kv.test.ts (5 tests)
 ✓ test/edge.test.ts (14 tests)
 Test Files  5 passed (5)
      Tests  32 passed (32)
== gateway
  ok live-401
  ok live-discovery
  ok live-host-origin
  ok live-edge
Running client scenario for authorization server 'authorization-server-metadata-endpoint' against server: http://127.0.0.1:8787
[authorization-server-metadata     ] SUCCESS Valid authorization server metadata response
[authorization-server-metadata-cimd] SUCCESS Authorization server metadata includes client_id_metadata_document_supported=true
Passed: 2/2, 0 failed, 0 warnings
  ok live-as-metadata
== coverage
37 cases passed, touching criteria 1, 3, 5, 9, 10, 13
PENDING Signal 1 ... Signal 7, --deployed (8 lines)
check-001: built stages passed; 8 stages pending, so the 001 signal is not met yet
```

**Criterion 1 (passes).** `npm run dev`, then:

```
$ curl -si -X POST http://127.0.0.1:8787/mcp
HTTP/1.1 401 Unauthorized
Cache-Control: no-store
WWW-Authenticate: Bearer realm="OAuth", resource_metadata="http://127.0.0.1:8787/.well-known/oauth-protected-resource/mcp", scope="mcp"
$ curl http://127.0.0.1:8787/.well-known/oauth-protected-resource/mcp
{"resource":"http://127.0.0.1:8787/mcp","authorization_servers":["http://127.0.0.1:8787"],"scopes_supported":["mcp"],"bearer_methods_supported":["header"]}
$ curl http://127.0.0.1:8787/.well-known/oauth-authorization-server   (excerpt)
"issuer":"http://127.0.0.1:8787" ... "code_challenge_methods_supported":["S256"],"authorization_response_iss_parameter_supported":true,"client_id_metadata_document_supported":true
```

Cases: `edge-401`, `edge-challenge-parity`, `discovery-prm`, `discovery-as`, `live-401`,
`live-discovery`, `live-as-metadata`.

**Criterion 5 (partial: Host and Origin only; the protocol eras are step 7).** `edge-host-origin`
(six foreign `Host`/`Origin` forms on all six routes of step 1), `edge-host-origin-e2e`,
`edge-object-host-origin`, `edge-own-origin`, `edge-issuer-config`, and `live-host-origin` under
`wrangler dev --local` (403 for a foreign `Host` and `Origin` on `/mcp`, `/token`, `/register`, and
for `Host: localhost:8787`). Routes added by later steps need their own rows.

**Criterion 13 (partial: edge refusals and the edge rate limit; the 2-second availability case is
step 7).** `edge-401` (object request counter 0), `edge-bearer`, `edge-allowlist`, `edge-body-cap`
(none reach the object), `edge-rate-limit`, `edge-rate-limit-bound` (429 with `Retry-After: 60`
from the configured binding), `live-edge`. The in-memory buckets inside the object are not built.

**Supporting criteria 3, 9, 10 (partial).** `kv-*` (absolute and relative expiry, metadata in
`list`, paging 2,345 keys), `lib-*` (ADR-0009: `owner:<grantId>:<secret>`, `grant:owner:<grantId>`,
refresh token IDs as SHA-256 hex, `completeAuthorization` returns only `redirectTo`, only
get/put/list/delete), `log-*` (allowlist, `console.*`, `onError` code only, generic 500 with one
line from the object and the Worker, invocation logs off), `edge-library-401`.

**Deviations from the Plan.** Tests use `@cloudflare/vitest-plugin` 1.10.3 with Vitest 5.1.2:
`@cloudflare/vitest-pool-workers` is deprecated under that new name. TypeScript is 6.0.3 because
`typescript-eslint` 8.74.0 does not accept 7. Rate limits (not given by the Plan): 20 per 60 s per IP
and route for `/register` and `/authorize`, 60 for `/token`.

**Not verified.** Anything deployed; the real Rate Limiting binding (only Miniflare's); the CI
workflow (not pushed); CIMD under `workerd` (step 4; only the advertisement is checked); signed-in
requests to `/mcp` (the handler answers 501 until step 7) and `/authorize` (404 until step 4).

### Plan step 2 (2026-12-06): egress guard

**Check first.** With stubs in `src/egress/` (every call throwing `not implemented`), `vitest run
test/egress` gave `Test Files  5 failed (5)`, `Tests  163 failed | 1 passed (164)`, e.g.
`expected 'Error: not implemented' to be 'private_address'`, `expected 405 to be 500`; the one pass,
`egress-size`, only counts the table. `egress-lint-sockets` before the ESLint rule: `FAIL [egress]
egress-lint-sockets: refused for another reason`. `live-egress` with the `globalThis.fetch =` line
removed: `FAIL [egress] live-egress: nothing reached the stubs`.

**Run** (`npm run typecheck`, `npm run lint`: exit 0):

```
$ PORT=8797 scripts/check-001.sh      (exit 0; 8787 was held by another process)
 ✓ test/egress/table.test.ts (107 tests)
 ✓ test/egress/policy.test.ts (28 tests)
 ✓ test/egress/limits.test.ts (10 tests)
 ✓ test/egress/install.test.ts (11 tests)
 ✓ test/egress/resolve.test.ts (8 tests)
 Test Files  10 passed (10)
      Tests  196 passed (196)
== egress
  ok egress-lint-sockets
  ok live-egress
== coverage
64 cases passed, touching criteria 1, 3, 5, 9, 10, 13
$ python3 scripts/check-docs.py check
Doc check passed: links, @imports, env vars and task files are fine.
```

**Criterion 10, egress cases (guard level; the attack suite's end-to-end forms come with the routes
that fetch).**

- `egress-url`, `egress-doh`: 97 refused URLs and DNS answers, none sending a request to its target
  (URL refusals also make no lookup). `egress-accept`, `egress-normalise` are the controls.
- `egress-redirect-credentialed`: `keyfix` answers 301/302/303/307/308 to `elsewhere` → `redirect`
  error, zero requests at `elsewhere`. `egress-destination`: only the recorded origin or exact token
  endpoint.
- `egress-redirect-anonymous`: the same redirects followed; the request at `elsewhere` has only
  `accept` and `mcp-protocol-version`. Also `egress-anonymous`, `egress-redirect-hops`,
  `-refused`, `-mode`, `egress-doh-url`.
- `egress-cap`: chunked 200 MB bodies aborted and cancelled within one 64 KB chunk of each cap;
  `egress-budget` (24 MB across responses), `egress-timeout`, `egress-doh-client`, `egress-cache`,
  `egress-node-dns`.
- `egress-install`: `globalThis.fetch` is the guard after the Worker module loads.
  `egress-dev-config`, `egress-dev-500`, `egress-dev-map`: the mapping needs a loopback issuer.
- `egress-lint-sockets`: static import, `import()` and re-export of `cloudflare:sockets` refused.
- `live-egress` (`wrangler dev --local`, stubs in `test/egress/live-stubs.mjs`): `POST /token` with
  URL client IDs makes the library fetch their metadata through the guard. Reached the stubs:
  `cimd /redirect.json`, `elsewhere /moved`, `cimd /to-private.json`, none with credentials;
  nothing for the redirect to, or the client ID on, a name that resolves to `10.0.0.1`.

**Deviations from the Plan and ADR-0005.**

- The DoH request uses `redirect: 'manual'` and accepts only status 200: `workerd` throws on
  `'error'` without the `fetch_redirect_error` flag.
- Every IPv6 form that embeds an IPv4 address (mapped, NAT64, 6to4, Teredo) is refused whatever it
  embeds, as all lie outside the allowed part of `2000::/3`; the embedded address is never decoded.
- "10 s to first byte" is measured to the response headers.
- The global guard sends a GET of the DoH URL itself without a lookup, because `workerd`'s
  `node:dns` calls the global `fetch`.
- The 24 MB budget counts a response's bytes until its body ends or is cancelled, not for as long as
  the caller keeps them.

**Found for step 11.** In `workerd`, `node:dns` is itself a global `fetch` to
`cloudflare-dns.com/dns-query` (seen by replacing `globalThis.fetch`), so the second backend does not
help if that fetch fails from a deployed Worker. It also reports no truncation flag.

**Residual (O2 = A).** Addresses are checked as yugate's DoH lookup resolves them; the runtime's own
lookup can differ (DNS rebinding).

**Not verified.** Anything deployed; real DoH answers (every test uses a stub); `node:dns` answers
(a fake and a call-shape check only); the credentialed path under real `workerd` networking (no
route uses it until steps 5, 7, 8).

### Plan step 3 (2026-12-06): owner passkeys and browser sessions (criterion 2)

**Check first.** With stubs (`SetupLimiter.take` returning 0, `completeSetup` false, no routes),
`vitest run test/passkeys` gave `Tests  8 failed (8)` (`expected +0 to be 900`,
`expected false to be true`, `[ '/setup', 404 ] to deeply equal [ '/setup', 200 ]`), and
`node test/e2e/passkeys/run.mjs` stopped at `[live-passkey-setup-503]` with `404 !== 503`.

**The checks fail when their protection is removed** (one change at a time, then restored):

| Removed | Failed |
|---|---|
| `requireUserVerification` (set false) | `live-passkey-setup-refused`: 200 instead of 400 |
| origin comparison of the signed data | `live-passkey-setup-refused`: 200 instead of 400 |
| setup re-check inside the transaction | `passkey-setup-txn`, `passkey-setup-race`: `[200, 500]` instead of `[200, 410]` |
| challenge deletion on read | `live-passkey-replay`: `verification_failed` instead of `challenge_expired` |
| POST `Origin` check | `passkey-post-origin`; `live-passkey-cross-origin`: 200 instead of 403 |
| 5-minute `auth_at` check | `passkey-add-fresh`; `live-passkey-add-refused`: 200 instead of 403 |
| rejecting a failed assertion | `live-passkey-bogus-signature`: 500 instead of 400 |

The browser race alone does not catch a missing re-check (its two requests run one after the other);
`passkey-setup-race` holds both inside verification at once.

**`python3 scripts/check-docs.py run`** (exit 0; the `sh bootstrap` and `sh verify` blocks, run
outside the macOS sandbox, which Chromium cannot start in):

```
 Test Files  6 passed (6)
      Tests  41 passed (41)
== gateway
  ok live-401  ...  ok live-as-metadata
== passkeys
  ok live-passkey-setup-503
  ok live-passkey-setup-limit
  ok live-passkey-setup-refused
  ok live-passkey-setup-race
  ok live-passkey-setup-once
  ok live-passkey-signin
  ok live-passkey-session-pages-only
  ok live-passkey-replay
  ok live-passkey-bogus-signature
  ok live-passkey-uv-off
  ok live-passkey-wrong-origin
  ok live-passkey-cross-origin
  ok live-passkey-add
  ok live-passkey-add-refused
  ok live-passkey-no-secret-logged
== coverage
61 cases passed, touching criteria 1, 2, 3, 5, 9, 10, 13
check-001: built stages passed; 8 stages pending, so the 001 signal is not met yet
```

`python3 scripts/check-docs.py check` → `Doc check passed`.

**Running gateway** (`wrangler dev --local`, issuer `http://localhost:8791`):

```
$ curl -si http://localhost:8791/setup
HTTP/1.1 200 OK
Cache-Control: no-store
Content-Security-Policy: default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'
X-Frame-Options: DENY
$ curl -si -X POST -H 'Origin: http://localhost:8791' -d '{"secret":"wrong"}' .../setup/options
HTTP/1.1 403 Forbidden
$ curl -si -X POST -d '{}' .../login/options        (no Origin)
HTTP/1.1 403 Forbidden
```

**Criterion 2 and the first owner-sign-in case of criterion 10 (pass locally).** Setup works once,
then 410, also after a restart (`live-passkey-setup-once`) and when only the consumed marker or only
a passkey survives (`passkey-setup-gone`); two racing completions store one passkey; sign-in and a
second passkey work; adding one is refused when stale or signed out; a bogus signature, user
verification off, a wrong origin, a replayed challenge and a cross-origin POST are refused. The CLI
cases of that criterion 10 line are step 5.

**Chosen here (not given by the Plan).** `/setup`, `/setup/options`, `/setup/verify`,
`/login/options` and `/login/verify` use the `RL_ANON` edge limit (anonymous requests there read the
secret or write a challenge row). A setup try is a `/setup/options` request; a try refused by the
limit is not counted. The browser session has a 15-minute idle limit and no absolute one. The
browser check is plain Playwright in `test/e2e/passkeys/run.mjs` on a `localhost` issuer, because
WebAuthn takes no IP address as an RP ID; it ages `auth_at` in the object's SQLite file to test a
stale sign-in.

**Not verified.** Anything deployed; a real authenticator (Touch ID, security key) and browsers
other than headless Chromium 159; Safari with `__Host-` cookies on `http://localhost`; restore from
a real backup; the CI workflow (not pushed), including the Chromium install on Linux; setup limits
behind Cloudflare's real `CF-Connecting-IP`.

### Merge of Plan steps 2 and 3 (2026-12-06)

After `npm ci --ignore-scripts`: `npm run typecheck`, `npm run lint` exit 0; `npm test` gave
`Test Files  11 passed (11)`, `Tests  205 passed (205)`. `scripts/check-001.sh` (outside the macOS
sandbox, exit 0): `88 cases passed, touching criteria 1, 2, 3, 5, 9, 10, 13`.
`python3 scripts/check-docs.py check`: `Doc check passed`.

### Plan step F (2026-12-06): fixtures

Interfaces: `test/fixtures/README.md`.

**Check first.** With every fixture a stub answering 501 (`makeCanaries` empty, `verifySource`
returning `not implemented`, `scripts/fixtures.mjs` exiting 1), `node --test
'test/fixtures/smoke/*.smoke.mjs'` gave `tests 24`, `pass 0`, `fail 24`. `live-fixtures` came after
the fixtures, so it was seen to fail by not passing `YUGATE_DEV_ORIGINS`:
`FAIL [fixtures] live-fixtures: cimdfix got no request`.

**Run.** `python3 scripts/check-docs.py run` (the `sh bootstrap` and `sh verify` blocks; `PORT=8798`),
exit 0:

```
 Test Files  10 passed (10)
      Tests  196 passed (196)
== fixtures
ℹ tests 24
ℹ pass 24
ℹ fail 0
  ok live-fixtures
== coverage
89 cases passed, touching criteria 1, 3, 5, 9, 10, 13
check-001: built stages passed; 8 stages pending, so the 001 signal is not met yet
$ python3 scripts/check-docs.py check
Doc check passed: links, @imports, env vars and task files are fine.
```

`npm run test:fixtures` also passed 24/24 eight times in a row.

**Smoke cases** (`test/fixtures/smoke/`): `fix-keyfix-{auth,record,echo,progress,hold,catalog}`,
`fix-oauthfix-{discovery,accounts,pkce,iss,preregistered,refresh,revoke,hold,page}` (driven by the
SDK client's own OAuth helpers), `fix-cimdfix-{documents,slow}`, `fix-elsewhere-record`,
`fix-dohfix-{table,control}`, `fix-conf-{source,server}`, `fix-canaries`, `fix-launcher`.
`criteria.tsv` needs a criterion per case, so all are listed under 10, which other cases already
cover; they test the fixtures, not yugate.

- **Recorders** are JSON lines, read back by `fix-keyfix-record` and `fix-launcher`.
- **`SOURCE`** (`fix-conf-source`): `everything-server.ts` `4502608417f4…65bcc4`, `LICENSE`
  `0382b0057770…41be58a`, commit `f44482ba17df816d3176962a11cdf36aec9bda00`. The repository has no
  tag for 0.2.0-alpha.12; that commit is the one npm's provenance attestation records for the
  published package. An edited or extra file is reported.
- **Reference server against the suite, directly** (no gateway): `conformance server
  --requirements 2026-07-28` exit 0, `Total: 147 passed, 37 failed` (the failures listed are
  unscored `extension` and `pending` scenarios); `--requirements 2025-11-25` exit 0, `Total: 84
  passed, 0 failed`.
- **`live-fixtures`**: under `wrangler dev --local`, a `POST /token` with
  `client_id=https://cimd.test/modern.json` reaches `cimdfix` after a lookup at `dohfix`.

**Deviations.**

- `conf` has no recorder or control API: its files may not be edited, and a proxy in front would
  change what the conformance suite sees.
- `tsconfig.json` and `eslint.config.js` exclude the vendored directory.
- The vendored server runs under `tsx` with `test/fixtures/tsconfig.ref.json`, on
  `@modelcontextprotocol/sdk` 1.32.2 (the version the suite already installed; its example lockfile
  at that commit has 1.29.0), `express` 5.3.0, `zod` 4.6.7, `cors` 2.8.6, all exact devDependencies.
  A preload keeps its `listen` on loopback.

**Not verified.** A real browser against `oauthfix`'s pages (only the form, its POST and the TLS
listener); CIMD parsing of the `cimdfix` documents by the library (step 4; only the fetch is seen);
the gateway as an MCP client of any fixture (steps 7 and 8); anything on Linux or in CI.

### Merge of Plan step F (2026-12-06)

After `npm ci --ignore-scripts`: `npm run typecheck`, `npm run lint` exit 0; `npm test` gave
`Test Files  11 passed (11)`, `Tests  205 passed (205)`; `npm run test:fixtures` gave `tests 24`,
`pass 24`, `fail 0`. `scripts/check-001.sh` (outside the macOS sandbox, exit 0):
`113 cases passed, touching criteria 1, 2, 3, 5, 9, 10, 13`.
`python3 scripts/check-docs.py check`: `Doc check passed`.

### Plan step 4 (2026-12-06): authorize gate, consent, completion, `grant_meta`

**Check first.** With `src/authorize/concurrency.ts` a stub and no routes, `vitest run
test/authorize` gave `Tests  15 failed | 1 passed (16)`, e.g. `[authz-anonymous] expected 404 to be
200`, `[authz-syntax] expected 404 to be 400`, `[authz-register-limit] expected 201 to be 429`,
`[authz-lock] Error: not implemented`. The pass, `authz-dev-localhost`, confirms what step 2 already
did: the dev mapping accepts a `localhost` issuer. Added later: `authz-race` (seen to fail without
the per-consent lock), `live-authz-cimd-budget`'s retry (failed: the refused approval had consumed
the consent) and `authz-code`, which passed at once because PKCE and code reuse are the library's.

The browser checks were written after the code, so each protection was removed in turn and restored:

| Removed | Failed |
|---|---|
| the routes | `authz-anonymous` and 11 more; `live-authz-anonymous`: 404 instead of 200 |
| session gate before the client lookup | `authz-anonymous`, `live-authz-anonymous` |
| consent handle, profile and revocation choice in the binding | `authz-binding`; `live-authz-cross-tab`: 200 instead of 400 |
| POST `Origin` check | `authz-post-origin`; `live-authz-cross-origin`: 200 instead of 403 |
| library cleanup of revoked grants | `authz-regrant`, `live-authz-reapprove` |
| HTML escaping | `authz-consent-page`, `live-authz-html` |
| `scope: ['mcp']` | `authz-approve` |
| per-consent lock | `authz-race` |
| DCR admission | `authz-register-limit`, `authz-register-cap` |
| `frame-ancestors` and `X-Frame-Options` | `live-authz-framed` |
| CIMD budget (99 instead of 4) | `live-authz-cimd-budget`: 400 instead of 503 |
| CIMD revoke boxes unticked | `live-authz-two-installs` |
| `localhost` as loopback in the egress config | `authz-dev-localhost` |

**Runs** (outside the macOS sandbox; Chromium cannot start in it):

```
$ npm run typecheck      (exit 0)
$ npm run lint           (exit 0)
$ npm test
 Test Files  12 passed (12)
      Tests  223 passed (223)
$ npm run test:fixtures
ℹ tests 24   ℹ pass 24   ℹ fail 0
$ PORT=8813 scripts/check-001.sh      (exit 0)
== authorize
  ok live-authz-anonymous
  ok live-authz-cimd-local
  ok live-authz-modern
  ok live-authz-legacy
  ok live-authz-html
  ok live-authz-params
  ok live-authz-two-installs
  ok live-authz-reapprove
  ok live-authz-reapprove-token
  ok live-authz-cross-tab
  ok live-authz-cross-origin
  ok live-authz-changed
  ok live-authz-framed
  ok live-authz-redirect-400
  ok live-authz-cimd-budget
✓ authorization-server-metadata-endpoint: 2 passed, 0 failed
✓ authorization-code-grant: 1 passed, 0 failed
Total: 3 passed, 0 failed
  ok live-authz-code-grant
  ok live-authz-no-admin
148 cases passed, touching criteria 1, 2, 3, 4, 5, 9, 10, 13
check-001: built stages passed; 8 stages pending, so the 001 signal is not met yet
$ python3 scripts/check-docs.py check
Doc check passed: links, @imports, env vars and task files are fine.
```

**Running gateway** (`npm run dev`, now on `http://localhost:8787`):

```
"issuer":"http://localhost:8787"
GET /authorize, well-formed, signed out        200, sign-in button, frame-ancestors 'none', DENY, no-store
GET /authorize, code_challenge_method=plain    400, no Location
POST /authorize/approve without Origin         403
POST /authorize/approve, own Origin, no session 401 {"error":"sign_in_required"}
GET http://127.0.0.1:8787/... (foreign Host)   403
```

**Criterion 4 (the authorization half passes locally).** A CIMD client (`cimd.test/modern.json`,
resolved under `workerd` through the dev mapping) and a DCR client each pass the consent page and get
tokens for the profile picked (`live-authz-cimd-local`, `-modern`, `-legacy`). Tool use is step 7.

**Criterion 3 (partial).** Done: the consent page's facts, the other approvals with a revoke choice,
`default` preselected, the bound passkey assertion, 1-hour access token with a refresh token, scope
`mcp`, `iss`, one grant per approval also for a shared CIMD client ID. Not built here: the refresh
rule, 90 days, `yugate grant list|revoke` (step 6).

**Criterion 10, authorization cases (pass locally).** Redirect mismatch (`authz-redirect-mismatch`,
`live-authz-redirect-400`); code without its verifier or redeemed twice (`authz-code`); profile named
in the request (`authz-consent-page`, `live-authz-params`); no outbound request without a session
(`authz-anonymous`, `live-authz-anonymous`: zero requests at `cimdfix` and no lookup of it); approval
for another consent, profile or revocation choice, or from another origin (`authz-binding`,
`authz-post-origin`, `live-authz-cross-tab`, `-cross-origin`); HTML in client metadata
(`live-authz-html`); framing (`live-authz-framed`).

**Deviations from the Plan.**

- Code is in `src/authorize/` and `src/pages/consent.ts`, not `src/oauth/authorize.ts` and
  `src/consent/`. `SCOPE` moved to `src/oauth/scope.ts` to avoid an import cycle.
- A `consents` table (not in the storage layout) holds what each pending page showed, keyed by the
  hash of the library's handle, so the challenge can be bound to it.
- `conformance authorization` runs without `--scenario`: alone, `authorization-code-grant` fails with
  `Invalid authorization server metadata`, because it reads the metadata scenario's result.
- Revoked grants are marked, then cleaned up by the library in the same request. The retry by alarm,
  and the `grant_meta` checks at `/token` and `/mcp`, are steps 6 and 7: until then a grant whose
  cleanup failed is marked but not refused.
- Numbers the Plan does not give: 30 registrations per IP an hour in the object. At the cap of 100
  unapproved clients, those older than 24 hours are deleted on the spot (the alarm is not built).
- The consent page has no Deny button, and an approval does not move the session's `auth_at`.
- Until step 5 creates `profiles`, the picker offers `default` (id `default`).

**Not verified.** Anything deployed; a real harness or authenticator; browsers other than headless
Chromium; the picker against step 5's real `profiles` table (the checks create the table with the
Plan's two columns); the 5-second lock wait through HTTP (`authz-lock` checks the lock alone); the CI
workflow (not pushed); `python3 scripts/check-docs.py run` after this change.

### Plan step 5 (2026-12-06): admin sessions, CLI login, profiles, API-key connections, envelope crypto

**Check first.** Against stubs, before each part was written:

- browser-session cap: `passkey-session-absolute` failed (a busy session ran past 12 hours);
- crypto: `Tests  6 failed (6)`, `Error: not implemented`;
- admin API: `Tests  12 failed | 1 passed (13)`, e.g. `expected [ '/admin/profiles', null, 404 ] to
  deeply equal [ '/admin/profiles', null, 401 ]`. The pass, `admin-session-not-at-mcp`, relies on
  step 1's token-shape refusal and was never seen to fail;
- redaction: `redact-forms`, `Error: not implemented`;
- CLI sign-in routes: `Tests  8 failed (8)`, e.g. `expected [ '80@evil.test', 404 ] to deeply equal
  [ '80@evil.test', 400 ]`;
- `test/e2e/cli/run.mjs`, before `cli/` existed: `MODULE_NOT_FOUND` where `/yugate login/` was expected.

The end-to-end run then found three defects, each fixed: profile names cut to one character in
`list`; an egress refusal reported without its reason (the MCP SDK wraps it); and a key or answer
typed at a terminal read as empty (`live-cli-terminal`).

**The checks fail when their protection is removed** (one change at a time, then restored):

| Removed | Failed |
|---|---|
| revocation on a replayed code | `cli-reuse` |
| the 10-minute step-up | `admin-step-up` |
| the verifier comparison | `cli-verifier` |
| the 60 s expiry | `cli-expired` |
| the strict port pattern | `cli-port` |
| the kind in the credential AAD | `crypto-aad`, `crypto-moved` |
| the KEK ID in the data-key AAD | `crypto-aad`, `crypto-kek-label` |
| the challenge's binding to port, PKCE challenge and state | `live-cli-login-bound` |
| redaction of the previewed tool list | `live-cli-connection-declined` |
| the session file permission check | `live-cli-session-file` |
| resolving a prompt before closing it | `live-cli-terminal` |

**Run** (after `npm ci --ignore-scripts`, outside the macOS sandbox, `PORT=8811`): `npm run
typecheck` and `npm run lint` exit 0; `npm test` gave `Test Files  17 passed (17)`, `Tests  234
passed (234)`; `npm run test:fixtures` gave `tests 24`, `pass 24`, `fail 0`;
`python3 scripts/check-docs.py check` gave `Doc check passed`. `scripts/check-001.sh` exit 0:

```
== cli
  ok live-cli-signed-out
  ok live-cli-login
  ok live-cli-login-bound
  ok live-cli-session-file
  ok live-cli-admin-session-only
  ok live-cli-bad-port
  ok live-cli-profiles
  ok live-cli-connection-declined
  ok live-cli-connection-add
  ok live-cli-terminal
  ok live-cli-connection-refused
  ok live-cli-no-auth
  ok live-cli-step-up
  ok live-cli-code-reuse
  ok live-cli-no-plaintext
  ok live-cli-kek-missing
== coverage
158 cases passed, touching criteria 1, 2, 3, 5, 6, 7, 9, 10, 13
check-001: built stages passed; 8 stages pending, so the 001 signal is not met yet
```

**The command line against `wrangler dev --local` and `keyfix`** (excerpt):

```
$ yugate connection add keyfix https://keyfix.test/mcp --api-key-stdin --profile work --profile personal
keyfix → https://keyfix.test/mcp

Tools (7):
  whoami  Returns the account this call was made as
  slow  Sends progress, then answers
  ...
It joins these profiles, next to their connections:
  work: (none)
  personal: (none)

Added keyfix to work, personal.
$ yugate profile remove personal keyfix
Removed keyfix from personal.
$ yugate profile list
default   keyfix-three, keyfix-two
personal  (none)
work      keyfix
$ yugate connection list          (gateway restarted without YUGATE_KEK_K1)
conf          none     ready                  https://conf.test/mcp    default
keyfix        api_key  key k1 not configured  https://keyfix.test/mcp  personal, work
```

**Criterion 7 (passes).** `profile-default`, `profile-membership`, `live-cli-profiles`,
`live-cli-connection-add`.

**Criterion 6 (partial: OAuth sign-in and upstream refresh are step 8).** CLI sign-in (`cli-*`,
`live-cli-login*`, `live-cli-session-file`), separation of the token systems (`admin-no-session`,
`admin-harness-token` with a token the library issued, `admin-session-not-at-mcp`,
`live-cli-admin-session-only`), session lifetime and step-up (`admin-session-lifetime`,
`admin-step-up`, `live-cli-step-up`), labels and input (`connection-label`, `connection-input`),
confirmation and discovery (`live-cli-connection-*`, `live-cli-terminal`, `live-cli-no-auth` against
the vendored reference server), envelope encryption (`crypto-*`), and no key, KEK, setup secret,
admin session or CLI code in the stored data or the gateway log (`live-cli-no-plaintext`).

**Criterion 10, command-line and owner-sign-in cases (pass locally).** Malformed port, wrong
verifier, expired and reused code (the reuse revokes the session), stale step-up, an admin session
at `/mcp` and a harness token at the admin API. A redirect in answer to the keyed discovery request
is not followed and `elsewhere` records nothing (`live-cli-connection-refused`).

**Chosen here (not given by the Plan).**

- Admin API: `/admin/profiles`, `/admin/profiles/add`, `/admin/profiles/remove`,
  `/admin/connections`, `/admin/connections/preview`; names travel in JSON bodies, since routes are
  exact paths. Every POST, the preview included, needs the step-up.
- Command line: `--url` or `YUGATE_URL` names the gateway; `--no-browser` only prints the sign-in
  URL; the session is in `~/.config/yugate/session.json` (`$XDG_CONFIG_HOME`, `YUGATE_CONFIG_DIR`).
- Profile names follow the label rule. Any redemption attempt spends a CLI code.
- An API key is sent as `Authorization: Bearer`; `api_key_header` is stored empty and nothing sets it.
- `connection add` without `--api-key-stdin` or `--no-auth` is refused until step 8.
- The previewed tool list has the key redacted in criterion 9's forms (`src/connections/redact.ts`).
- `@modelcontextprotocol/client` moved from `devDependencies` to `dependencies`, same version.

**Not verified.** Anything deployed; a real authenticator, and browsers other than headless
Chromium (the sign-in page sends `no-referrer`; its POSTs still carried `Origin` in Chromium);
`open`/`xdg-open` starting the browser (tests use `--no-browser`); the command line and
`terminal.py` on Linux or in CI; a real upstream API-key server; `tool_catalog` and exposed names
(step 7).

### Merge of Plan steps 4 and 5 (2026-12-06)

Schema order: 001, 002-passkeys, 003-consent (step 4), 004-admin (step 5); local `.wrangler` state
was deleted first. The consent picker now reads step 5's `profiles` table, so the fallback for a
missing table (step 4, "Chosen" and "Not verified" above) is gone, and `authz-real-profiles` checks
that a profile made by the admin area's code is offered and granted.

After `npm ci --ignore-scripts`: `npm run typecheck`, `npm run lint` exit 0; `npm test` gave
`Test Files  18 passed (18)`, `Tests  253 passed (253)`; `npm run test:fixtures` gave `tests 24`,
`pass 24`, `fail 0`. `PORT=8821 scripts/check-001.sh` (outside the macOS sandbox, exit 0), with
every `live-authz-*` and `live-cli-*` case ok:

```
✓ authorization-server-metadata-endpoint: 2 passed, 0 failed
✓ authorization-code-grant: 1 passed, 0 failed
194 cases passed, touching criteria 1, 2, 3, 4, 5, 6, 7, 9, 10, 13
check-001: built stages passed; 8 stages pending, so the 001 signal is not met yet
```

`python3 scripts/check-docs.py check`: `Doc check passed`.

**Not verified.** A profile made with `yugate profile create` then picked in the browser (the
browser stage of step 4 inserts its profiles into the table); `python3 scripts/check-docs.py run`;
anything deployed, on Linux or in CI.

### Plan step 6 (2026-12-06): `/token` wrapper, durable revocation, alarm, `yugate grant list|revoke`

**Check first.** With the library alone behind `/token` (no wrapper, `revokeGrant` and `alarm` not
there), `vitest run test/token test/grants test/admin/grants.test.ts` gave `Failed Tests  34`, three
controls passing on the library by design (`token-refresh-guess`, `token-revoke-access`,
`token-revoke-foreign`). Reasons, for example:
`[token-refresh-thief-repeat] expected 200 to be 400`,
`[token-refresh-concurrent] expected [ 200, 200, 200 ] to deeply equal [ 200, 200, 400 ]`,
`[token-lifetime-absolute] expected [ 200, undefined ] to deeply equal [ 400, 'invalid_grant' ]`,
`[token-lifetime-idle]` the same (the library gives a grant that was never refreshed no expiry at all),
`[token-code-reuse] expected null not to be null` (no marker), `[token-no-lookup] expected [ 401, 401, … ]
to deeply equal [ 400, 400, … ]` (the library's client lookup ran for a grant that does not exist),
`[token-revoke-failure] expected 500 to be 200`, `[token-post-check] expected 200 to be 400`,
`[admin-grants-list] expected 404 to be 200`, `[grant-revoke-order] TypeError: owner.instance.oauthApi is
not a function`, `[grant-alarm-schedule] expected -1796536817260 to be greater than 86040000`.
Written after the code, so seen to fail by removing what they check: `token-refresh-thief-successor`
(my first version, `thief-late`, was wrong: the token just replaced is accepted once by the rule, so it
was replaced by this one), the `lib-*` additions (contract; they pass on the installed 1.4.0 and are for
an upgrade), `grant-alarm-platform`, and the `live-*` cases, below.

**The checks fail when their protection is removed** (one change at a time, then restored with
`git checkout`; `test/token test/grants test/admin`):

| Removed | Failed |
|---|---|
| the `/token` wrapper (route bypassed) | 21 cases, among them `token-refresh-lost-response`, `-older`, `-thief-*`, `-concurrent`, `-reach`, `token-lifetime-absolute`, `-idle`, `token-code-reuse`, `grant-revoke-failure`; live: `FAIL [live-token-anonymous]` (`{"status":401,"body":{"error":"invalid_client"…}}`: the library looked the client up) |
| post-check for a revoke during a refresh | `token-post-check` |
| predecessor always accepted | `token-refresh-late`, `-thief-repeat`, `-concurrent` |
| the 10-minute window | `token-refresh-late` |
| the used-once flag | `token-refresh-thief-repeat`, `-concurrent` |
| the retired-token hashes | `token-refresh-lost-response`, `-older`, `-thief-first`, `-thief-successor` |
| the 90-day limit / the 30-day idle limit | `token-lifetime-clock`, `-absolute`, `admin-grants-list` / `token-lifetime-clock`, `-idle` |
| marker on a client's revoke / on a code replay | `token-revoke-refresh`, `-failure` / `token-code-reuse` |
| refusing a `profile` parameter / a foreign scope | `token-refresh-reach` (each) |
| the per-grant lock | `token-refresh-concurrent` |
| scheduling the retry after a failed cleanup | `grant-revoke-failure` |
| marker set before the library's cleanup | `grant-revoke-order`, `-failure`, `-pages-failure` |
| DCR purge / its guard for a grant still being written | `grant-alarm-purge` (each) |
| expiry job of the alarm | `grant-alarm-expire` |
| admin step-up | `admin-step-up`, `admin-grants-step-up` |

**Run** (after `npm ci --ignore-scripts --cache "$TMPDIR/npmcache"`; the browser stages and
`scripts/check-001.sh` outside the macOS sandbox, `PORT=8871`):

```
$ npm run typecheck      (exit 0)
$ npm run lint           (exit 0)
$ npm test
 Test Files  22 passed (22)
      Tests  295 passed (295)
$ npm run test:fixtures
ℹ tests 24   ℹ pass 24   ℹ fail 0
$ python3 scripts/check-docs.py check
Doc check passed: links, @imports, env vars and task files are fine.
$ PORT=8871 scripts/check-001.sh      (exit 0)
== egress
  ok egress-lint-sockets
  ok live-egress
== fixtures
  ok live-fixtures
== grants
  ok live-token-anonymous
    ID                CLIENT                  HOW   PROFILE  APPROVED          LAST USED         ENDS              STATE
    Z5mUvT7JwDF_-m-G  Modern fixture harness  cimd  default  2026-12-06 06:13  2026-12-06 06:13  2027-01-05 06:13  active
    mVXJe6JH2Idj8iDR  Modern fixture harness  cimd  default  2026-12-06 06:13  2026-12-06 06:13  2027-01-05 06:13  active
    KBbynMTbbjx9oneZ  Legacy fixture harness  dcr   default  2026-12-06 06:13  2026-12-06 06:13  2027-01-05 06:13  active
  ok live-grant-list
  ok live-grant-revoke
  ok live-grant-two-installs
    ID                CLIENT                  HOW   PROFILE  APPROVED          LAST USED         ENDS              STATE
    Z5mUvT7JwDF_-m-G  Modern fixture harness  cimd  default  2026-12-06 06:13  2026-12-06 06:13  -                 revoked (owner)
    mVXJe6JH2Idj8iDR  Modern fixture harness  cimd  default  2026-12-06 06:13  2026-12-06 06:13  2027-01-05 06:13  active
    KBbynMTbbjx9oneZ  Legacy fixture harness  dcr   default  2026-12-06 06:13  2026-12-06 06:13  2027-01-05 06:13  active
  ok live-grant-revoke-twice
  ok live-grant-reuse
  ok live-grant-step-up
  ok live-grant-no-secret-logged
== coverage
244 cases passed, touching criteria 1, 2, 3, 4, 5, 6, 7, 9, 10, 13
check-001: built stages passed; 8 stages pending, so the 001 signal is not met yet
```

**Criterion 3 (the step 6 half passes locally; the consent half is step 4).**

- Refresh rule: `token-refresh-rotate`, `-lost-response` (one retry works, its successor works, the
  replaced token a second time revokes), `-late` (11 minutes), `-older`, `-guess` (a token never issued
  is refused without revoking), `-concurrent` (three requests with one token: `[200, 200, 400]`), and
  against the library's own state `lib-retry-previous`. `live-grant-reuse` does the same through the
  running gateway.
- Lifetimes: `token-lifetime-clock` (the pure rule with an injected clock: 90 days from approval, 30
  from last use, the absolute limit named on a tie), `-absolute` and `-idle` (the stored times moved
  back), `grant-alarm-expire`.
- `yugate grant list [--json]` and `yugate grant revoke <id>`: `admin-grants-*`, `live-grant-list`,
  `-revoke`, `-revoke-twice`, `-step-up`.
- Two installations of one client: `grant-two-installs` (one Dynamic Client Registration client
  approved twice) and `live-grant-two-installs` (one Client ID Metadata Document client, in the
  browser): revoking one leaves the other's refresh and access token working.

**Criterion 10, token cases (what `/token` can refuse now).** A refresh token presented after its
replacement was used, the replaced one a second time or after 10 minutes, a thief interleaved with the
harness (`token-refresh-thief-first`, `-repeat`, `-successor`: both lose access), a grant used after 90
days, a code redeemed twice (the grant is marked and the first tokens' refresh is refused), another
`resource`, `profile` or scope (`token-refresh-reach`), and a revoked grant whose library cleanup failed
half-way (`token-revoke-failure`, `grant-revoke-failure`, `-pages-failure`: refresh refused, retried
by the alarm until no key is left). Not here: the same refusal of an expired or revoked **access
token** at `/mcp`; the gateway core (step 7) reads the marker. Until then a revoked grant whose cleanup
failed still passes the library's token check at `/mcp` (the seam answers 501).

**Alarm jobs assigned to this step.**

- 24-hour purge: `grant-alarm-purge` deletes unapproved clients older than a day, keeps young ones,
  approved ones (also with a revoked grant) and one whose grant the library already holds but
  `grant_meta` does not yet; `grant-alarm-schedule` (registering arms it for a day later);
  `grant-alarm-platform` (the platform's own `runDurableObjectAlarm` runs it, and it is not armed
  again with nothing left).
- Revocation cleanup retry: `grant-revoke-failure` (the marker is honoured, the alarm is armed about a
  minute out, a second failure backs off to two minutes, then a run without the fault finishes the
  cleanup), `grant-revoke-pages` (2,345 tokens on one grant, three pages of the adapter's 1,000: none left, a
  neighbour's untouched), `grant-revoke-pages-failure` (the list of the second page fails, the alarm finishes).

**Chosen here (not given by the Plan).**

- Paths: `src/token/` (handler, rule, lock), `src/grants/` (lifetimes, revocation, alarm),
  `src/admin/grants.ts` (the shared admin wrapper moved from `handlers.ts` to `src/admin/api.ts`), and
  the commands in `cli/yugate.mjs`; no `cli/grant.ts`.
- Admin routes are `GET /admin/grants` and `POST /admin/grants/revoke` with `{ "id": … }` (pilot
  decision), not `DELETE /admin/grants/<id>`; `DELETE /admin/grants/<id>` is 404 at the edge.
- Migration `005-grants.ts`: `retired_refresh` and `grant_meta.cleanup_attempts` (retry delay 1 min,
  doubling, at most 1 h).
- `/token` answers for itself, without the library's client lookup, in these cases: an unsupported
  grant type, a token not of the library's shape, a grant with no `grant_meta`, a revoked, ended or
  library-less grant, a replaced token that is spent or late or older, an unknown token of a known
  grant. Everything it passes on is for a known, live grant. A non-form request goes to the library,
  which refuses it before any lookup.
- `last_seen_at` is set at code redemption and each refresh. The library gives a grant that was never
  refreshed no expiry, so yugate's 30-day idle limit is read from `grant_meta`.
- After a retry, the token the lost response carried (never delivered) is treated as older and
  revokes the grant if presented; the Plan text says "the token just replaced is accepted once", and
  that token is the one the harness held.
- Revocation requests (RFC 7009) for a grant yugate has no record of get 200 and nothing happens. A
  client revoking its refresh token marks the grant (`client_revoked`) even when the library failed
  part-way; an access-token revocation leaves the grant alone.
- The alarm also revokes grants past their lifetime that nobody presented again, and sweeps expired
  `oauth_kv` rows.
- A `profile` parameter or a scope other than `mcp` at `/token` is refused (400 `invalid_request` and
  `invalid_scope`); the library alone ignores both.
- `lib-code-ids`, `lib-retry-previous`, `lib-resource-refresh`, `lib-revoke-grant` added to
  `test/library-contract.test.ts` for the library fields and behaviour the wrapper now reads.
- Changed with it: `[log-oauth-error]` sends a request the library still answers (not a form) and
  `[log-boundary-object]` drops `grant_meta`, as a token-shaped refresh token is now the way to reach
  storage; the two `scripts/check-001.sh` cases that sent `code=x` to make the library fetch a Client
  ID Metadata Document (`live-egress`, `live-fixtures`) seed a grant first (`test/e2e/grants/seed.mjs`),
  and the test token in `test/admin/auth.test.ts` records its approval.

**Not verified.** Anything deployed; the alarm's timing under `wrangler dev` or on Cloudflare (tests call
`alarm()` or the platform's `runDurableObjectAlarm`; the 24-hour purge and the backoff were never waited
for); a cleanup that fails in a running gateway (injected in tests only); `/mcp` honouring the marker
(step 7); a confidential client authenticating with `client_secret_basic` or a `private_key_jwt`
assertion at the revocation request (the client id is read from the body or a Basic header only; the
library still decides what it may revoke); the CLI table with very long or hostile client names beyond
`printable` and a 40-character cut; Linux or CI; criterion 3's checkbox is for the pilot to tick.

### Plan step 7 (2026-12-06): gateway core, `/mcp` for all three revisions, catalog, redaction, budgets

**Built** (`src/mcp/`, migration `006-mcp.ts`): `names.ts` (sticky `<label>__<tool>` names, 48
characters, 6/8/10 hex of SHA-256 of the upstream name on over-length or collision, names of
unlisted tools freed, existing names never remapped by reordering), `definition.ts` (prefix, `Cf`/`Zl`/`Zp`
stripping, 4096-byte cap including the prefix, six forwarded fields, redaction), `grant.ts` (revocation
marker, 90 days, `grant_ref` and profile must equal the token's `props`), `authorize.ts` and
`upstream.ts` (the authorization point: grant not revoked, connection still in the profile,
generation unchanged, run in the shared SDK client's `fetch` synchronously before the send),
`credentials.ts` (the `CredentialProvider` interface step 8 adds refresh behind),
`catalog.ts` (TTL from the upstream's `ttlMs` or 60 s, last good catalog up to 24 h, omitted and logged
otherwise, 4 cold fetches), `call.ts`, `result.ts`, `limits.ts`, `buckets.ts`, `caps.ts`
(`client_caps` at each 2025-era `initialize`), `handler.ts`. The three pilot items: the revocation
marker (`grant.ts`), in-memory rate buckets with an in-object limit on `/login/options`
(`gateway.ts`), and the tool limits per profile (32 calls, fan-out 12).

**Checks, and whether each failed first.** Honest record: names, definitions, grant, tools list/call
and the dual-era cases were written before their code and failed for the expected reason (404/501
sentinel, then missing behaviour). The secrets, authorization-point, budgets, buckets and progress
batches were written after the code they test, so for them the evidence is a mutation run: the
protection removed, the named case fails, the protection restored (source `git status` clean after):

| Protection removed | Failing case(s) |
|---|---|
| `redact` in `forwardResult` | `mcp-redact-2025-11-25`, `mcp-redact-2026-07-28` |
| `carriesToken` always false | `mcp-bearer-args` |
| authorization point disabled | `mcp-barrier-removed`, `mcp-barrier-revoked`, `mcp-barrier-generation` |
| revocation marker ignored | `mcp-revoked-marker`, `mcp-revoked-next` |
| `props` binding ignored | `mcp-grant-binding` |
| 24 h limit on the stale catalog removed | `mcp-catalog-stale` |
| rate bucket never refuses | `mcp-bucket-unit`, `mcp-login-options-limit` |

Conformance guards, each shown to fail: a baseline entry that passes (`tools-list:tools-list`) →
`Stale baseline entries (now passing - remove from baseline)`, run exit 1; a skipped check removed from
`scripts/conformance/allowed-skips.yaml` → `skipped checks of 2026-07-28 not in allowed-skips.yaml`.
The missing-scenario assertion (`scenarios of <revision> with no results`) was **not** shown to fail.

**Results** (macOS, Node 24.22.1; the browser, conformance and `check-001.sh` outside the sandbox):

- `npm run typecheck`, `npm run lint`: exit 0. `npm test`: `Test Files  31 passed (31)`,
  `Tests  349 passed (349)`. `npm run test:fixtures`: `tests 24`, `pass 24`, `fail 0`.
- `scripts/check-001.sh`, exit 0: `312 cases passed, touching criteria 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 13`,
  with the stages `mcp` (`test/e2e/mcp/run.mjs`: the three revisions against `keyfix` with exact sets,
  out-of-profile refusal with zero fixture `tools/call`, profile removal then re-add, two concurrent
  slow calls with their own progress, redaction of the canary in five forms in result, error,
  structured content, progress, protocol error, HTTP error, log and a definition, a call carrying the
  gateway token refused with nothing recorded, `Server-Timing`, revocation, log scan) and
  `conformance` (`test/e2e/conformance/run.mjs`).
- Availability (criterion 13), four hung Client ID Metadata fetches and twenty calls held at the
  fixture, as printed by the stage: `sign-in: 410 ms`, `approval: 211 ms`, `revoke: 176 ms` (limit 2000);
  the held calls finish when released.
- Conformance, through `scripts/conformance/adapter.mjs` (adds the bearer for profile `conf`, maps
  `conf__<tool>` and the `Mcp-Name` header, maps the adapter's own `Host`/`Origin` to the issuer's):
  `--requirements 2026-07-28`: `Baseline check passed: all failures are expected`, 37 scenarios with
  results, 4 skipped checks, all in `allowed-skips.yaml`; `--requirements 2025-11-25`: the same, 30
  scenarios, 0 skipped. The reference server alone (no gateway) gave exit 0 for both.
- `python3 scripts/check-docs.py check`: `Doc check passed`.

**Baseline** (`scripts/conformance/baseline.yaml`, one `scenario:check` per line, each group naming its
Out of scope line): Tasks, resources, prompts, completion, `sep-2164`, list caching hints, Sampling,
Roots and Logging, upstream input requests, the two `tools-call-*` checks that need resource
content (replaced by a text note), and the legacy session and resumability warnings (stateless
legacy, GET/DELETE 405). `http-custom-header-server-validation` is listed too: the reference server
declares no `x-mcp-header` tool, and it fails the same way run directly.

**Deviations.**

- `src/log/logger.ts` is outside the listed shared files: it gained the `mcp` event and the allow-listed
  fields `rpc`, `protocol`, `connection`, `nameLength` (ADR-0013 allow-list).
- Upstream calls use `client.request`, not `callTool`: no output-schema validation and no
  `Mcp-Param-*` mirroring (SEP-2243 parameter headers) towards upstreams.
- SDK servers stamp `ttlMs: 0` on every `tools/list`, so the 60 s default is exercised only with a
  non-SDK upstream (`stripTtl` in the fake).
- The in-object limit on `/login/options` is twice the edge's, so the edge refuses first.
- The egress DNS lookup runs after the authorization point; a connection removed in between still
  gets one name resolution, never a request.
- `last_tool_ok_at` is not updated; catalog rows are rewritten only when changed, `fetched_at` at
  most hourly (Free-plan write quota).
- Existing sentinels `501` became a `200` `ping` in `test/authorize/helpers.ts`, five unit files,
  `test/admin/auth.test.ts` (the library token now carries `props`), and the grants and authorize
  end-to-end runs.

**Not verified.** The deployed Worker; Linux or CI; a real harness (Claude Code, Codex) as a client;
OAuth upstream connections (step 8); the authorization-point timing under real network latency (only
barriers); the missing-scenario assertion of the conformance stage failing; sign-in measured through the
command line plus the passkey page, not a separate browser-only timer.

### Plan step 8 (2026-12-06): OAuth upstream connections

Branch `t3/oauth-upstream-connections`, from `feat/001-gateway` at a250fd4. Checks first in 6482bf4
(51 cases in `test/connections/`, one migration `007-upstream.ts`); the build is 3f5d4e2 and what follows it.

Checks failed first, for the expected reason: `ctx.add` answered `400 unsupported_auth` for
`auth: "oauth"`, and `src/connections/oauth-upstream` imports (`chooseRegistration`, the flow modules) did
not exist. After the build, `vitest run test/connections`: `Tests 51 passed (51)`; `npm test`:
`Test Files 34 passed (34)`, `Tests 396 passed (396)`. `typecheck`, `lint`, `npm run test:fixtures` and
`python3 scripts/check-docs.py check` pass.

The brief's checks, and where they are:

| Check of the step | Case |
|---|---|
| two accounts on one upstream | `oauth-two-accounts`, `live-oauth-two-accounts` (one connection with `--oauth-client-id` and a secret from stdin, one by DCR) |
| callback replayed / other browser / other connection's path / wrong `iss` / no `iss` while advertised | `oauth-callback-replay`, `-other-browser`, `-other-connection`, `-wrong-iss`, `-no-iss` and the `live-oauth-callback-*` cases |
| a flow finished after the object restarts | `oauth-callback-restart`; `live-oauth-restart` stops and starts `wrangler dev` between the ticket page and the callback |
| a refresh held until after a re-sign-in is discarded | `oauth-refresh-discarded`; `live-oauth-refresh-discarded` (oauthfix hold on the refresh `/token` response) |
| two concurrent 401s, one refresh, no token presented twice | `oauth-refresh-single-flight`; `live-oauth-refresh-single-flight` reads `refreshes` (+1) and `refreshReuse` (0) from oauthfix |
| a token endpoint answering 307 to `elsewhere.test` | `oauth-redirect-refresh`, `-exchange` (real egress guard); `live-oauth-redirect` (elsewhere recorded `[]`) |

`scripts/check-001.sh` (outside the sandbox, `PORT=8794`), exit 0; the new stage and the coverage line:

```
== connections
  ok live-oauth-two-accounts
  ok live-oauth-callback-replay
  ok live-oauth-callback-other-browser
  ok live-oauth-callback-other-connection
  ok live-oauth-callback-wrong-iss
  ok live-oauth-callback-no-iss
  ok live-oauth-restart
  ok live-oauth-refresh-single-flight
  ok live-oauth-refresh-discarded
  ok live-oauth-redirect
  ok live-oauth-no-secret-logged
== coverage
370 cases passed, touching criteria 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13
```

A first run of the whole script failed in the `cli` stage (`live-cli-connection-refused`: my new usage
message no longer said "only one"); fixed in `cli/yugate.mjs`, then the run above.

Deviations from the Plan text, and what was not verified:

- The sign-in route is `POST /admin/connections/signin` with `{label}` in the body, not
  `/admin/connections/<id>/signin`: the admin router matches exact paths and names travel in bodies.
- New: routes with an id in the path (`prefix: true` in `src/routes.ts`, longest-prefix lookup in
  `src/pages.ts`) for `/connections/callback/<id>` and `/oauth/client/<id>.json`; `McpState.anonymous`
  (discovery path) and `McpState.storage`; the `upstream` log event; `SealKind` `pkce_verifier`;
  columns `connections.iss_advertised` and `oauth_scope`; `--client-secret-stdin`.
- Only a finished flow clears the flow cookie: a refused callback from another browser must not wipe the owner's.
- The older case `[connection-input]` expected `auth: "oauth"` to be `unsupported_auth`; it now uses `auth: "basic"`.
- Not verified: a CIMD registration against a real upstream (oauthfix does not advertise CIMD; the unit
  case uses the fake, and an `http` issuer, as in every local run, never chooses it), and oauthfix's own
  "Sign in as" page in a real browser: the e2e stops the browser's request to `oauthfix.test` and
  replays the upstream's redirect from Node, because Playwright does not intercept redirects. The refresh,
  token exchange and every callback check do run against the real fixture.

### Plan step 9 (2026-12-06): reconnect elicitation

Branch `t3/reconnect-elicitation`, from `feat/001-gateway` at 87ec46e. Checks first in a082362 (22 cases in
`test/mcp/reconnect.test.ts` against a stub of `src/mcp/reconnect.ts`): `Tests  16 failed | 6 passed (22)`. The
16 failed because no link was issued (`expected 'complete' to be 'input_required'`, `expected undefined to be
-32042`, `Invalid URL string`); the 6 that passed are the plain-error cases that already held. Build: 3f4e937.
After it: `Tests  22 passed (22)`.

Mutations (protection removed, named cases fail, restored): the grant and profile test in
`findTicket`/`claimTicket` removed → `reconnect-ticket-grant-revoked`, `reconnect-ticket-left-profile` fail;
`checkState` made a no-op → `reconnect-state-modified`, `-other-grant`, `-other-call` fail, and the live
`live-reconnect-state-modified` fails (`resultType complete` for a modified state).

| Check of the step | Case |
|---|---|
| era matrix: 2026 with / without URL in `_meta`; 2025-11-25 with / without at `initialize`; 2025-06-18 | `reconnect-modern-url`, `-modern-plain`, `-2025-11-25-url`, `-2025-11-25-plain`, `-2025-06-18` (declared URL, still plain), `-no-handshake`, `-per-grant-caps`; live `live-reconnect-modern`, `-2025-11-25`, `-2025-06-18`, `-plain` |
| `personal` client calling an `oauthfix-work` tool: "unknown tool", no link | `reconnect-foreign-profile`, `live-reconnect-foreign-profile` |
| used ticket / ticket for another connection / modified `requestState` refused | `reconnect-ticket-single-use`, `-other-connection`, `-generation`, `-grant-revoked`, `-left-profile`, `reconnect-state-modified`, `-other-grant`, `-other-call`, `-sealed`; live `live-reconnect-ticket-misuse`, `-state-modified` |
| retry after reconnect returns the account | `reconnect-link-signs-in`, `-link-signs-in-2025`; live cases above |

Results (macOS, Node 24.22.1; browser and `check-001.sh` outside the sandbox, `PORT=8796`): `npm run typecheck`,
`npm run lint` exit 0; `npm test`: `Test Files  35 passed (35)`, `Tests  418 passed (418)`;
`npm run test:fixtures`: `tests 24`, `pass 24`, `fail 0`; `python3 scripts/check-docs.py check`: `Doc check passed`.
`scripts/check-001.sh` exit 0:

```
== reconnect
  ok live-reconnect-modern
  ok live-reconnect-2025-11-25
  ok live-reconnect-2025-06-18
  ok live-reconnect-plain
  ok live-reconnect-foreign-profile
  ok live-reconnect-ticket-misuse
  ok live-reconnect-state-modified
  ok live-reconnect-no-secret-stored
== coverage
400 cases passed, touching criteria 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13
```

A first full run failed in this stage (`live-reconnect-ticket-misuse`: my `goto` raced the page's own navigation
to the upstream); fixed by waiting for that navigation (0f1db6d).

Deviations and notes:

- No `src/pages/reconnect`: the step 8 ticket page already serves `reconnect` tickets unchanged.
- `findTicket` and `claimTicket` (step 8 code) now also require, for reconnect tickets, a live grant whose profile
  still holds the connection. New: an in-memory limit of 10 links a minute per grant (`McpState.reconnects`), beyond
  which the plain error is returned (`reconnect-link-rate`). `RequestScope` gained `issuer` and `era`.
- `requestState` key: HKDF of the current KEK (`YUGATE_KEK_K1`), read in `src/mcp/reconnect.ts` rather than via
  `src/crypto/envelope.ts`; AES-GCM, AAD the grant, payload grant, connection, SHA-256 of tool name and arguments
  (key order ignored) and expiry. A missing KEK gives the plain error. A restart does not invalidate states.
- The Signal's connection label `oauthfix-personal` is 17 characters, one over criterion 6's limit of 16; the
  stage uses `oauthfix-home`.
- Not verified: a real harness's handling of `input_required` / -32042 (the stage writes each era's wire by hand);
  oauthfix's own "Sign in as" page in a browser (as in step 8); the Signal's CIMD-registered modern client (DCR is
  used here); CPU cost of the HKDF per reconnect answer.

### Plan step 10 (2026-12-06): full signal, and the four follow-ups

Branch `t3/full-signal-api-key-header`, from `feat/001-gateway` at e3c1a52 (commits: `1add4aa` deriveSubkey, `ebbef57`
`--api-key-header`, `9555857` signal stage, scan and coverage, then the docs commit).

**Full signal.** `scripts/check-001.sh` now runs `install static tests scan gateway egress fixtures passkeys authorize cli
conformance signal grants connections reconnect mcp coverage`; PENDING is gone (only `--deployed` is left to step 11). New:
`test/e2e/signal/run.mjs` (Signal step 2 as written: `oauthfix-work`, `oauthfix-home`, `keyfix`, profiles `work` and
`personal`, the modern client registered by CIMD at `https://cimd.test/modern.json`, two legacy ones by DCR; tool lists,
calls, other-profile refusal with no fixture request, profile change, progress, reconnect), then step 6 (200 warm
calls) and step 5 (the scan). `scripts/check-001/scan.mjs` is the scan. Steps 1, 3 and 4 reuse `conformance`, the
vitest cases with `grants`, `connections`, `reconnect`, `mcp` (availability under load). `fix-*` cases are `-` in
`criteria.tsv`; `coverage.mjs` now fails unless every criterion but 12 has a passing case.

Latency, from the run: `gateway-added time over 200 warm calls: p50 1 ms, p95 2 ms, max 3 ms` (limit 10).

Scan proof (a canary planted in each source of the real run with `SIGNAL_PLANT`, the run exits 1 each time):

```
SIGNAL_PLANT=response  -> keyfix key in a response: planted
SIGNAL_PLANT=log       -> keyfix key in a log: .../signal-gateway.log
SIGNAL_PLANT=recording -> keyfix key in a fixture recording: elsewhere.jsonl
SIGNAL_PLANT=state     -> keyfix key in stored data: .wrangler/state/check-001-signal/planted.bin
clean run:                scanning 324 responses, 6 log files, 4 recordings, 39 stored files, 26 secrets / ok live-secret-scan
```

Exempt places: the `/token` response for the token it issued, the admin session in `/cli/token`, the CLI login code in
`/cli/login/verify`, canaries in the recording of their own fixture. A first scan run failed on the CLI code in the
`/cli/login/verify` answer (intended delivery) and on a PKCE verifier regex that missed `.` and `~`; both fixed.

`scripts/check-001.sh` exit 0 twice in a row (outside the sandbox, `PORT=8810`, `.wrangler/state` removed before the first;
the script removes its own `.wrangler/state/check-001*` and temp directory each run):

```
run 1:  == coverage
        422 cases passed, touching criteria 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13 (all but 12, which --deployed checks)
        check-001: every stage passed (criterion 12 and --deployed are Plan step 11)
        exit 0
run 2:  == coverage
        422 cases passed, touching criteria 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13 (all but 12, which --deployed checks)
        check-001: every stage passed (criterion 12 and --deployed are Plan step 11)
        exit 0
```

**B1, conformance missing-scenario guard.** With `server-tools-list-*` removed from the results before `verify`, the stage
failed: `AssertionError: scenarios of 2026-07-28 with no results ... + 'tools-list'`. Restored; the full runs above pass.

**B2, `deriveSubkey`** (`src/crypto/subkey.ts`; `src/mcp/reconnect.ts` uses it with the same `info`, so existing states stay
valid). Check first: `Cannot find module '../../src/crypto/subkey'`; after: `test/crypto test/mcp/reconnect.test.ts` 31 passed
(`subkey-deterministic`, `-distinct`, `-no-kek`).

**B3, `--api-key-header <name>`.** `connections.api_key_header` already exists since migration 004 (stored empty), so there is
no migration 008. Names: token characters, 1 to 64; `Host`, `Cookie`, `Set-Cookie`, `Origin`, `Connection`, `Upgrade`, `TE`,
`Transfer-Encoding`, `Content-*`, `Mcp-*`, `Proxy-*` refused (`invalid_api_key_header`); `Authorization` is the default and stored
empty. The key goes bare in that header, in `discoverTools` and on calls (`storedCredentials.acquire`); redaction covers it
(it is in `secrets`). Checks failed first (3 vitest cases: header not stored, `Host` accepted, key not in `X-Api-Key`); then
`apikey-header-stored`, `-refused`, `-call` pass. Live: `live-cli-api-key-header` against `keyfix` with `authHeader: "x-api-key"`
(no fixture edit); with `discoverTools` made to ignore the header it failed (`The upstream server did not list its tools`).

**Final verify** (after the last code change): `npm run typecheck`, `npm run lint` exit 0; `npm test`: `Test Files  37 passed (37)`,
`Tests  424 passed (424)`; `npm run test:fixtures`: `tests 24`, `pass 24`, `fail 0`; `python3 scripts/check-docs.py check`:
`Doc check passed`.

Not verified: criterion 12 and every real harness (step 11); the scan's exemptions are as listed, a secret disguised by an
upstream stays out of reach (R-G8's stated limit); p95 uses `Date.now()` in workerd, which advances in whole milliseconds only
at I/O, so the 1-2 ms figures are coarse; run 2 started with `.wrangler/state/check-001*` removed by the script, not by a
manual `rm -rf .wrangler/state` (my `rm` aborted on an unmatched glob).

### Merge of Plan steps 6–10 (2026-12-06)

Each step merged into `feat/001-gateway` with `--no-ff`; after each merge `npm run typecheck`, `npm run lint`,
`npm test` and `python3 scripts/check-docs.py check` passed (295 → 349 → 396 → 418 tests). After step 10, at
`0d45b99`, with `.wrangler/state` removed, `PORT=8831 scripts/check-001.sh` outside the sandbox:

```
== coverage
422 cases passed, touching criteria 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13 (all but 12, which --deployed checks)
check-001: every stage passed (criterion 12 and --deployed are Plan step 11)
exit 0
```

### Review fixes A (round 1: A1 to A7)

Branch `t3/fix-token-and-signal-findings`. Each case failed first on the code before the fix.

| Finding | Case | Failed first | Fix |
|---|---|---|---|
| A1 | `token-repeat-no-grant`, `-predecessor`, `-revoked`, `-lifetime`, `-any`; `lib-empty-client-param` | `client_id=&client_id=<id>`: 401 after a CIMD fetch (no grant); three predecessor replays and a 100-day-old grant and a revoked grant each `200` | `src/token/handler.ts` refuses a repeated parameter (any key), an empty client-auth parameter, a non-form body, Basic plus body client, a client assertion without `client_id`; nothing is forwarded before `locked()` |
| A2 | `token-client-mismatch` | `401` from the library after its CIMD fetch | `locked()` refuses (`invalid_grant`, revoke: `200`) a client that is not the grant's before forwarding |
| A3 | `token-refresh-history` | after 12 rotations the first token gave `invalid_grant`, `revoked_at` null | the eight-hash trim is gone: hashes stay until `cleanUpRevoked` deletes them with the grant. ADR-0006 still says eight (owner to decide) |
| A4 | `mcp-token-audience`, `mcp-token-expired` | behaviour already right (`401`); with the library's audience and expiry checks disabled both return `200` | tests only |
| A5 | `authz-approval-budget`, `live-mcp-availability`, `live-authz-cimd-budget` | availability check with the old approval path: `the approval was refused` (503) | an approval already begun takes its lookups from `AuthorizeState.approvals`, not `cimd`; the e2e checks use the owner's cookie, wait for 4 hung fetches and 20 open streams, then time sign-in 223 ms, approval 88 ms, revoke 116 ms |
| A6 | `scan-selftest-header`, `-client`, `-token-header`, `-cli`; `SIGNAL_PLANT=header|mixup|cli` | the old scan read no headers and exempted whole endpoints | scan reads headers, both admin sessions and every browser session cookie, allowances name path, recipient and part |
| A7 | `live-e2e-tools-list` | expectation came from the response | literal `count`, `whoami` |

Commands (all after the last change): `npm run typecheck`, `npm run lint` clean; `npm test` 435 passed (38 files);
`npm run test:fixtures` 24 passed; `python3 scripts/check-docs.py check` passed;
`scripts/check-001.sh` "every stage passed", 437 cases. `SIGNAL_PLANT=header|mixup|cli` each fail the scan.

### Review fixes B (2026-12-06): findings B1 to B7 of round 1

Each test failed before its fix and passes after. Failing-first output, `vitest run`:

| Finding | Case ids | Failed first with | Fix |
|---|---|---|---|
| B1 | `mcp-barrier-guard-removed`, `-revoked` (`-allowed` is the control) | `expected { content: [...] } to be undefined`; `expected undefined to be -32602` (request sent after the removal) | `credentialed(..., beforeSend)` in `src/egress/guard.ts` runs the authorization check synchronously after DNS and body, before the transport call; `src/mcp/upstream.ts` passes it (early check kept) |
| B2 | `mcp-catalog-refreshed-token` | `expected true to be false` (new token in response and `tool_catalog`) | `fetchFresh` sanitises with `scope.acquired.secrets` |
| B3 | `mcp-catalog-name-secret` | `expected true to be false` (credential in a name) | names screened against all five forms; tool omitted; `tool_name_secret` logged with the connection only |
| B4 | `mcp-upstream-32042-<era>` (3), `mcp-upstream-error-generic` | `expected undefined to be true`; `expected { value: '[redacted]' } to be undefined` | -32042, -32021 and error data with elicitations are an error result naming the connection; other upstream protocol errors keep their code with a generic message and no data |
| B5 | `reconnect-barrier-removed`, `-revoked` | `expected -32042 to be -32602` | `unavailableAnswer` re-runs `stillAllowed`; refusal, no ticket row |
| B6 | `egress-dev-map-authority` (4 paths) | `expected 'http://elsewhere.test' to be 'http://127.0.0.1:9101'` | target built from the mapped origin, only `pathname` and `search` set, origin checked |
| B7 | `connect-oauth-pending`, `-confirm-needs-signin`, `-confirm-profiles`, `live-oauth-pending-confirm` | `expected { label, profiles: [...] } to match { profiles: [] }` | OAuth `POST /admin/connections` joins no profile; new `/admin/connections/tools` and `/confirm`; `yugate connection confirm` |

Verify block (outside the sandbox, `PORT=8795` because another worktree held 8787):

```
npm run typecheck   ok
npm run lint        ok
npm test            Test Files 41 passed (41), Tests 443 passed (443)
npm run test:fixtures   ℹ fail 0
python3 scripts/check-docs.py check   Doc check passed
scripts/check-001.sh   439 cases passed, touching criteria 1-11, 13; every stage passed
```

Not verified: the live e2e case `live-oauth-pending-confirm` was not run against the old CLI to see it fail (the vitest cases for B7 did fail first). The Signal e2e (`test/e2e/signal/run.mjs`) gained two `connection confirm` lines after the OAuth sign-ins, because OAuth connections no longer join profiles on add.

### Merge of review fixes A and B (2026-12-06)

Both merged into `feat/001-gateway` (`f9f0f08`; append conflicts in `criteria.tsv` and Evidence kept both sides).
`npm run typecheck`, `npm run lint`, `python3 scripts/check-docs.py check` passed; `npm test` 42 files, 454 tests.
With `.wrangler/state` removed, `PORT=8833 scripts/check-001.sh` outside the sandbox:

```
== coverage
454 cases passed, touching criteria 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13 (all but 12, which --deployed checks)
check-001: every stage passed (criterion 12 and --deployed are Plan step 11)
exit 0
```

### Review round 2 fixes A (2026-12-06)

Branch `t3/fix-token-cimd-scan`, commits `429d401` (A'1 to A'3), `5a5fad5` (A'4), `4fbff2b` (A'5), `6f39846` (docs). Each test failed first.

| Finding | Test | Failed first with | Fix |
|---|---|---|---|
| A'1 private_key_jwt CIMD client refused | `[token-pkjwt-cimd]` | `400 invalid_request "client_id is required with a client assertion"` | the assertion's claimed `iss` (read as the library reads it) names the client for the grant comparison |
| A'1 assertion `iss` not the grant's client | `[token-pkjwt-issuer-mismatch]` | `invalid_request`, not `invalid_grant` | refused before forwarding, zero outbound requests |
| A'1 identical repeated `resource` | `[token-resource-repeat]` | `400` for two identical values | identical repeats pass to the library; values that differ are refused |
| A'2 leading `?` differential | `[token-leading-question-mark]` | `401` from the library, which had fetched the attacker's CIMD URL | body parsed with `request.formData()`; the `?client_id` key is no client, the assertion's `iss` is compared |
| A'2 forwarded bytes | `[token-parse-differential]` | forwarded body was the raw bytes | only `new URLSearchParams(parsed pairs).toString()` is forwarded (9 awkward bodies) |
| A'2 bogus code for a live CIMD grant | `[token-bogus-code]` | `401 invalid_client` after a metadata fetch | a code whose hash is not `authCodeId` is refused before forwarding |
| A'3 whole retired history read | `[token-refresh-point-lookup]` | 306 rows read with 300 retired, against 7 | `SELECT 1 ... WHERE grant_id = ? AND token_hash = ? LIMIT 1`; reuse still revokes |
| A'4 uppercase scheme | `[authz-cimd-classifier]` | `HTTPS://` and `Https://` ids got no slot (no 503) | `isCimd` is the library's test (`https:` in any case, a raw path) |
| A'5 field-limited allowances | `scan-selftest-field`, `scan-selftest-session-header` | `NOT FOUND` | an allowance names a recipient and a field (JSON member or header) |

A'5 in the e2e: the browser's responses keep headers when the body read rejects (checked: for a 302 `text()` rejects and `allHeaders()` resolves); the CLI's own HTTP exchanges are captured by `test/e2e/signal/capture-fetch.mjs` loaded with `--import` (`cli/` unchanged); `SIGNAL_PLANT` now goes in through the capturing path (a stand-in server through `gw()` and the real CLI). All seven plants fail the run; with the hook disabled, `SIGNAL_PLANT=cli` passes (the hook is what finds it).
`/token` Rules row added to AGENTS.md; the Gotcha for it was rewritten.

Verify block:

```
npm run typecheck   ok
npm run lint        ok
npm test            Test Files 43 passed (43), Tests 462 passed (462)
npm run test:fixtures   ℹ fail 0
python3 scripts/check-docs.py check   Doc check passed
scripts/check-001.sh   464 cases passed, touching criteria 1-11, 13; every stage passed (exit 0)
```

### Review round 2 fixes B (2026-12-06): findings B'1 to B'5

Each test failed before its fix and passes after (`vitest run`; B'1 re-run against the previous `src/admin`, `store.ts`, `migrate.ts`).

| Finding | Case ids | Failed first with | Fix |
|---|---|---|---|
| B'1 | `connect-oauth-pending`, `-confirm-profiles`, `-intended-profiles`, `-confirm-needs-preview`, `-pending-no-profile-add`, `-confirm-catalog-changed`, `-confirm-profiles-changed`; live `live-oauth-intended-profiles` | 7 failed, 1 passed (`expected [ 200, undefined ] to deeply equal [ 409, 'preview_changed' ]`; confirm without a token returned 200) | `connections.pending_profiles` (migration `008-pending.ts`) holds the profiles the connection was added for; trigger `profile_connections_not_pending` refuses any insert for a pending connection; `/tools` returns a single-use 5 minute token bound to generation, catalog hash and profiles (with their members); `/confirm` needs it; `signin` returns `pendingProfiles`, the CLI prints the confirm command with them |
| B'2 | `mcp-catalog-stale-resanitised` | `expected true to be false` (credential in the stale list) | `lastGood` re-reads the credentials from storage, redacts stored rows in all five forms, drops names that hold one, serves nothing if they cannot be read |
| B'3 | `reconnect-barrier-ticket-insert` | link with `ticket=` returned after the membership was removed during the state seal | `issueTicket` is one `INSERT ... SELECT ... WHERE EXISTS` (oauth, generation, live grant, membership); null means no row, no link, answered as an unknown tool (`NoLongerAllowed`) |
| B'4 | `mcp-catalog-label-secret`, `mcp-catalog-name-secret` | `expected false to be true` (event had no `connectionId`) / label equal to the key | log fields carry `connectionId` (the logger has no label field any more), at all four sites |
| B'5 | `mcp-upstream-error-generic` | passed before the fix by design (test-quality finding); mutation check: forwarding the upstream message and data fails it, forcing code -32603 fails it | fake upstream throws -32001 with a marker in message and data; test checks the exact code, the gateway's message, and that no upstream text, data or credential form appears |

Verify block (outside the sandbox, `PORT=8947` because another worktree held 8787):

```
npm run typecheck   ok
npm run lint        ok
npm test            Test Files 42 passed (42), Tests 462 passed (462)
npm run test:fixtures   ℹ fail 0
python3 scripts/check-docs.py check   Doc check passed
scripts/check-001.sh   463 cases passed, touching criteria 1-11, 13; every stage passed
```

Not verified: criterion 12 (`--deployed`). The signal e2e needed no change (its `confirm --profile` lines match the profiles added).

### Merge of review round 2 fixes A and B (2026-12-06)

Both merged into `feat/001-gateway` (`32b6366`; append conflicts in `criteria.tsv` and Evidence kept both sides;
migration `011-pending.ts` renamed `008-pending.ts`, its place in the list, since nothing is deployed).
`npm run typecheck`, `npm run lint`, `python3 scripts/check-docs.py check` passed; `npm test` 43 files, 470 tests.
With `.wrangler/state` removed, `PORT=8835 scripts/check-001.sh` outside the sandbox:

```
== coverage
473 cases passed, touching criteria 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13 (all but 12, which --deployed checks)
check-001: every stage passed (criterion 12 and --deployed are Plan step 11)
exit 0
```

### Review round 3 fixes (2026-12-06): R3-1, R3-2, R3-4, R3-5 and the nits

Each test failed before its fix and passes after (`vitest run`, the fix removed or not yet written; R3-5 with
`node scripts/check-001/scan.mjs`). The owner decided on no further review round.

| Finding | Case ids | Failed first with | Fix |
|---|---|---|---|
| R3-1 | `connect-oauth-confirm-catalog-fresh`, `-catalog-changed-ttl`, `-catalog-upstream-down` (each with no `ttlMs` and with `ttlMs` 3 600 000) | 6 failures: `[200, undefined]` where `[409, "preview_changed"]` was expected; the second `/tools` did not list `surprise`; `/tools` answered 200 with the upstream down | `freshCatalog` in `src/mcp/catalog.ts`: skips the in-memory entry and any fetch in flight, throws when the upstream cannot be listed (no stale rows); `/tools` and `/confirm` use it |
| R3-2 | `connect-oauth-preview-snapshot`, `-snapshot-changed` | `connections: ["someone-else"]` shown where the token bound `[]` (membership changed during the token hash) | one `profilesSnapshot` (only the intended profiles) is shown and bound (`snapshotDigest`); nothing awaited between |
| R3-4 | `reconnect-ticket-lifetime-absolute`, `-idle`, `-claim-before`, `reconnect-lifetime-sql-agrees` | `expected { url, expiresAt } to be null` at the 90-day and 30-day limits; the SQL case needed the shared fragment | `grantLiveSql` in `src/grants/lifetime.ts`, used by the ticket insert, `findTicket` and `claimTicket`; the SQL case compares it with `endedBy` and `stillAllowed` at every boundary |
| R3-5 | `scan-selftest-duplicate-member`, `-duplicate-member-escaped`, `-nested-field`, `-other-cookie`, `-cookie-attribute`, `-cookie-twice`, `-redirect-cli`, `-redirect-script` | `NOT FOUND` for the duplicate member, the other cookie, the attribute and the doubled cookie; `the hook captured nothing for a refused redirect`; `Cannot find module .../hops.mjs` | `scan.mjs` matches an allowance against the exact span (a top-level member once, a header once, one named cookie once; otherwise nothing is allowed); `hops.mjs` records every hop for the CLI hook and `gw()`, then applies the caller's policy (`error` throws the undici error) |
| nits | `connect-oauth-profiles-malformed`, `mcp-catalog-stale-no-kek` | `profiles` as a string, object, number or null was ignored; the stale-catalog test fails when `if (secrets === null) return null` is removed (mutation) | 400 `invalid`; comment in `src/authorize/handlers.ts` corrected; leftovers removed from `test/token/round2.test.ts` |

Verify block (outside the sandbox; a `wrangler dev` left by `check-docs.py run` held 8787 once and was stopped):

```
npm run typecheck   ok
npm run lint        ok
npm test            Test Files 44 passed (44), Tests 484 passed (484)
npm run test:fixtures   ℹ fail 0
python3 scripts/check-docs.py check   Doc check passed
scripts/check-001.sh   492 cases passed, touching criteria 1-11, 13; every stage passed
```

`SIGNAL_PLANT=<each> node test/e2e/signal/run.mjs` fails each time, with: `response` (keyfix key in a response body: POST /mcp),
`header` (in a response header), `mixup` (issued token 1 in a response body: POST /token), `cli` (admin session 1 in a response
body: yugate login), `log` (in a log), `recording` (in a fixture recording: elsewhere.jsonl), `state` (in stored data: planted.bin).

Not verified: criterion 12 (`--deployed`). The CLI's `redirect: "error"` behaviour under the hook is checked by
`scan-selftest-redirect-cli` (same `TypeError: fetch failed`, cause `unexpected redirect`); no `cli/**` file changed.

### Merge of review round 3 fixes (2026-12-06)

Merged into `feat/001-gateway`. `npm run typecheck`, `npm run lint`, `python3 scripts/check-docs.py check` passed;
`npm test` 44 files, 484 tests. The first full check failed once on `[reconnect-state-modified]`: its `flip()` helper
tested the last character but replaced the second-to-last, so about one run in 64 sent the issued state back
unchanged. Fixed in both copies (`2e38c4c`), each bad state now asserted to differ; five reruns of the file passed.
With `.wrangler/state` removed, `PORT=8839 scripts/check-001.sh` outside the sandbox:

```
== coverage
492 cases passed, touching criteria 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13 (all but 12, which --deployed checks)
check-001: every stage passed (criterion 12 and --deployed are Plan step 11)
exit 0
```

Criteria 1 to 11 and 13 are ticked on this evidence. Criterion 12 waits for Plan step 11 (deploy with the owner).

PR: https://github.com/yushanwebdev/yugate/pull/1 (new public repo `yushanwebdev/yugate`; the earlier repo of that name had been renamed `yugate-old`, whose redirect the new repo replaces).

### Plan step 11 (2026-12-06): deploy tooling and the egress probe

Tooling on `feat/001-deploy` (`docs/deploy.md`). `scripts/check-001.sh` on that branch, outside the sandbox:

```
== deployed
  ok live-deployed-rehearsal-pass
  ok live-deployed-rehearsal-own-grant
  ok live-deployed-rehearsal-refuses
  ok live-deployed-rehearsal-bad-input
== coverage
509 cases passed, touching criteria 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13 (all but 12, which --deployed checks)
check-001: every stage passed (criterion 12 is the --deployed check, docs/deploy.md)
exit 0
```

The egress probe, deployed to `yugate-egress-probe.yushanwebdev.workers.dev` with yugate's date and flags, run once from
colo CMB at 2026-12-06T13:36:38Z, then deleted (its URL answers 404 afterwards):

- DoH `fetch` in yugate's own form **works**: A and AAAA for example.com, cloudflare.com, github.com and
  api.githubcopilot.com, all 200 with DNS Status 0, 2 to 38 ms (github.com and api.githubcopilot.com have no AAAA).
  So the step 2 resolver stands; no new decision is needed.
- `node:dns` works too (it is the same DoH `fetch` in workerd).
- Unguarded `fetch`: IP literals 127.0.0.1, 10.0.0.1, 192.168.0.1, 169.254.169.254 and [::1] got **HTTP 403** in 0 to 1 ms;
  public names that resolve to those addresses (`*.nip.io`, `*.sslip.io`, `--1.sslip.io`) got **HTTP 530** in 4 to 761 ms.
  Both are Cloudflare's own refusals, not answers from a private host: from the deployed network an unguarded fetch reached
  no private address. The probe's summary lists any HTTP status as "reached", so its line overstates it; the statuses are the
  evidence. This is platform behaviour on top of option A of O2, not a replacement for yugate's guard.

### Plan step 11 (2026-12-06): deployed to `gate.yushanweb.dev`, live observation (criterion 12)

Deployed with `npm run deploy` from `feat/001-deploy` (version `bbcf2234`); `YUGATE_KEK_K1` and `YUGATE_SETUP_SECRET` put
by the owner in their own shell; first passkey registered at `/setup`; `wrangler secret delete YUGATE_SETUP_SECRET`
afterwards (`wrangler secret list` shows only `YUGATE_KEK_K1`). GitHub added as connection `github`
(`https://api.githubcopilot.com/mcp/`, API key) in `default`. The Rate Limiting namespace ids 1001 and 1002 were accepted.

The first `--deployed` run exposed three defects of the check, not the gateway (fixed in `eda91c4`): admin cases after
the 15-minute idle outlived the admin session; warm overhead read from Server-Timing is structurally 0 ms in
production, because the Workers clock advances only on I/O; the cold call paid a new TLS connection that the warm
baseline did not. The second run (`scripts/check-001.sh --deployed https://gate.yushanweb.dev --cold-start --waive
deployed-foreign-host`, from Sri Lanka, edge colo CMB):

```
  ok deployed-url, deployed-401-challenge, deployed-metadata, deployed-origin-403
  WAIVED deployed-foreign-host (Cloudflare routes by Host; covered locally)
  ok deployed-second-hostname: https://yugate.yushanwebdev.workers.dev answered 404, not the gateway
  ok deployed-setup-410
  ok deployed-setup-secret-deleted: the Worker holds 1 secret(s), none of them the setup secret
  ok deployed-egress-probe: DoH works
  ok deployed-owner-approval
  ok deployed-github-call: github__get_me returned a result
  FAIL deployed-latency-warm: p50 52.4 ms, p95 131.2 ms, max 204.1 ms; edge baseline median 54.4 ms, wall median 632.9 ms, upstream median 525 ms
  FAIL deployed-harness-grants: the owner's admin session had ended before the run (checked by hand below)
  ok deployed-mcp-list: claude: yugate ... ✔ Connected | codex: yugate ... enabled OAuth
  FAIL deployed-cold-start: 435 ms over the warm baseline (wall 2031 - upstream 1390 - baseline 206; baseline 190 to 224 ms)
  FAIL deployed-check-grant-revoked: no sign-in within 300 s (the prompt was not relayed); revoked by the owner by hand
```

`yugate grant list` afterwards (by hand, the owner signed in):

```
ID                CLIENT                        HOW   PROFILE  APPROVED          STATE
4l4bk4xqnZxIGZOB  Claude Code                   cimd  default  2026-12-06 13:57  active             (tool call recorded)
JWdX63ngZe0ty-GM  Codex                         cimd  default  2026-12-06 13:58  revoked (reapproval)
gsvS9H1POb04mmtZ  Codex                         cimd  default  2026-12-06 14:00  active             (tool call recorded)
kbXqBfHxSIPYm7p3  Google Antigravity            cimd  default  2026-12-06 14:02  active             (tool call recorded)
GEr-WVnJUFSQv7yS  yugate check-001 (revoke me)  dcr   default  2026-12-06 14:07  revoked (owner)
OXMZ2PF_cNVLLs7j  yugate check-001 (revoke me)  dcr   default  2026-12-06 14:35  revoked (owner)
```

All three harnesses registered with a Client ID Metadata Document (Codex: `https://chatgpt.com/oauth/codex/client.json`,
loopback redirect; Antigravity: hand-pasted code). Claude Code also called `github__get_me` through yugate from this
session. Claude Desktop never reached the consent page; the owner dropped it.

Reading of the misses. Warm: the edge baseline (54 ms) is the client's round trip; the further ~50 ms per call matches the
hop from the CMB edge to the Durable Object's location, which the Target's "client near the Durable Object" excludes, so
the 15 ms figure is untested, not met. Cold: 435 ms is the gateway's own wake-up (isolate, object, key unwrap, upstream
client) and misses the 300 ms Target. Both go to [004](004-speed-from-anywhere.md).

Not recorded yet: CPU time per MCP request from Workers observability; per harness, the protocol revision it spoke and
whether it declared URL-mode elicitation. Criterion 12 is ticked on the evidence above (owner decision).

## Review

Written by cross-review: findings with evidence, and the verdict.

### Round 1 (2026-12-06): GPT (`gpt-6.2-sol`, high) and Gemini (`gemini-4-neon`, high), diff `3206afe...0d45b99`

Independent: the builders were Anthropic (Sonnet); both reviewers are other vendors. Both verdicts: **not ready**.
Both ran typecheck, lint, the doc check, `npm test` (424) and the fixtures (24); neither ran the browser stages.
Firecrawl was unavailable to Gemini; it used the installed sources. Findings merged (reviewer in brackets), with the fixer slice:

| # | Severity | Finding | Evidence | Fix slice |
|---|---|---|---|---|
| 1 | Blocker | `/token` wrapper forwards requests with repeated parameters to the library, which drops empty client-auth values first: `client_id=&client_id=<id>` skips grant existence (anonymous CIMD fetch), predecessor reuse, lifetimes, the revocation marker and profile/scope checks [GPT 1, Gemini 1] | Gemini: live `wrangler dev` (DoH + CIMD fetch recorded) and three replays each `200` with `revoked_at` null; a 100-day revoked grant `200` | A1 |
| 2 | High | Authorization point runs before the egress guard's DNS/body awaits; a removal or revocation in between still sends [GPT 2] | source: `src/mcp/upstream.ts:59`, `src/egress/guard.ts:104` | B1 |
| 3 | High | Catalog sanitised with the pre-refresh credential; a refreshed token echoed in a definition is stored and served [GPT 3, Gemini 3] | Gemini: stored `definition_json` contains the new token | B2 |
| 4 | High | Catalog name columns persist upstream and exposed names unredacted [GPT 4] | source: `src/mcp/catalog.ts:72,101` | B3 |
| 5 | High | Upstream `-32042` with a URL passes through to the harness (phishing a yugate reconnect) [Gemini 2] | Gemini: thrown error carries the upstream URL | B4 |
| 6 | High | Availability check sends the CIMD requests without the owner's cookie, so nothing hangs; the CIMD budget test expects an open approval to get 503 [GPT 6, Gemini 4] | source: `test/e2e/mcp/run.mjs:402-447`, `src/authorize/handlers.ts:87` | A5 |
| 7 | Medium | Mismatched `client_id` at `/token` makes the library fetch a CIMD document before refusing [Gemini 5] | Gemini: live CIMD request recorded | A2 |
| 8 | Medium | Only eight retired refresh hashes are kept; replay of an older one returns `invalid_grant` without revoking (criteria 3, 10; ADR-0006 says eight) [GPT 8] | source: `src/token/handler.ts:199` | A3 (+ ADR-0006 wording to the owner) |
| 9 | Medium | Reconnect ticket issued when the connection leaves the profile during `acquire()` [Gemini 6] | Gemini: `input_required` with URL, 1 ticket row | B5 |
| 10 | Medium | Local egress fixture rewrite resolves an upstream path as a relative URL and can change the authority [GPT 5] | source: `src/egress/guard.ts:43` | B6 |
| 11 | Medium | OAuth connections are saved before any tool preview (criterion 6) [GPT 9] | source: `src/admin/handlers.ts:125`, `cli/yugate.mjs:116` | B7 |
| 12 | Medium | Secret scan: no headers, no browser sessions, first admin session overwritten, whole-endpoint exemptions incl. `/^cli$/` [GPT 7, Gemini 7] | source: `test/e2e/signal/run.mjs:340,357,427,513-540`, `scripts/check-001/scan.mjs:41` | A6 |
| 13 | Medium | No criterion 10 cases for a foreign-audience or expired access token at `/mcp` [Gemini 7] | `grep -rn audience test/ src/` empty | A4 |
| 14 | Low | Signal's exact OAuth tool list is derived from the response [GPT 10] | source: `test/e2e/signal/run.mjs:396` | A7 |

Holds up (both): edge admission, egress policies and DoH checks, envelope AAD and HKDF subkeys, passkey and consent
binding, CLI loopback PKCE, upstream callback checks and generation compare-and-set, bearer-in-arguments refusal,
progress isolation, `requestState` sealing, the logger allowlist. Not verified by either: browser stages, criterion 12,
CIMD against a real HTTPS upstream.

### Round 2 (2026-12-06): GPT and Gemini, diff `20ed8f9...f9f0f08` (the round 1 fixes)

Both verdicts: **not ready**. Both ran typecheck, lint, the doc check, `npm test` (454), the fixtures (24) and the
scan self-tests (9); Gemini also probed `wrangler dev --local` live. Round 1 status: GPT 8 fixed, 6 partly (A5, A6,
B2, B3, B5, B7); Gemini 13 fixed, 1 partly (A2). New or remaining findings, merged, with the fixer slice:

| # | Severity | Finding | Evidence | Fix slice |
|---|---|---|---|---|
| R2-1 | High | `/token` refuses valid `private_key_jwt` CIMD clients (assertion without `client_id`) and two identical `resource` values, which the library accepts [GPT 1] | GPT: library `200`, wrapper `400` for the same signed request | A'1 |
| R2-2 | High | OAuth activation without preview: `/confirm` needs no `/tools` call, profile-add accepts a pending connection, `signin` prints a bare `confirm` that lands in `default` [GPT 2] | source and the passing `pending.test.ts:59` | B'1 |
| R2-3 | High (defence in depth) | Stale catalog fallback serves stored rows verbatim [GPT 3] | GPT: seeded row returned `returnedStoredCredential: true` | B'2 |
| R2-4 | Medium | Leading `?` in a `/token` body: `URLSearchParams` and workerd `formData()` disagree, so a `client_assertion` `iss` drives a CIMD fetch past the client check; refresh vs revoke disagreement [Gemini 1] | Gemini: live `wrangler dev`, `cimdfix` recorded `GET /modern.json` | A'2 (+ AGENTS.md rule: second parsing mismatch) |
| R2-5 | Medium | Every refresh reads all retired hashes for the grant (O(N) row reads) [GPT 8, Gemini 2] | GPT: 100,000 rows read vs 1 for a key lookup | A'3 |
| R2-6 | Medium | Reconnect ticket inserted after awaits that follow the last authorization check [GPT 4] | GPT: `insertedWhileMember: false, returnedReconnectLink: true` | B'3 |
| R2-7 | Medium | CIMD classifier misses an uppercase `HTTPS` client id that the library fetches; approval-budget test overstates "without consuming" [GPT 6] | GPT: `wrapperCimdClassifier: false`, `metadataFetches: 1` | A'4 |
| R2-8 | Medium | Secret scan: redirect responses lose headers, CLI HTTP exchanges uncaptured, plants inserted after collection, allowances not limited to the field [GPT 5] | GPT: scanner returned `[]` for two synthetic leaks | A'5 |
| R2-9 | Medium | Catalog omission log can carry the credential when the label equals it [GPT 7] | GPT: `loggedKnownCredential: true` | B'4 |
| R2-10 | Low | Generic upstream-error test passes if every error became `InternalError` [GPT 9] | source | B'5 |

### Round 3 (2026-12-06): GPT and Gemini, diff `8faf3b2...32b6366` (the round 2 fixes)

GPT's first run was stopped by OpenAI's cybersecurity filter part-way; a retry with a narrower brief completed.
Both verdicts: **not ready**, on narrower findings. Both ran `npm test` (470) and the scan self-tests (11); Gemini
also ran 15 body-encoding probes against `wrangler dev --local` (leading `?`, BOM, CRLF, `+`/`%2B`, charsets,
multipart, gzip, near-cap bodies), all agreeing with the library with zero stranger CIMD fetches.
Round 2 status: GPT 7 complete, 3 partial (R2-2, R2-6, R2-8); Gemini 9 fixed, 1 partial (R2-2).

| # | Severity | Finding | Evidence |
|---|---|---|---|
| R3-1 | High | `/admin/connections/confirm` reuses the in-memory catalog cache, so a catalog changed upstream within its TTL (60 s default, up to 24 h) is confirmed with `200` [Gemini 1, GPT other 1] | Gemini: live run, `listCalls: 1` after confirm, connection joined `default` |
| R3-2 | Medium | `/tools` reads the profiles twice around an await: the token can bind a different membership snapshot from the one shown [GPT 2a] | source: `src/admin/handlers.ts:229-235`, `src/connections/pending.ts:40` |
| R3-3 | Medium | An assertion-only retry of a redeemed code reaches the `code_reuse` revocation before the library verifies the assertion [GPT other 2] | source: `src/token/handler.ts:168,237` |
| R3-4 | Medium | The reconnect ticket insert checks the revocation marker but not the 90/30-day lifetimes [GPT other 3] | source: `src/connections/tickets.ts:48`, `src/mcp/authorize.ts:17` |
| R3-5 | Medium | Scan: redirect hops of CLI and scripted requests are not captured; a duplicate JSON member or another cookie on an allowed response hides a canary [GPT 2b] | GPT: scanner returned `[]` for both synthetic cases |

Nits (both): a stale comment in `src/authorize/handlers.ts:197`; a non-array `profiles` silently ignored at
`src/admin/handlers.ts:196`; leftovers in `test/token/round2.test.ts:222,226`; the missing-KEK branch of the stale
catalog has no direct test.

## Shipped

Written by release: what was released, where, and the signal's result afterwards.

2026-12-06: deployed to https://gate.yushanweb.dev (Worker `yugate`, one SQLite Durable Object) from PR #1 and PR #2.
Local signal: `scripts/check-001.sh` 509 cases, exit 0. Live: criterion 12 met for Claude Code, Codex CLI and
Antigravity (Claude Desktop dropped by the owner); the speed Target missed live and moved to
[004](004-speed-from-anywhere.md). See Evidence, Plan step 11.
