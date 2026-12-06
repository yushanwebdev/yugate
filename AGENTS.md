# AGENTS.md

yugate: a single-owner MCP gateway on Cloudflare Workers with one SQLite Durable Object.

## Commands

CI runs the `sh bootstrap` block, then the `sh verify` block. Only put commands that finish in them.

```sh bootstrap
npm ci --ignore-scripts
npx --no-install playwright install --with-deps chromium-headless-shell
```

- One test file (fast loop): `npx --no-install vitest run test/edge.test.ts`
- Passkey pages in a real browser: `node test/e2e/passkeys/run.mjs` (headless Chromium, own gateway)
- Consent and approval in a real browser against the fixtures: `node test/e2e/authorize/run.mjs`
- Grants in a real browser (approved, listed and revoked with the command line, refresh reuse): `node test/e2e/grants/run.mjs`
- The gateway core in a real browser, all three protocol revisions, and availability under load
  (own gateway and fixtures): `node test/e2e/mcp/run.mjs`
- OAuth upstream connections in a real browser (add, sign in with a passkey on the ticket page, the
  callback attacks, a restart mid-flow, refresh races, a redirected token endpoint; own gateway and
  fixtures): `node test/e2e/connections/run.mjs`
- Reconnect elicitation in a real browser (three protocol eras, tokens revoked at the upstream, the link
  followed with a passkey, link and `requestState` misuse; own gateway and fixtures):
  `node test/e2e/reconnect/run.mjs`
- The official conformance suite against the gateway, both revisions (own gateway, fixtures, and the
  adapter in `scripts/conformance/`): `node test/e2e/conformance/run.mjs`
- The Signal as written (the three clients, the latency guard, and the secret scan over every response,
  log line, fixture recording and stored file; own gateway and fixtures): `node test/e2e/signal/run.mjs`.
  `SIGNAL_PLANT=response|header|mixup|cli|log|recording|state` plants a canary in that source (`mixup`: one client's token in another's `/token` response) first and the run must fail.
  The scan checked against itself: `node scripts/check-001/scan.mjs`
- The whole 001 signal, stage by stage, stopping at the first failure (outside any sandbox; needs
  `npm ci`, Chromium and `python3`): `scripts/check-001.sh`
- The `yugate` command line: `node cli/yugate.mjs --help`; end to end in a real browser (own gateway
  and fixtures, needs `python3`): `node test/e2e/cli/run.mjs`
- Fixture smoke tests (Node, not vitest): `npm run test:fixtures`; all fixtures running until Ctrl-C:
  `node scripts/fixtures.mjs --manifest <file>` (interfaces: `test/fixtures/README.md`)
- Deploy and the live check (the owner runs them; Plan step 11): `docs/deploy.md`. `npm run deploy` is the deploy;
  `scripts/check-001.sh --deployed <url>` is the check, rehearsed locally by `node test/e2e/deployed/run.mjs`
- Run the app: `npm run dev` → `http://localhost:8787` (not `127.0.0.1`: a foreign `Host` gets 403)

```sh verify
npm run typecheck
npm run lint
npm test
scripts/check-001.sh
```

## Layout

- `src/worker.ts` refuses what it can before the object; `src/admission.ts` holds the checks the
  object repeats; `src/gateway.ts` is the Durable Object.
- Each area exports its routes (`src/<area>/routes.ts`, listed in `src/routes.ts`) and its page
  handlers (listed in `src/pages.ts`). A path that is not listed gets 404 at the edge.
- `src/token/` wraps every `/token` request (refresh reuse rule, ADR-0006); `src/grants/` holds revocation,
  grant lifetimes and the object's alarm (cleanup retries, purge of unapproved clients).
- `src/mcp/` is `/mcp`: the grant check, the per-connection tool catalog, sticky exposed tool names,
  `tools/call` with the authorization point, redaction, budgets and in-memory rate buckets.
  `credentials.ts` is the interface step 8 adds refresh behind. `reconnect.ts` answers a call to a
  connection that needs signing in again, per protocol era (ADR-0011), and seals `requestState`.
- `src/crypto/` is envelope encryption of credentials (`envelope.ts`) and `deriveSubkey` (`subkey.ts`):
  every key derived from the key-encryption key goes through it, one `info` string per purpose.
- `src/connections/` is how yugate is a client of an upstream: API-key rows (the key goes in
  `Authorization: Bearer`, or bare in the header `--api-key-header` named, `api-key-header.ts`) and, for OAuth,
  `register.ts` (discovery and the registration order), `setup.ts` (add and preview),
  `tickets.ts` (`issueTicket` is what step 9's reconnect link calls), `flows.ts` (start and finish
  of one sign-in), `oauth-credentials.ts` (the provider behind `src/mcp/credentials.ts`: refresh,
  single flight, compare-and-set) and `handlers.ts` (ticket page, callback, client document).
  Routes with an id in the path are `prefix: true` entries in `src/routes.ts`.
- An OAuth connection is pending (`connections.pending_profiles`, `src/connections/pending.ts`): saved in no
  profile, with the profiles it was added for kept. After sign-in `/admin/connections/tools` shows its tools and
  returns a single-use preview token bound to the catalog and the profiles (and who is in them) as shown;
  `/admin/connections/confirm` needs that token and joins exactly those profiles, or refuses. A trigger refuses
  every other way of adding a pending connection to a profile. `signin` prints the confirm command for them.
- `cli/` is the `yugate` command line: plain Node with no dependencies, using only the admin API
  (`src/admin/`) and the sign-in routes (`src/cli-login/`).
- Every test title starts with `[case-id]`, and the id has a row in `scripts/check-001/criteria.tsv`.

## Rules

A rule with nothing enforcing it is a guideline. When the same mistake happens twice, add the rule
here and enforce it at the highest level that works (design, types, lint, test, prose last).
Delete a row once the mistake is impossible.

| Rule | Enforced by |
|---|---|
| Every env var the code reads is in `.env.example` with a comment | `scripts/check-docs.py check` |
| Documented commands still run | `scripts/check-docs.py run` |
| `.scratch/` is never committed | `scripts/check-docs.py check` |
| `/token` forwards only the body it parsed, parsed the way the library parses it | `test/token/round2.test.ts` `[token-parse-differential]`, `[token-leading-question-mark]` |
| Only the allowlisted logger writes logs (ADR-0013) | lint `no-console`, `test/logger.test.ts` |
| A library upgrade keeps the internals yugate reads (ADR-0009) | `test/library-contract.test.ts` |
| Never edit vendored conformance files (`test/fixtures/conformance-ref/`) | human review |
| Never edit the Decisions section of a file in `docs/work/` | human review |
| Changes to an ADR in `docs/decisions/` go to a human | human review |
| Anything that weakens a security case of 001 criterion 10 goes to a human | human review |
| Ask a human before deploying (`wrangler deploy`) | human review |
| Ask a human before changing secrets (`wrangler secret`) | human review |
| Ask a human before breaking a public API or external contract, e.g. tool names | human review |
| Once deployed, ask a human before writing a database migration or deleting data | human review |

## Gotchas

- The library only warns about a missing `global_fetch_strictly_public` flag, and `console.*` is
  silenced: keep `./log/console` the first import of `src/worker.ts`.
- `@cloudflare/vitest-pool-workers` is deprecated; tests use its successor `@cloudflare/vitest-plugin`.
- WebAuthn takes no IP address as an RP ID, so local runs use a `localhost` issuer. To register the
  first passkey locally: `npm run dev -- --var YUGATE_SETUP_SECRET:<random>`.
- Headless Chromium does not start in a macOS Seatbelt sandbox (`bootstrap_check_in ... Permission
  denied`): run the browser check and `scripts/check-001.sh` outside it.
- TypeScript stays on 6.0: `typescript-eslint` 8 does not accept 7.
- In a sandbox that cannot write `~/Library`, point `WRANGLER_LOG_PATH`, `WRANGLER_REGISTRY_PATH`
  and `MINIFLARE_REGISTRY_PATH` at a temp directory (`scripts/check-001.sh` already does).

- `wrangler.jsonc` is the production config minus the hostname: `workers_dev` and preview URLs off, `YUGATE_KEK_K1` in
  `secrets.required` (a deploy refuses without it; local runs and vitest only warn). It sets no `routes` and no
  `YUGATE_ISSUER`: a route makes `wrangler dev` answer under that hostname (every local run gets 403). `npm run deploy` passes
  the custom domain and the issuer, so a bare `wrangler deploy` has neither (no route, every request 500). `test/deploy-config.test.ts`
  keeps the two equal and the config free of both.
- `globalThis.fetch` is the egress guard (`src/egress/`): an anonymous GET only. Anything with a
  credential or a body goes through `credentialedFetch`.
- The MCP SDK client wraps whatever its custom `fetch` throws: to report an egress refusal, keep the
  `EgressError` aside (`src/connections/upstream.ts`).
- `/token` answers only for grants it has a `grant_meta` record of, and never looks a client up for any other: a check that needs the
  library's own client lookup (a Client ID Metadata Document fetch) seeds a grant first with `test/e2e/grants/seed.mjs`.
- `src/token/handler.ts` is the only way to the OAuth library for `/token`. It parses the body with the library's own
  parser (`request.formData()`, which keeps a leading `?` in the first key; `new URLSearchParams(text)` strips it) and
  forwards only a canonical re-encoding of what it parsed, never the raw bytes. It refuses what it cannot read the way the
  library does (a repeated parameter other than an identical `resource`, an empty client parameter, a non-form body) and a
  `client_id` that is not the grant's, before any grant check passes. With a client assertion and no `client_id` it compares
  the assertion's claimed `iss` (unverified, as the library reads it) with the grant's client; the library verifies the
  signature. A code that is not the grant's recorded `authCodeId` is refused before forwarding. The library drops empty
  `client_id` values before it counts repeats (`[lib-empty-client-param]`), and fetches a Client ID Metadata
  Document before comparing clients. Retired refresh hashes are kept until the grant ends (ADR-0006) and are
  looked up by primary key, never read whole.
- Approvals already begun (owner session and passkey) take their metadata lookups from `AuthorizeState.approvals`,
  not `cimd`: anonymous `/authorize` traffic that fills `cimd` must not refuse the owner (criterion 13).
- `workerd` has no `fetch` `redirect: "error"`, and its `node:dns` calls the global `fetch` against
  `cloudflare-dns.com`, so the `node:dns` resolver is not independent of the DoH one.
- Upstream calls run through one shared SDK client per connection; the per-call scope (principal,
  credential generation) travels in an `AsyncLocalStorage` (`src/mcp/upstream.ts`) into its custom
  `fetch`, where the authorization point runs synchronously before the send. Use `client.request`,
  not `callTool` (which would validate output schemas and mirror `Mcp-Param-*` headers).
- The authorization point runs twice: early in `src/mcp/upstream.ts`, and again as the `beforeSend` the
  egress guard calls after DNS and body preparation, with no await before the send. `McpState.transport`
  takes it as its third argument; a test transport that ignores it skips the second check (use the real
  guard over `fakeNet`, as `test/mcp/authorization.test.ts` does).
- A fake upstream that speaks 2026 turns a thrown `UrlElicitationRequiredError` into -32603: set
  `legacyOnly` to make it answer -32042 (`test/mcp/upstream.ts`).
- SDK servers stamp `ttlMs: 0` on every `tools/list`, so the 60 s default only applies to upstreams
  that omit it (the fixture's `stripTtl`).
- A callback and the ticket page's `start` answer from SQLite only (`upstream_flows`, `tickets`): the
  object may restart between them. Only a finished flow clears the `__Host-yg_f` cookie, so a stranger's
  refused request cannot wipe the owner's.
- `McpState.anonymous` is the egress path for discovery (anonymous GET); a test replaces it together with
  `McpState.transport`. A PKCE verifier is sealed with kind `pkce_verifier` and wiped when the flow is taken.
- `ctx.mcpReq.requestState()` is the raw string the client sent: the SDK verifies nothing unless a hook is
  configured, so `src/mcp/reconnect.ts` opens it itself (key derived from the KEK, bound to grant and call).
  A stateless 2025-era request knows no `initialize` capabilities; the call path reads `client_caps` instead.
- A reconnect ticket is only good while its grant is live and the connection is still in the grant's profile
  (`findTicket` and `claimTicket` in `src/connections/tickets.ts` check it in SQL).
- A log line names a connection by `connectionId`, never its label: a label is free text and can equal a credential
  (the logger has no field for it). `issueTicket` returns null when its one INSERT found the grant, profile
  membership or generation changed; callers answer as for an unknown tool.
- The stale catalog (`src/mcp/catalog.ts`) is redacted again on serve with the credentials read from storage, and is
  not served at all when they cannot be read.
- An upstream asking for input surfaces as `-32021` or `input_required`; both become an error result
  naming the connection.
- `/admin/connections/tools` and `/confirm` list the upstream with `freshCatalog` (`src/mcp/catalog.ts`): never the in-memory
  entry, never a fetch another caller began, never the stale rows. Anything else that binds the owner to a tool list does the same.
  `/tools` binds one profile snapshot (`profilesSnapshot`) to the token and shows that same snapshot.
- A reconnect ticket is checked against the grant's 90-day and 30-day limits at insert, lookup and claim with `grantLiveSql`
  (`src/grants/lifetime.ts`), not only the revocation mark: the alarm may be hours behind.
- The secret scan matches an allowance against the exact span of the captured text (`scripts/check-001/scan.mjs`): a JSON member
  that is there once, a header once, a `set-cookie` allowance names its cookie. Never parse and re-serialise. Redirect hops are
  captured by `test/e2e/signal/hops.mjs` (the CLI hook and `gw()`); scripts of the signal run send requests through them.

## Read when

- Before naming a concept or changing what the product does: `docs/product.md`
- Before starting a piece of work: its file in `docs/work/`
- Before changing a design choice: the ADRs in `docs/decisions/`
- Before relying on a library or protocol fact: `docs/research/`

Each piece of work has one file in `docs/work/`. Only files with `status: open` or `building` describe
current work; a shipped one is history, so check its file paths against the code before relying on them.
Throwaway notes go in `.scratch/`.
If your change makes a line in these docs untrue, fix or delete that line in the same PR, and report the commands you ran and their output.
