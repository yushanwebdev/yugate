# Deploying yugate

The sections below describe each part as it was built (M2 to M6). To deploy without typing wrangler commands by hand, use [Automated deployment](#automated-deployment) at the end: after a one-time setup, every merge to `main` that passes CI is deployed.

## The authorization server (M2)

What exists after M2: discovery documents, `/authorize` with consent, `/token`, `/register` and `/revoke`. `/mcp` and the admin app arrive in M3 to M5 (below).

## One-time Cloudflare setup
1. **D1**: `wrangler d1 create yugate`, put the id in `crates/worker/wrangler.toml`, then `wrangler d1 migrations apply DB --remote`.
2. **Access**: create a self-hosted application for `<gateway-host>/authorize*` with an Allow policy for your email only. Copy its audience tag into `ACCESS_AUD_CONSENT`, set `ACCESS_TEAM_DOMAIN` (`<team>.cloudflareaccess.com`) and `OWNER_EMAIL`. The Worker verifies the assertion itself, so a wrong Access policy fails closed.
3. **Secrets** (random, at least 32 bytes, base64url):
   - `TOKEN_KEYS` = `{"active":"k1","keys":{"k1":"<key>"}}`
   - `CSRF_KEY` = `<key>`
   Key rotation: add `k2`, make it `active`, keep `k1` listed until every token signed with it has expired (see DD1).
4. **Hostnames**: set `GATEWAY_HOST` and `ADMIN_HOST`, and add them as custom domains. `workers_dev` is off.
5. **Client allowlist and profile** (until the admin app exists in M5):
   ```
   wrangler d1 execute DB --remote --command "INSERT INTO allowed_clients VALUES ('claude.ai')"
   wrangler d1 execute DB --remote --command "INSERT INTO profiles (name, version, description) VALUES ('default', 1, 'Starter profile')"
   ```
   A client reaches the consent page only if its `client_id` host is in `allowed_clients`; dynamically registered clients also need `approved: true` in their `kv` row.

## Tests
`cargo test --workspace` runs the core, including the whole authorization flow against in-memory stores.
`crates/worker/tests/integration/run.mjs` runs the real Worker on workerd with D1 and Durable Objects, a fake Access certs endpoint and a fake client metadata host, plus Playwright consent tests. It needs `worker-build --release --panic-unwind`, `wrangler` and (for the browser part) Playwright. `ENVIRONMENT=test` and its helper variables exist only in the test's `.dev.vars` and must never be deployed.

## Known limits of the authorization server (M2)

- **Test hooks.** `ACCESS_CERTS_URL` and `TEST_CIMD_ORIGIN` take effect only when `ENVIRONMENT=test` **and** `GATEWAY_HOST` starts with `localhost:` or `127.0.0.1:`. Setting `ENVIRONMENT=test` on a deployed host does nothing.
- **Allowlist trusts a host.** Every path on an allowlisted host is a valid `client_id`. Only add hosts that do not serve user-controlled content.
- **CIMD document hash.** It is recorded on the consent request, the code and the grant so admin can show which document a grant was approved against. It is not re-checked at `/token`: the code is bound to the `client_id` and the exact `redirect_uri` that consent saw, which is what a changed document could otherwise alter.
- **Rate limits (C35).** Per caller address, as Cloudflare reports it in `cf-connecting-ip` (an IPv6 address counts as its /64): `/token` 120 a minute, `/revoke` and `/authorize` 60 a minute, consent decisions share the authorize bucket, `/register` 10 an hour per address and 200 an hour in total. Callers with no address share one bucket. The numbers are far above real use (a refresh an hour, one consent per login); codes and tokens carry 256 bits, so this is flood protection, not a guessing defence. A throttled call gets `429` with `Retry-After` set to the time left in its window, and a caller already over the limit costs a read, not a write. The isolation is modest: claude.ai calls from shared addresses, so someone else using the same connector can use up this gateway's share for that address (DD9).
- **Storage growth.** A daily cron (`17 4 * * *`, `[triggers]` in `wrangler.toml`) deletes authorization codes and consent requests older than a day, rate-limit windows older than two hours, and unapproved dynamically registered clients older than a week. Approved clients, grants and the audit log are never purged. Each statement deletes in batches of 1000 and the run logs what it deleted (`wrangler tail`).
- **Consent cookie.** One slot: starting a second `/authorize` in another tab invalidates the first tab's consent page (it shows the safe 403 page; reload the original link).

## The MCP endpoint (M3)

`/mcp` serves each grant the tools of its profile version. Until the admin app (M5) and upstream connections (M4) exist, connections and tool policy are seeded with SQL (`wrangler d1 execute DB --remote --command "..."`). The tables are in `migrations/0002_mcp.sql`:

1. `connections` — one row per upstream: `alias` (the prefix in `alias__tool`, `[a-z][a-z0-9-]{0,15}`, never changed), `url`, `trust` (`trusted` or `untrusted`; untrusted caps the list freshness hint at one hour), `ttl_ms`, `result_policy` (JSON; the default is text only with links defanged).
2. `tool_snapshots` — the reduced definition (`name`, `title`, `description`, `inputSchema`, `outputSchema`) and its canonical hash (SHA-256 of the key-sorted compact JSON). A snapshot is served only if `approved = 1` **and** its stored text still hashes to `hash`.
3. `bindings` and `binding_tools` — which connections and which approved snapshot of which tool a profile version exposes, with optional argument constraints, for example `[{"pointer":"/account","rule":"one_of","values":["work"]}]` (rules: `one_of`, `absent`, `max_len`, `max`, `min`).

A grant whose profile version is missing or `active = 0` is refused at `/mcp`. Every forwarded call writes an `intent` row to `audit` before the upstream call and a `result` row after it; denied calls write one `result` row. Rows hold sizes and digests, never content. Nothing updates or deletes them (a test checks the source).

What a client sees: exposed names are `alias__tool`; results are reduced by the connection's `result_policy` (images, audio, resource links and embedded resources are dropped unless allowed; annotations and `_meta` are always dropped); an upstream failure or error body is replaced by fixed text. Streaming progress (SSE) and upstream credentials arrive with M4. Conformance scenarios that call tools by fixed names (`test_simple_text`, ...) cannot pass by design, because exposed names are prefixed.

## Upstream connections (M4)

The admin hostname (`ADMIN_HOST`) is a second Access application, with its own audience tag in `ACCESS_AUD_ADMIN`, covering `/admin*`, `/api/admin/*` and `/oauth/upstream/callback/*`. The Worker verifies the assertion itself on every call, so a wrong Access policy fails closed. Add one more secret, `UPSTREAM_KEYS` (`{"active":"k1","keys":{"k1":"<exactly 32 random bytes, base64url>"}}`), which seals upstream tokens and client secrets (C30). Apply `migrations/0003_upstream.sql`.

Until the admin screens exist (M5) the API is driven with `curl`. Every write needs `Content-Type: application/json`, the header `X-Yugate-Admin: 1` and `Origin: https://<ADMIN_HOST>`; from a terminal, send the Access cookie (`CF_Authorization`) too.

1. **Create**: `POST /api/admin/connections` with `{"alias":"notion","url":"https://mcp.notion.com/mcp","auth":"dcr","trust":"untrusted","scopes":[]}`. `auth` is `none`, `dcr` (the gateway registers itself with the upstream, RFC 7591) or `static` (add `"client":{"client_id":"...","client_secret":"...","auth_method":"client_secret_basic"}`). The gateway discovers the upstream's protected-resource and authorization-server metadata and **pins** the resource, issuer and endpoints (C39). Endpoints on another site than the resource or issuer are refused. When the issuer is not the resource's own or a known vendor's, the response carries `typed_confirmation` and you must type the issuer's host to continue.
2. **Confirm**: `POST /api/admin/connections/{id}/confirm` (with `{"typed":"<issuer host>"}` when asked).
3. **Authorize**: `POST /api/admin/connections/{id}/authorize` returns `authorization_url`. Open it in the same browser session. The upstream returns to `/oauth/upstream/callback/{id}`, which only completes in the Access session and identity that started it, once, within 10 minutes. One authorization runs at a time.
4. **Sync**: `POST /api/admin/connections/{id}/sync` lists the upstream's tools and stores new or changed definitions as **unapproved** snapshots (`new`, `changed`, `unchanged`, `rejected` in the response). Approve and bind them (SQL until M5, see the M3 section) before any client sees them.
5. `suspend`, `resume` and `DELETE /api/admin/connections/{id}` do what they say; delete also removes bindings, snapshots and sealed credentials.

Access tokens refresh on demand, once at a time per connection. A refresh token the upstream rejects marks the connection `unauthorized` (its tools disappear from `tools/list`) until you authorize again. A call that gets a 401 is not repeated (it may have run); the client sees "renewed, try again" and the next call works.

Not yet: Client ID Metadata Documents as the gateway's identity with upstreams (`auth: "cimd"` is refused), and automatic re-pinning when an upstream's metadata drifts (the pin stays; re-create the connection to change it).

## The admin app (M5)

Everything above that said "SQL until M5" is now done in the admin app at `https://<ADMIN_HOST>/admin`, which is the same Access application as the admin API (`/admin*` is already in its path list). Apply `migrations/0004_grants.sql` (an index of grants for the Grants screen).

**Build before deploying.** The Worker serves the app from the `ASSETS` binding (`[assets]` in `wrangler.toml`, directory `admin/dist`). Run `npm ci && npm run build` in `admin/` first; `wrangler deploy` and `wrangler dev` both refuse to start without the directory. `run_worker_first = true` means every request reaches the Worker, which checks the Access assertion before it hands out a single file, so the binding is never public. Pages carry `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; ...`, `nosniff`, `X-Frame-Options: DENY` and `no-referrer`; the app uses no inline script or style.

What the screens do:
- **Connections**: add (`none`, automatic registration, or an existing client), confirm the pinned issuer (type its host when it is not the server's own or a known vendor's), authorize, sync, suspend or resume, label (holds private data, trust), delete (type the alias). *Tools* shows each snapshot; a changed one is shown as a line diff against the approved version, as plain text with control and bidi characters made visible. Approving applies to exactly that hash.
- **Profiles**: versions are immutable, so saving creates the next one. Only approved snapshots can be bound, optionally with argument constraints (JSON, see the M3 section). A profile that binds a connection labelled *holds private data* next to an *untrusted* one needs the owner to type both aliases (`notion with other`). Deactivate or activate a version; grants on a deactivated version stop working at once.
- **Clients**: allowed client hosts and approval of dynamically registered clients.
- **Grants**: list and revoke; the next request with that token fails.
- **Audit**: newest first; sizes and digests only.

After the upstream's authorization page the gateway sends the browser back to `/admin/connections?connected=<id>` (or `?error=<code>`), which the app shows once and removes from the address bar.

## Hardening and operations (M6)

**Pin drift (C39).** The same daily cron re-fetches each active or unauthorized connection's authorization-server metadata and compares issuer, authorization endpoint and token endpoint with the pin. A document that does not name all three (an error body, a maintenance page) or that cannot be fetched is ignored. A real mismatch must show on two runs at least 12 hours apart before anything happens; then the connection is suspended and marked `needs_reauth`, so it cannot simply be resumed. There is no re-pin action yet (DD8): delete the connection and add it again, which loses its bindings and approvals, so check the upstream's announcement before assuming the drift is hostile. The log line is `pin check: N checked, N suspended, N pending, N unreachable`.

**Key rotation.**
- *Token keys (`TOKEN_KEYS`).* Add `k2`, make it `active`, deploy. New grants and every refresh use `k2`; keep `k1` listed until every refresh token signed with it has been used once or has expired (a grant that has not refreshed since the rotation dies if `k1` is dropped early; re-consent fixes it).
- *Upstream keys (`UPSTREAM_KEYS`).* Add `k2`, make it `active`, deploy. The daily run re-seals every connection's tokens and client registration under `k2` and logs `reseal: N checked, N on the active key, N pending [...], N unreadable [...]` (`wrangler tail`; to run it now, trigger the cron from the dashboard). Drop `k1` only once a run reports 0 pending and 0 unreadable. If `k1` is dropped early, a record still under it cannot be opened: the connection fails with "unavailable" and the way out is to delete and re-add it, so do not skip the check. `core/src/upstream_creds.rs` has the test that drives this.

**Metrics thresholds (A9).** DD4 in `docs/decisions.md` has the numbers (CPU p99 30 ms, at most 8 subrequests per `tools/call` and 40 per `tools/list`, no exceeded-limit errors). Check the Workers dashboard against them after the first week of real use; a number above them is a bug to look at, not a limit to raise.

**Outbound timeouts** abort the request (AbortController) rather than abandoning it, so a slow upstream stops costing a connection after the 4 s deadline.

**After an upstream refuses the registration (`invalid_client`).** The connection shows as needing authorization. For an automatically registered (DCR) connection, *Authorize* registers a fresh client first. For a connection with your own client id and secret, delete and re-add it with the new credentials.

## Automated deployment

`.github/workflows/deploy.yml` deploys `main` to Cloudflare after the `ci` workflow passes. Each run applies D1 migrations, builds and deploys the Worker, checks that its three secrets exist, and smoke-tests the live hostnames (discovery issuer, `/mcp` answers 401 with the `resource_metadata` challenge, the admin hostname refuses a request with no Access assertion). It deploys only a commit that is on `main` and, for push-triggered runs, only the newest one, so a slow older run cannot overwrite a newer deploy. Nothing happens until you switch it on.

The secrets that protect your data (`TOKEN_KEYS`, `CSRF_KEY`, `UPSTREAM_KEYS`) are **not** stored in GitHub: you set them once in Cloudflare, and the service account GitHub uses cannot read the 1Password vault that holds them. GitHub can still *deploy* code, and deployed code receives those secrets and can query D1, so the real gate is the `production` environment: limit its deployment branches to `main` (and optionally require your review), so that a workflow on another branch cannot use its secrets. GitHub holds only a read-only 1Password service account token and non-secret settings; the deploy job reads the Cloudflare API token from 1Password when it needs it. (If you are moving from the older setup, delete the `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` environment secrets and revoke that token once a deploy through 1Password has passed.)

**Where the credentials live.** 1Password is the source of truth, in two vaults:
- `yugate-ci`, item `cloudflare-deploy`, fields `credential` (the Cloudflare API token below) and `account_id`. The deploy workflow's service account can read this vault and nothing else.
- `yugate-admin`, item `worker-secrets`, fields `TOKEN_KEYS`, `CSRF_KEY` and `UPSTREAM_KEYS`, each holding exactly the string given to `wrangler secret put`; and, once you add a pre-registered Google connection, an item `google-oauth-client` (`client_id`, `client_secret`) to keep its client secret. Only you can open this vault; no service account has access, so a GitHub compromise still cannot read it.

Upstream access and refresh tokens are not in 1Password: the gateway writes and refreshes them at runtime, sealed in D1 under `UPSTREAM_KEYS`.

**One-time setup**

1. **Cloudflare resources.** `wrangler d1 create yugate` (note the database id). In Zero Trust, create the two Access applications from steps 2 of the setup above and the M4 section: the consent application on `<gateway-host>/authorize*` and the admin application on `<admin-host>` for `/admin*`, `/api/admin/*` and `/oauth/upstream/callback/*`, each with an Allow policy for your email only. Note both audience tags; they must differ.
2. **A Cloudflare API token** (My Profile, API Tokens, custom token) for the account and the zone that holds your hostnames: *Account / Workers Scripts / Edit* (deploy, secret list), *Account / D1 / Edit* (migrations) and *Zone / Workers Routes / Edit* scoped to that one zone (the deploy attaches the two custom domains; Cloudflare creates their DNS records itself, so no DNS permission is needed). Give it an expiry (for example one year) and note the date. If a deploy reports a missing permission, add only that one. Paste the token straight into 1Password as `op://yugate-ci/cloudflare-deploy/credential`, and your account id as `op://yugate-ci/cloudflare-deploy/account_id`.
   Then create the service account the workflow uses, with read access to that vault only (its vault access cannot be changed later):
   ```
   op service-account create yugate-github-deploy --vault yugate-ci:read_items --expires-in 2159h
   ```
   1Password shows its token once; it goes into GitHub in the next step. The CLI refuses an expiry of 90 days or more (`2159h` is the most it accepts), and when the token lapses the next deploy fails at its first step. Put a reminder in your calendar for about day 75; then create a new service account the same way, pipe its token into the GitHub secret, and revoke the old one in 1Password (Developer, Service Accounts).
3. **GitHub.** In the repository: *Settings, Environments, New environment* named `production`. Optionally add yourself as a required reviewer, which turns every deploy into one click of approval. Add to that environment:
   - secret `OP_SERVICE_ACCOUNT_TOKEN` (the service account token from step 2);
   - variables `GATEWAY_HOST` (for example `gw.yushanweb.dev`), `ADMIN_HOST` (`gw-admin.yushanweb.dev`), `ACCESS_TEAM_DOMAIN` (`<team>.cloudflareaccess.com`), `ACCESS_AUD_CONSENT`, `ACCESS_AUD_ADMIN` (64-character tags), `OWNER_EMAIL` and `D1_DATABASE_ID`.
   Then, under *Settings, Secrets and variables, Actions, Variables*, add the repository variable `DEPLOY_ENABLED` = `true`. Consider a branch protection rule on `main` that requires the CI checks, so only tested code reaches the pipeline.
4. **First deploy.** Run the *deploy* workflow by hand (*Actions, deploy, Run workflow*). It deploys the Worker and then stops at "The Worker's own secrets are present", because the secrets cannot exist before the Worker does. Generate and set them once, from your own machine:
   ```
   key() { openssl rand -base64 32 | tr '+/' '-_' | tr -d '='; }
   cd crates/worker
   # Save the values to 1Password first, then push them to Cloudflare. The values travel
   # through jq's environment and op's stdin, never through any command's arguments.
   T="$(printf '{"active":"k1","keys":{"k1":"%s"}}' "$(key)")" \
   C="$(key)" \
   U="$(printf '{"active":"k1","keys":{"k1":"%s"}}' "$(key)")" \
   jq -n '{title:"worker-secrets", category:"API_CREDENTIAL", fields:[
        {id:"TOKEN_KEYS",    label:"TOKEN_KEYS",    type:"CONCEALED", value:env.T},
        {id:"CSRF_KEY",      label:"CSRF_KEY",      type:"CONCEALED", value:env.C},
        {id:"UPSTREAM_KEYS", label:"UPSTREAM_KEYS", type:"CONCEALED", value:env.U}]}' \
   | op item create --vault yugate-admin
   for s in TOKEN_KEYS CSRF_KEY UPSTREAM_KEYS; do
     op read -n "op://yugate-admin/worker-secrets/$s" | wrangler secret put "$s"
   done
   ```
   (`wrangler secret put` needs the wrangler config for the Worker name: run it from `crates/worker`, which has `name = "yugate"`. Use `openssl`, not the 1Password password generator: `UPSTREAM_KEYS` needs exactly 32 random bytes.) Re-run the workflow; it should now pass, smoke tests included. From then on, merges to `main` deploy by themselves.
5. **Rotating keys**: edit the field in `yugate-admin/worker-secrets` to add a second key and make it `active`, then `op read -n "op://yugate-admin/worker-secrets/TOKEN_KEYS" | wrangler secret put TOKEN_KEYS` (see the rotation notes above); the daily run's log says when the old key can go. 1Password's item history keeps every earlier value. **Rotating the Cloudflare token**: roll it in Cloudflare and update `yugate-ci/cloudflare-deploy`; GitHub needs no change.

**What the pipeline never does:** it does not touch your secrets, your Access applications or your data; it does not roll database migrations back (they are additive); and it refuses any commit that is not on `main`.

**Rolling back.** From `crates/worker`: `wrangler rollback` returns the Worker to its previous version. Or run the workflow by hand with an older commit of `main` in the `ref` box. After a bad migration, fix forward with a new migration.

**Turning it off.** Set `DEPLOY_ENABLED` to anything but `true`, or delete the `production` environment.
