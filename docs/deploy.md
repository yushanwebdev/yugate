# Deploying the authorization server (M2)

What exists after M2: discovery documents, `/authorize` with consent, `/token`, `/register` and `/revoke`. `/mcp` and the admin app answer 501 until M3 and M5.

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
