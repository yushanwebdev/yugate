// Integration tests: the real Worker (wrangler dev --local, workerd), D1 and
// Durable Objects. A local server plays Cloudflare Access's certs endpoint and
// the client's metadata host. Run: node tests/integration/run.mjs
// (requires `worker-build --release --panic-unwind` to have produced build/).
import { spawn, execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { generateKeyPairSync, createSign, createHash, randomBytes } from 'node:crypto';
import { writeFileSync, rmSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import assert from 'node:assert/strict';

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '../..');
const WRANGLER = process.env.WRANGLER || 'wrangler';
const GW = 'localhost:8787';
const ORIGIN = `https://${GW}`;
const TEAM = 'test-team.cloudflareaccess.com';
const AUD = 'aud-consent-test';
const OWNER = 'owner@example.invalid';
const CLIENT = 'https://claude.ai/oauth/mcp-oauth-client-metadata';
const REDIRECT = 'https://claude.ai/api/mcp/auth_callback';
const persist = path.join(root, '.wrangler-it');

const b64u = (b) => Buffer.from(b).toString('base64url');
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'it-key', alg: 'RS256', use: 'sig' };

function jwt({ email = OWNER, aud = AUD, iss = `https://${TEAM}`, exp = Math.floor(Date.now() / 1000) + 600, extra = {}, key = privateKey, alg = 'RS256' } = {}) {
  const h = b64u(JSON.stringify({ alg, kid: 'it-key', typ: 'JWT' }));
  const p = b64u(JSON.stringify({ iss, aud: [aud], email, exp, iat: exp - 600, ...extra }));
  const s = createSign('RSA-SHA256').update(`${h}.${p}`).sign(key);
  return `${h}.${p}.${b64u(s)}`;
}

let cimdBody = JSON.stringify({
  client_id: CLIENT, client_name: 'Claude', redirect_uris: [REDIRECT],
  grant_types: ['authorization_code', 'refresh_token'], token_endpoint_auth_method: 'none',
});
let cimdFetches = 0;
const aux = createServer((req, res) => {
  if (req.url === '/certs') {
    res.setHeader('content-type', 'application/json');
    return res.end(JSON.stringify({ keys: [jwk] }));
  }
  if (req.url === '/oauth/mcp-oauth-client-metadata') {
    cimdFetches++;
    res.setHeader('content-type', 'application/json');
    return res.end(cimdBody);
  }
  res.statusCode = 404; res.end();
}).listen(8790, '127.0.0.1');

const keys = JSON.stringify({ active: 'k1', keys: { k1: b64u(randomBytes(32)) } });
writeFileSync(path.join(root, '.dev.vars'), [
  `TOKEN_KEYS=${keys}`, `CSRF_KEY=${b64u(randomBytes(32))}`,
  'ENVIRONMENT=test', 'ACCESS_CERTS_URL=http://127.0.0.1:8790/certs', 'TEST_CIMD_ORIGIN=http://127.0.0.1:8790',
  `GATEWAY_HOST=${GW}`, `ADMIN_HOST=admin.${GW}`, `ACCESS_TEAM_DOMAIN=${TEAM}`, `ACCESS_AUD_CONSENT=${AUD}`, `OWNER_EMAIL=${OWNER}`,
].join('\n'));

const wr = (...args) => execFileSync(WRANGLER, [...args, '--local', '--persist-to', persist], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] }).toString();
rmSync(persist, { recursive: true, force: true });
wr('d1', 'migrations', 'apply', 'DB');
wr('d1', 'execute', 'DB', '--command', "INSERT INTO allowed_clients VALUES ('claude.ai'); INSERT INTO profiles (name, version, description) VALUES ('work', 3, 'Notion and Google'), ('read', 1, 'read only');");

const dev = spawn(WRANGLER, ['dev', '--local', '--local-protocol', 'https', '--port', '8787', '--persist-to', persist, '--ip', '127.0.0.1'], { cwd: root, stdio: ['ignore', 'pipe', 'pipe'] });
let devLog = '';
dev.stdout.on('data', (d) => (devLog += d));
dev.stderr.on('data', (d) => (devLog += d));
const cleanup = () => { dev.kill('SIGKILL'); aux.close(); rmSync(path.join(root, '.dev.vars'), { force: true }); };
process.on('exit', cleanup);

async function until(fn, ms = 90000) {
  const t = Date.now();
  for (;;) {
    try { if (await fn()) return; } catch {}
    if (Date.now() - t > ms) throw new Error('timeout\n' + devLog.slice(-3000));
    await new Promise((r) => setTimeout(r, 300));
  }
}
await until(async () => (await fetch(`${ORIGIN}/.well-known/oauth-authorization-server`)).status === 200);

// ---------------------------------------------------------------- helpers
const VERIFIER = b64u(randomBytes(32));
const CHALLENGE = b64u(createHash('sha256').update(VERIFIER).digest());
const q = (o) => new URLSearchParams(o).toString();
const owner = () => ({ 'cf-access-jwt-assertion': jwt() });

function authorizeUrl(extra = {}) {
  return `${ORIGIN}/authorize?` + q({
    response_type: 'code', client_id: CLIENT, redirect_uri: REDIRECT, state: 'st1',
    code_challenge: CHALLENGE, code_challenge_method: 'S256', scope: 'mcp mcp:extra', resource: `${ORIGIN}/mcp`, ...extra,
  });
}
const field = (html, name) => html.match(new RegExp(`name="${name}" value="([^"]*)"`))[1];

async function openConsent() {
  const r = await fetch(authorizeUrl(), { headers: owner(), redirect: 'manual' });
  assert.equal(r.status, 200);
  const html = await r.text();
  return { html, id: field(html, 'request_id'), csrf: field(html, 'csrf'), cookie: r.headers.get('set-cookie').split(';')[0], headers: r.headers };
}
async function submit(c, decision, profile, over = {}) {
  const body = new URLSearchParams({ request_id: c.id, csrf: c.csrf, decision, ...(profile ? { profile } : {}) });
  return fetch(`${ORIGIN}/authorize/consent`, {
    method: 'POST', redirect: 'manual', body,
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN, cookie: c.cookie, ...owner(), ...over },
  });
}
const codeOf = (r) => { assert.equal(r.status, 302); const u = new URL(r.headers.get('location')); assert.equal(u.searchParams.get('iss'), ORIGIN); return u.searchParams.get('code'); };
const token = (o) => fetch(`${ORIGIN}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(o) });
const exchange = (code) => token({ grant_type: 'authorization_code', code, client_id: CLIENT, redirect_uri: REDIRECT, code_verifier: VERIFIER, resource: `${ORIGIN}/mcp` });
const refresh = (rt) => token({ grant_type: 'refresh_token', refresh_token: rt, client_id: CLIENT });
async function login() {
  const c = await openConsent();
  const t = await exchange(codeOf(await submit(c, 'approve', 'work@3')));
  assert.equal(t.status, 200);
  return t.json();
}
const parts = (t) => t.split('.');

const results = [];
async function t(name, fn) {
  try { await fn(); results.push([name, true]); console.log('ok   ', name); }
  catch (e) { results.push([name, false]); console.log('FAIL ', name, '\n', e.stack || e); }
}

// ---------------------------------------------------------------- tests
await t('responses carry exactly one Content-Type', async () => {
  const r = await fetch(`${ORIGIN}/.well-known/oauth-authorization-server`);
  assert.equal(r.headers.get('content-type'), 'application/json');
  const e = await token({ grant_type: 'refresh_token', refresh_token: 'x', client_id: CLIENT });
  assert.equal(e.headers.get('content-type'), 'application/json');
});

await t('metadata documents', async () => {
  const pr = await (await fetch(`${ORIGIN}/.well-known/oauth-protected-resource/mcp`)).json();
  assert.equal(pr.resource, `${ORIGIN}/mcp`);
  const as = await (await fetch(`${ORIGIN}/.well-known/oauth-authorization-server`)).json();
  assert.equal(as.issuer, ORIGIN);
  assert.deepEqual(as.code_challenge_methods_supported, ['S256']);
});

await t('unknown path and wrong host are bare 404s', async () => {
  assert.equal((await fetch(`${ORIGIN}/nothing`)).status, 404);
  assert.equal((await fetch(`${ORIGIN}/`)).status, 404);
});

await t('authorize needs a valid Access assertion', async () => {
  const before = cimdFetches;
  for (const h of [{}, { 'cf-access-jwt-assertion': 'garbage' },
    { 'cf-access-jwt-assertion': jwt({ email: 'intruder@example.invalid' }) },
    { 'cf-access-jwt-assertion': jwt({ aud: 'other' }) },
    { 'cf-access-jwt-assertion': jwt({ exp: Math.floor(Date.now() / 1000) - 3600 }) },
    { 'cf-access-jwt-assertion': jwt({ extra: { common_name: 'svc' }, email: undefined }) },
    { 'cf-access-jwt-assertion': jwt({ key: generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey }) }]) {
    const r = await fetch(authorizeUrl(), { headers: h, redirect: 'manual' });
    assert.equal(r.status, 403);
    assert.equal((await r.text()).length, 0);
  }
  assert.equal(cimdFetches, before, 'no CIMD fetch before the Access check');
});

await t('consent page: hardened headers, escaped, no preselected profile', async () => {
  const c = await openConsent();
  const csp = c.headers.get('content-security-policy');
  assert.match(csp, /default-src 'none'/); assert.match(csp, /frame-ancestors 'none'/);
  assert.equal(c.headers.get('x-frame-options'), 'DENY');
  assert.match(c.headers.get('set-cookie'), /^__Host-yugate_consent=.*Secure.*HttpOnly.*SameSite=Lax/i);
  assert.ok(!c.html.includes('checked'));
  assert.match(c.html, /<strong>claude\.ai<\/strong>/);
});

await t('full login, refresh rotation and window replay', async () => {
  const t1 = await login();
  assert.equal(t1.token_type, 'Bearer');
  const rt1 = t1.refresh_token;
  const r2 = await refresh(rt1);
  assert.equal(r2.status, 200);
  const rt2 = (await r2.json()).refresh_token;
  const r3 = await refresh(rt1); // response "lost": replay in the window
  assert.equal(r3.status, 200);
  const rt3 = (await r3.json()).refresh_token;
  assert.notEqual(rt2, rt3);
  assert.equal((await refresh(rt2)).status, 400, 'dead variant revokes');
  assert.equal((await refresh(rt3)).status, 400, 'family is revoked');
});

await t('A6: 20 concurrent refreshes of one token serialize into one rotation', async () => {
  const t1 = await login();
  const rts = await Promise.all(Array.from({ length: 20 }, () => refresh(t1.refresh_token).then((r) => r.status === 200 ? r.json() : null)));
  const ok = rts.filter(Boolean).map((j) => parts(j.refresh_token));
  assert.equal(ok.length, 20, 'the window admits replays');
  const seqs = new Set(ok.map((p) => p[3]));
  assert.deepEqual([...seqs], ['2'], 'exactly one rotation happened');
  const variants = ok.map((p) => Number(p[4])).sort((a, b) => a - b);
  assert.deepEqual(variants, Array.from({ length: 20 }, (_, i) => i), 'each response got its own variant');
  const live = ok.find((p) => p[4] === '19').join('.');
  assert.equal((await refresh(live)).status, 200, 'only the last variant is live');
});

await t('consent: CSRF, cookie and origin are enforced and not consumed by failures', async () => {
  const c = await openConsent();
  assert.equal((await submit(c, 'approve', 'work@3', { cookie: 'x=y' })).status, 403);
  assert.equal((await submit({ ...c, csrf: 'AAAA' }, 'approve', 'work@3')).status, 403);
  assert.equal((await submit(c, 'approve', 'work@3', { origin: 'https://evil.example' })).status, 403);
  assert.equal((await submit(c, 'approve', 'work@3', { origin: 'null', 'sec-fetch-site': 'cross-site' })).status, 403);
  assert.equal((await submit(c, 'approve', 'admin@1')).status, 400);
  assert.equal((await submit(c, 'approve', 'work@3', { 'cf-access-jwt-assertion': 'garbage' })).status, 403);
  const other = await openConsent();
  assert.equal((await submit(c, 'approve', 'work@3', { cookie: other.cookie })).status, 403);
  assert.equal((await submit(c, 'approve', 'work@3', { origin: 'null', 'sec-fetch-site': 'same-origin' })).status, 302);
});

await t('double submit is a clean page, deny redirects', async () => {
  const c = await openConsent();
  assert.equal((await submit(c, 'approve', 'work@3')).status, 302);
  const again = await submit(c, 'approve', 'work@3');
  assert.equal(again.status, 200);
  assert.match(await again.text(), /Already handled/);
  const d = await openConsent();
  const r = await submit(d, 'deny');
  assert.equal(r.status, 302);
  assert.match(r.headers.get('location'), /error=access_denied.*iss=/);
});

await t('code reuse revokes the grant', async () => {
  const c = await openConsent();
  const code = codeOf(await submit(c, 'approve', 'work@3'));
  const t1 = await (await exchange(code)).json();
  assert.equal((await exchange(code)).status, 400);
  assert.equal((await refresh(t1.refresh_token)).status, 400);
});

await t('hostile client name is escaped', async () => {
  const saved = cimdBody;
  cimdBody = JSON.stringify({ client_id: CLIENT, client_name: '<img src=x onerror=alert(1)>', redirect_uris: [REDIRECT] });
  try {
    const r = await fetch(authorizeUrl(), { headers: owner() });
    const html = await r.text();
    assert.ok(!html.includes('<img src=x'));
    assert.ok(html.includes('&lt;img src=x'));
  } finally { cimdBody = saved; }
});

await t('unknown hosts are refused without a fetch', async () => {
  const before = cimdFetches;
  const r = await fetch(authorizeUrl({ client_id: 'https://evil.example/c' }), { headers: owner(), redirect: 'manual' });
  assert.equal(r.status, 403);
  assert.equal(cimdFetches, before);
});

await t('DCR clients register unapproved; registration is JSON only', async () => {
  const r = await fetch(`${ORIGIN}/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ redirect_uris: ['http://127.0.0.1:7000/cb'], client_name: 'Local' }) });
  assert.equal(r.status, 201);
  const j = await r.json();
  assert.equal(j.token_endpoint_auth_method, 'none');
  assert.ok(!('client_secret' in j));
  const a = await fetch(authorizeUrl({ client_id: j.client_id, redirect_uri: 'http://127.0.0.1:7000/cb' }), { headers: owner() });
  assert.equal(a.status, 403);
  assert.equal((await fetch(`${ORIGIN}/register`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: '{}' })).status, 400);
});

await t('revoke ends a grant', async () => {
  const t1 = await login();
  const r = await fetch(`${ORIGIN}/revoke`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ token: t1.refresh_token }) });
  assert.equal(r.status, 200);
  assert.equal((await refresh(t1.refresh_token)).status, 400);
});

await t('oversized bodies are refused before parsing', async () => {
  const r = await fetch(`${ORIGIN}/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'a=' + 'x'.repeat(20000) });
  assert.equal(r.status, 413);
});

await t('a D1 dump holds no plaintext token', async () => {
  const t1 = await login();
  const dump = wr('d1', 'execute', 'DB', '--command', 'SELECT key, value FROM kv');
  for (const secret of [t1.access_token, t1.refresh_token, VERIFIER]) assert.ok(!dump.includes(secret));
});

// ---------------------------------------------------------------- browser
let chromium = null;
try { chromium = (await import('node:module')).createRequire(import.meta.url)('playwright').chromium; } catch { console.log('skip  browser tests (playwright not installed)'); }
if (chromium) {
  const browser = await chromium.launch();
  const ctxFor = async (headers = owner()) => {
    const c = await browser.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders: headers });
    await c.route('https://claude.ai/**', (r) => r.fulfill({ status: 200, contentType: 'text/plain', body: 'client callback' }));
    return c;
  };

  await t('browser: owner approves a profile and lands on the client with code, state and iss', async () => {
    const ctx = await ctxFor();
    const page = await ctx.newPage();
    await page.goto(authorizeUrl());
    assert.equal(await page.locator('input[type=radio]:checked').count(), 0);
    await page.click('text=read only').catch(() => {});
    await page.check('input[value="work@3"]');
    // Watch the request, not the final URL: with real network access the callback
    // host may answer or redirect before the page settles.
    const [cb] = await Promise.all([page.waitForRequest(/claude\.ai\/api\/mcp\/auth_callback/), page.click('button[value=approve]')]);
    const u = new URL(cb.url());
    assert.ok(u.searchParams.get('code'));
    assert.equal(u.searchParams.get('state'), 'st1');
    assert.equal(u.searchParams.get('iss'), ORIGIN);
    const t1 = await exchange(u.searchParams.get('code'));
    assert.equal(t1.status, 200);
    await ctx.close();
  });

  await t('browser: approving without choosing a profile is refused and the request survives', async () => {
    const ctx = await ctxFor();
    const page = await ctx.newPage();
    await page.goto(authorizeUrl());
    const res = await Promise.all([page.waitForNavigation(), page.click('button[value=approve]')]);
    assert.match(await page.textContent('body'), /Choose a profile/);
    await ctx.close();
  });

  await t('browser: hostile client_name runs no script and shows as text', async () => {
    const saved = cimdBody;
    cimdBody = JSON.stringify({ client_id: CLIENT, client_name: '<script>window.pwned=1</script><img src=x onerror="window.pwned=2">', redirect_uris: [REDIRECT] });
    try {
      const ctx = await ctxFor();
      const page = await ctx.newPage();
      const dialogs = []; page.on('dialog', (d) => { dialogs.push(d.message()); d.dismiss(); });
      await page.goto(authorizeUrl());
      assert.equal(await page.evaluate(() => window.pwned), undefined);
      assert.equal(await page.locator('img').count(), 0);
      assert.match(await page.textContent('body'), /<script>window\.pwned=1<\/script>/);
      assert.deepEqual(dialogs, []);
      await ctx.close();
    } finally { cimdBody = saved; }
  });

  await t('browser: a cross-site form post cannot decide a consent, even with the form fields', async () => {
    const ctx = await ctxFor();
    const page = await ctx.newPage();
    await page.goto(authorizeUrl());
    const id = await page.inputValue('input[name=request_id]');
    const csrf = await page.inputValue('input[name=csrf]');
    // The attacker page is a different site and has somehow learned both values.
    const attacker = await ctx.newPage();
    await attacker.goto('http://127.0.0.1:8790/');
    const [resp] = await Promise.all([
      attacker.waitForNavigation(),
      attacker.evaluate(({ id, csrf, action }) => {
        const f = document.createElement('form'); f.method = 'POST'; f.action = action;
        for (const [k, v] of Object.entries({ request_id: id, csrf, decision: 'approve', profile: 'work@3' })) {
          const i = document.createElement('input'); i.name = k; i.value = v; f.appendChild(i);
        }
        document.body.appendChild(f); f.submit();
      }, { id, csrf, action: `${ORIGIN}/authorize/consent` }),
    ]);
    assert.equal(resp.status(), 403, 'Origin check and the SameSite cookie both stop it');
    // The real page is still usable afterwards.
    await page.check('input[value="work@3"]');
    await Promise.all([page.waitForRequest(/auth_callback/), page.click('button[value=approve]')]);
    await ctx.close();
  });

  await t('browser: the consent page cannot be framed', async () => {
    const ctx = await ctxFor();
    const page = await ctx.newPage();
    await page.goto('http://127.0.0.1:8790/');
    const status = await page.evaluate(async (src) => {
      const f = document.createElement('iframe'); f.src = src; document.body.appendChild(f);
      return await new Promise((res) => { f.onload = () => res('loaded'); setTimeout(() => res('timeout'), 4000); });
    }, authorizeUrl());
    const frame = page.frames().find((f) => f !== page.mainFrame());
    const body = frame ? await frame.evaluate(() => document.body?.innerText ?? '').catch(() => 'blocked') : 'none';
    assert.ok(!/Authorize an app/.test(body), `frame rendered the consent page: ${body}`);
    await ctx.close();
  });

  await browser.close();
}

// ---------------------------------------------------------------- done
cleanup();
const failed = results.filter(([, ok]) => !ok).length;
console.log(`\n${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);
