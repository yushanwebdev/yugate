// End-to-end smoke test of the recorder against `wrangler dev`.
// Usage: BASE=http://localhost:8788 EXPORT_TOKEN=local-export-token node scripts/smoke.mjs
// It plays a scripted client through DCR, consent, token, both MCP eras,
// refresh rotation, the D1 window, replay detection and one fault, then
// checks the recordings never contain a raw token.

import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";

const BASE = process.env.BASE ?? "http://localhost:8788";
const EXPORT_TOKEN = process.env.EXPORT_TOKEN ?? "local-export-token";
const REDIRECT = "http://127.0.0.1:9999/cb";
const b64url = (b) => Buffer.from(b).toString("base64url");
const seen = new Set(); // every raw secret we were given, to grep the export for

let step = 0;
const ok = (msg) => console.log(`ok ${++step} - ${msg}`);

async function form(path, fields) {
  return fetch(BASE + path, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(fields),
    redirect: "manual",
  });
}

function modernHeaders(method, extra = {}) {
  return {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
    "mcp-protocol-version": "2026-07-28",
    "mcp-method": method,
    ...extra,
  };
}

const meta = {
  "io.modelcontextprotocol/protocolVersion": "2026-07-28",
  "io.modelcontextprotocol/clientInfo": { name: "smoke", version: "0" },
  "io.modelcontextprotocol/clientCapabilities": {},
};

async function rpc(path, token, method, params = {}, headers = null, id = 1) {
  const body = { jsonrpc: "2.0", id, method, params };
  const res = await fetch(BASE + path, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, ...(headers ?? modernHeaders(method)) },
    body: JSON.stringify(body),
  });
  const ct = res.headers.get("content-type") ?? "";
  return { res, body: ct.includes("json") ? await res.json() : await res.text() };
}

// Faults are on by default (every 3rd refresh); switch them off until the fault step.
await fetch(`${BASE}/_spike/config`, {
  method: "POST",
  headers: { "x-spike-export-token": EXPORT_TOKEN, "content-type": "application/json" },
  body: JSON.stringify({ faults_enabled: false }),
});

// 1. Unauthenticated MCP call points at metadata.
{
  const res = await fetch(`${BASE}/mcp`, { method: "POST", headers: modernHeaders("tools/list"), body: "{}" });
  assert.equal(res.status, 401);
  const www = res.headers.get("www-authenticate");
  assert.match(www, /resource_metadata="[^"]+\/\.well-known\/oauth-protected-resource\/mcp"/);
  ok("401 with resource_metadata");
}

// 2. Metadata documents.
{
  const prm = await (await fetch(`${BASE}/.well-known/oauth-protected-resource/mcp`)).json();
  assert.ok(prm.resource.endsWith("/mcp"));
  const root = await (await fetch(`${BASE}/.well-known/oauth-protected-resource`)).json();
  assert.equal(root.resource, prm.resource, "root PRM serves the /mcp document (D6)");
  const as = await (await fetch(`${BASE}/.well-known/oauth-authorization-server`)).json();
  assert.deepEqual(as.code_challenge_methods_supported, ["S256"]);
  assert.equal(as.client_id_metadata_document_supported, true);
  ok("protected resource and authorization server metadata");
}

// 3-6. DCR, authorize, consent, token.
async function connect(profile = "test", { reuseCode = false } = {}) {
  const reg = await fetch(`${BASE}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [REDIRECT], client_name: "smoke", token_endpoint_auth_method: "none" }),
  });
  assert.equal(reg.status, 201);
  const { client_id } = await reg.json();

  const verifier = b64url(randomBytes(32));
  const challenge = b64url(createHash("sha256").update(verifier).digest());
  const q = new URLSearchParams({
    response_type: "code",
    client_id,
    redirect_uri: REDIRECT,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state: "st-1",
    resource: `${BASE}/mcp`,
    scope: "mcp",
  });
  const page = await fetch(`${BASE}/authorize?${q}`);
  assert.equal(page.status, 200);
  assert.match(page.headers.get("content-security-policy"), /frame-ancestors 'none'/);
  const html = await page.text();
  const requestId = /name="request_id" value="([^"]+)"/.exec(html)?.[1];
  assert.ok(requestId);

  const consent = await form("/authorize/consent", { request_id: requestId, profile, decision: "approve" });
  assert.equal(consent.status, 302);
  const loc = new URL(consent.headers.get("location"));
  assert.equal(loc.searchParams.get("state"), "st-1");
  assert.ok(loc.searchParams.get("iss"));
  const code = loc.searchParams.get("code");
  seen.add(code);

  const replay = await form("/authorize/consent", { request_id: requestId, profile: "read-only", decision: "approve" });
  assert.equal(replay.status, 400, "consent request id is single use");

  const tok = await form("/token", {
    grant_type: "authorization_code",
    code,
    redirect_uri: REDIRECT,
    client_id,
    code_verifier: verifier,
    resource: `${BASE}/mcp`,
  });
  assert.equal(tok.status, 200);
  const tokens = await tok.json();
  seen.add(tokens.access_token).add(tokens.refresh_token);
  assert.equal(tokens.expires_in, 300);

  if (reuseCode) {
    const again = await form("/token", { grant_type: "authorization_code", code, redirect_uri: REDIRECT, client_id, code_verifier: verifier });
    assert.equal(again.status, 400, "code is single use");
  }
  return { client_id, ...tokens };
}

const c = await connect();
ok("DCR, authorize, single-use consent, token exchange");

{
  // A reused code revokes everything issued from it (T9).
  const x = await connect("test", { reuseCode: true });
  const r = await rpc("/mcp", x.access_token, "tools/list", { _meta: meta });
  assert.equal(r.res.status, 401, "token from a reused code is revoked");
  ok("code reuse is refused and revokes the grant");
}

// 7. Modern era.
{
  let r = await rpc("/mcp", c.access_token, "server/discover", { _meta: meta });
  assert.equal(r.res.status, 200);
  assert.equal(r.body.result.resultType, "complete");
  assert.deepEqual(r.body.result.supportedVersions, ["2026-07-28"]);
  assert.equal(r.res.headers.get("mcp-session-id"), null);

  r = await rpc("/mcp", c.access_token, "tools/list", { _meta: meta });
  const names = r.body.result.tools.map((t) => t.name);
  assert.ok(names.includes("echo") && names.some((n) => n.includes(".")));
  assert.equal(r.body.result.cacheScope, "private");

  r = await rpc("/mcp", c.access_token, "tools/call", { name: "echo", arguments: { text: "hi" }, _meta: meta },
    modernHeaders("tools/call", { "mcp-name": "echo" }));
  assert.equal(r.body.result.content[0].text, "hi");

  r = await rpc("/mcp", c.access_token, "tools/call", { name: "echo", arguments: { text: "hi" }, _meta: meta },
    modernHeaders("tools/call", { "mcp-name": "=?base64?" + Buffer.from("echo").toString("base64") + "?=" }));
  assert.equal(r.body.result.content[0].text, "hi", "Base64 sentinel Mcp-Name is decoded");

  r = await rpc("/mcp", c.access_token, "tools/call", { name: "echo", arguments: { text: "hi" }, _meta: meta },
    modernHeaders("tools/call", { "mcp-name": "other" }));
  assert.equal(r.res.status, 400);
  assert.equal(r.body.error.code, -32020);

  r = await rpc("/mcp", c.access_token, "tools/call", { name: "header_echo", arguments: { region: "eu" }, _meta: meta },
    modernHeaders("tools/call", { "mcp-name": "header_echo" }));
  assert.equal(r.body.error.code, -32020, "missing Mcp-Param-Region is a mismatch");
  r = await rpc("/mcp", c.access_token, "tools/call", { name: "header_echo", arguments: { region: "eu" }, _meta: meta },
    modernHeaders("tools/call", { "mcp-name": "header_echo", "mcp-param-region": "eu" }));
  assert.equal(r.body.result.content[0].text, "region=eu");

  r = await rpc("/mcp", c.access_token, "tools/call", { name: "needs_scope", arguments: {}, _meta: meta },
    modernHeaders("tools/call", { "mcp-name": "needs_scope" }));
  assert.equal(r.res.status, 403);
  assert.match(r.res.headers.get("www-authenticate"), /insufficient_scope/);

  r = await rpc("/mcp", c.access_token, "tools/list", { _meta: { ...meta, "io.modelcontextprotocol/protocolVersion": "2099-01-01" } },
    modernHeaders("tools/list", { "mcp-protocol-version": "2099-01-01" }));
  assert.equal(r.res.status, 400);
  assert.equal(r.body.error.code, -32022);

  r = await rpc("/mcp", c.access_token, "resources/list", { _meta: meta });
  assert.equal(r.res.status, 404);
  assert.equal(r.body.error.code, -32601);
  ok("modern era: discover, list, call, header validation, 403 step-up, -32022, -32601");
}

// SSE progress.
{
  const res = await fetch(`${BASE}/mcp`, {
    method: "POST",
    headers: { authorization: `Bearer ${c.access_token}`, ...modernHeaders("tools/call", { "mcp-name": "slow_progress" }) },
    body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/call",
      params: { name: "slow_progress", arguments: { steps: 3, delay_ms: 100 }, _meta: { ...meta, progressToken: "p1" } } }),
  });
  assert.equal(res.headers.get("content-type"), "text/event-stream");
  const text = await res.text();
  const events = text.split("\n\n").filter((e) => e.startsWith("event: message")).map((e) => JSON.parse(e.split("data: ")[1]));
  assert.equal(events.filter((e) => e.method === "notifications/progress").length, 3);
  assert.equal(events.at(-1).id, 9);
  ok("SSE progress then final result");
}

// 8-9. Legacy era and the single-era endpoints.
{
  const legacyHeaders = { "content-type": "application/json", accept: "application/json, text/event-stream", "mcp-protocol-version": "2025-11-25" };
  let r = await rpc("/mcp", c.access_token, "initialize",
    { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "smoke-legacy", version: "0" } }, legacyHeaders);
  assert.equal(r.body.result.protocolVersion, "2025-11-25");
  assert.equal(r.res.headers.get("mcp-session-id"), null, "no session id on the legacy path");

  const notif = await fetch(`${BASE}/mcp`, { method: "POST", headers: { authorization: `Bearer ${c.access_token}`, ...legacyHeaders },
    body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) });
  assert.equal(notif.status, 202);

  r = await rpc("/mcp", c.access_token, "tools/call", { name: "echo", arguments: { text: "old" } }, legacyHeaders);
  assert.equal(r.body.result.content[0].text, "old");
  assert.equal(r.body.result.resultType, undefined);

  r = await rpc("/mcp", c.access_token, "tools/list", {}, { "content-type": "application/json" });
  assert.ok(Array.isArray(r.body.result.tools), "no MCP-Protocol-Version header means 2025-03-26");

  r = await rpc("/mcp-modern", c.access_token, "initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "x", version: "0" } }, legacyHeaders);
  assert.equal(r.res.status, 400);
  assert.equal(r.body.error.code, -32020, "legacy client against modern-only endpoint fails");

  r = await rpc("/mcp-legacy", c.access_token, "tools/list", { _meta: meta });
  assert.equal(r.res.status, 400);
  assert.notEqual(r.body.error.code, -32020, "legacy-only endpoint answers without a modern error code");

  const get = await fetch(`${BASE}/mcp`, { headers: { authorization: `Bearer ${c.access_token}` } });
  assert.equal(get.status, 405);
  ok("legacy era on /mcp, single-era endpoints, GET 405");
}

// 10. Refresh rotation, D1 window, replay.
{
  const r1 = await (await form("/token", { grant_type: "refresh_token", refresh_token: c.refresh_token, client_id: c.client_id })).json();
  seen.add(r1.access_token).add(r1.refresh_token);
  assert.ok(r1.refresh_token && r1.refresh_token !== c.refresh_token);

  // Old token again while its successor is unused: D1 accepts once.
  const r2res = await form("/token", { grant_type: "refresh_token", refresh_token: c.refresh_token, client_id: c.client_id });
  assert.equal(r2res.status, 200, "D1 window");
  const r2 = await r2res.json();
  seen.add(r2.access_token).add(r2.refresh_token);

  // r1's token was invalidated by the window; presenting it now is replay.
  const r3 = await form("/token", { grant_type: "refresh_token", refresh_token: r1.refresh_token, client_id: c.client_id });
  assert.equal(r3.status, 400, "replay outside the window");
  const dead = await form("/token", { grant_type: "refresh_token", refresh_token: r2.refresh_token, client_id: c.client_id });
  assert.equal(dead.status, 400, "replay revoked the whole family");
  const r = await rpc("/mcp", r2.access_token, "tools/list", { _meta: meta });
  assert.equal(r.res.status, 401, "access tokens of a revoked family stop working");
  ok("rotation, one-step window, replay revokes the family");
}

// 11. Faults: drop after rotating.
{
  const admin = (path, body) => fetch(BASE + path, { method: body ? "POST" : "GET",
    headers: { "x-spike-export-token": EXPORT_TOKEN, "content-type": "application/json" }, body: body && JSON.stringify(body) });
  assert.equal((await admin("/_spike/config")).status, 200);
  assert.equal((await fetch(`${BASE}/_spike/config`)).status, 403, "admin needs the export token");

  const d = await connect();
  await admin("/_spike/config", { faults_enabled: true, fault_every: 1 });
  const dropped = await form("/token", { grant_type: "refresh_token", refresh_token: d.refresh_token, client_id: d.client_id });
  assert.equal(dropped.status, 502, "first fault is a dropped response after rotation");
  await admin("/_spike/config", { faults_enabled: false });
  const retry = await form("/token", { grant_type: "refresh_token", refresh_token: d.refresh_token, client_id: d.client_id });
  assert.equal(retry.status, 200, "client retrying the old token after a drop is saved by D1");
  const t = await retry.json();
  seen.add(t.access_token).add(t.refresh_token);
  ok("dropped token response, then recovery through the one-step window");

  // 12. No raw secret in the recordings.
  let since = 0;
  let dump = "";
  for (;;) {
    const page = await (await admin(`/_spike/export?since=${since}&limit=1000`)).json();
    if (page.recordings.length === 0) break;
    dump += JSON.stringify(page.recordings);
    since = page.next;
  }
  assert.ok(dump.length > 0);
  for (const s of seen) assert.ok(!dump.includes(s), "a raw token appears in recordings");
  assert.ok(dump.includes("enc:v1:"), "sealed values present");
  assert.ok(dump.includes("sse_outcome"), "SSE outcome recorded after the stream ended");
  ok(`recordings contain no raw token (${seen.size} checked)`);
}

console.log("all smoke checks passed");
