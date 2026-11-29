// Spike 2: capture what an upstream MCP server and its authorization server
// advertise, as a modern (2026-07-28) client and then as a legacy client.
//
//   node capture.mjs <mcp-url> [--token <bearer>] [--out dir]
//
// Without a token it records the unauthenticated surface: the 401 challenge,
// protected resource metadata, authorization server metadata (iss support,
// registration methods, PKCE methods, scopes) and which era answers.
// With a token (throwaway accounts only) it also records server/discover,
// the full tools/list (names, charset, count, schema size, annotations,
// x-mcp-header use, pagination, ttlMs/cacheScope) in both eras.
// Tokens are never written to the output.

import { mkdir, writeFile } from "node:fs/promises";

const args = process.argv.slice(2);
const url = args.find((a) => a.startsWith("http"));
const opt = (n) => (args.includes(n) ? args[args.indexOf(n) + 1] : undefined);
const token = opt("--token");
const outDir = opt("--out") ?? "out";
if (!url) {
  console.error("usage: node capture.mjs <mcp-url> [--token T] [--out dir]");
  process.exit(2);
}

const MODERN = "2026-07-28";
const meta = {
  "io.modelcontextprotocol/protocolVersion": MODERN,
  "io.modelcontextprotocol/clientInfo": { name: "yugate-spike2", version: "0" },
  "io.modelcontextprotocol/clientCapabilities": {},
};
const report = { url, captured_at: new Date().toISOString(), authenticated: Boolean(token) };

async function http(method, u, { headers = {}, body, auth = false } = {}) {
  const res = await fetch(u, {
    method,
    redirect: "manual",
    headers: { ...(auth && token ? { authorization: `Bearer ${token}` } : {}), ...headers },
    body,
    signal: AbortSignal.timeout(20_000),
  });
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { /* not JSON */ }
  const h = Object.fromEntries(res.headers);
  delete h["set-cookie"];
  return { status: res.status, headers: h, json, text: json ? undefined : text.slice(0, 2000) };
}

async function rpc(method, params, era) {
  const headers = { "content-type": "application/json", accept: "application/json, text/event-stream" };
  let p = params;
  if (era === "modern") {
    headers["mcp-protocol-version"] = MODERN;
    headers["mcp-method"] = method;
    p = { ...params, _meta: { ...meta, ...(params?._meta ?? {}) } };
  } else {
    headers["mcp-protocol-version"] = "2025-11-25";
  }
  const r = await http("POST", url, { headers, auth: true, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: p }) });
  if (!r.json && r.text?.includes("data:")) {
    // Single-event SSE response: pull the JSON out.
    const line = r.text.split("\n").find((l) => l.startsWith("data:"));
    try { r.json = JSON.parse(line.slice(5)); r.sse = true; } catch { /* leave */ }
  }
  return r;
}

const origin = new URL(url).origin;
const pathPart = new URL(url).pathname.replace(/\/$/, "");

// 1. The unauthenticated challenge.
report.challenge = await http("POST", url, {
  headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "mcp-protocol-version": MODERN, "mcp-method": "tools/list" },
  body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: meta } }),
});
const www = report.challenge.headers["www-authenticate"] ?? "";
const rm = /resource_metadata="([^"]+)"/.exec(www)?.[1];
report.challenge.resource_metadata_url = rm ?? null;

// 2. Protected resource metadata, in the order a client would try.
const prmCandidates = [rm, `${origin}/.well-known/oauth-protected-resource${pathPart}`, `${origin}/.well-known/oauth-protected-resource`].filter(Boolean);
report.prm = [];
let prm;
for (const u of prmCandidates) {
  const r = await http("GET", u);
  report.prm.push({ url: u, status: r.status, body: r.json ?? r.text });
  if (r.status === 200 && r.json && !prm) prm = r.json;
}

// 3. Authorization server metadata, RFC 8414 then OIDC discovery.
report.as = [];
for (const issuer of prm?.authorization_servers ?? []) {
  const i = new URL(issuer);
  const path = i.pathname.replace(/\/$/, "");
  const cands = [
    `${i.origin}/.well-known/oauth-authorization-server${path}`,
    `${i.origin}/.well-known/openid-configuration${path}`,
    `${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`,
  ];
  for (const u of cands) {
    const r = await http("GET", u);
    const m = r.json;
    report.as.push({
      issuer, url: u, status: r.status,
      ...(m ? {
        issuer_matches: m.issuer === issuer,
        authorization_response_iss_parameter_supported: m.authorization_response_iss_parameter_supported ?? null,
        code_challenge_methods_supported: m.code_challenge_methods_supported ?? null,
        registration_endpoint: m.registration_endpoint ?? null,
        client_id_metadata_document_supported: m.client_id_metadata_document_supported ?? null,
        token_endpoint_auth_methods_supported: m.token_endpoint_auth_methods_supported ?? null,
        grant_types_supported: m.grant_types_supported ?? null,
        scopes_supported: m.scopes_supported ?? null,
        resource_indicators_hint: m.resource_indicators_supported ?? null,
        endpoints: { authorization: m.authorization_endpoint, token: m.token_endpoint, revocation: m.revocation_endpoint, jwks: m.jwks_uri },
      } : {}),
    });
    if (r.status === 200) break;
  }
}

// 4. Era probe without credentials: what does each era's request get back?
report.era_probe = {
  modern_unauth: { status: report.challenge.status, modern_error_code: report.challenge.json?.error?.code ?? null },
  legacy_initialize_unauth: await (async () => {
    const r = await http("POST", url, {
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream", "mcp-protocol-version": "2025-11-25" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "yugate-spike2", version: "0" } } }),
    });
    return { status: r.status, www_authenticate: r.headers["www-authenticate"] ?? null, body: r.json ?? r.text };
  })(),
};

// 5. With a token: discover and the full tool list in both eras.
function summarizeTools(tools) {
  return tools.map((t) => {
    const props = t.inputSchema?.properties ?? {};
    return {
      name: t.name,
      name_len: t.name.length,
      name_charset_ok: /^[A-Za-z0-9_-]+$/.test(t.name),
      description_bytes: new TextEncoder().encode(t.description ?? "").length,
      schema_bytes: new TextEncoder().encode(JSON.stringify(t.inputSchema ?? {})).length,
      annotations: t.annotations ?? null,
      has_output_schema: Boolean(t.outputSchema),
      x_mcp_header: Object.entries(props).filter(([, v]) => v && typeof v === "object" && "x-mcp-header" in v).map(([k, v]) => [k, v["x-mcp-header"]]),
    };
  });
}

async function drainTools(era) {
  const pages = [];
  const all = [];
  let cursor;
  for (let i = 0; i < 50; i++) {
    const r = await rpc("tools/list", cursor ? { cursor } : {}, era);
    const res = r.json?.result;
    pages.push({ status: r.status, ttlMs: res?.ttlMs ?? null, cacheScope: res?.cacheScope ?? null, resultType: res?.resultType ?? null, count: res?.tools?.length ?? null, nextCursor: Boolean(res?.nextCursor), error: r.json?.error ?? null });
    if (!res?.tools) break;
    all.push(...res.tools);
    cursor = res.nextCursor;
    if (!cursor) break;
  }
  return { pages, tools: summarizeTools(all), raw_count: all.length, total_bytes: new TextEncoder().encode(JSON.stringify(all)).length };
}

if (token) {
  const d = await rpc("server/discover", {}, "modern");
  report.discover = { status: d.status, body: d.json ?? d.text };
  report.modern_tools = await drainTools("modern");

  const init = await rpc("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "yugate-spike2", version: "0" } }, "legacy");
  report.legacy_initialize = { status: init.status, session_id_returned: Boolean(init.headers["mcp-session-id"]), body: init.json ?? init.text };
  report.legacy_tools = await drainTools("legacy");
}

await mkdir(outDir, { recursive: true });
const name = `${new URL(url).host}${pathPart.replace(/\//g, "_")}.json`;
await writeFile(`${outDir}/${name}`, JSON.stringify(report, null, 2));

// Console summary
console.log(`wrote ${outDir}/${name}`);
console.log(`challenge: ${report.challenge.status}, resource_metadata: ${report.challenge.resource_metadata_url ?? "(none)"}`);
console.log(`PRM: ${report.prm.map((p) => p.status).join(",")}  AS docs: ${report.as.map((a) => `${a.status}`).join(",") || "(none)"}`);
for (const a of report.as.filter((x) => x.status === 200)) {
  console.log(`  ${a.issuer}: iss=${a.authorization_response_iss_parameter_supported} pkce=${JSON.stringify(a.code_challenge_methods_supported)} dcr=${Boolean(a.registration_endpoint)} cimd=${a.client_id_metadata_document_supported}`);
}
console.log(`legacy initialize (unauth): ${report.era_probe.legacy_initialize_unauth.status}`);
if (token) console.log(`tools: modern=${report.modern_tools.raw_count} legacy=${report.legacy_tools.raw_count}`);
