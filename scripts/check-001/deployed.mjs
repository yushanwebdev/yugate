// `scripts/check-001.sh --deployed <url>`: the Observation of docs/work/001-one-gateway-endpoint.md against the
// gateway deployed at <url>, over the internet. No local stage runs. Every case prints ok, FAIL, NOT CHECKED (with
// the reason) or WAIVED (a NOT CHECKED case the owner named with --waive, printed again in the summary). The exit
// code is 0 only when every case passed or was waived. Steps for the owner: docs/deploy.md.
//
// Usage: node scripts/check-001/deployed.mjs <https-url> [--cold-start] [--waive <case-id>]...
// Environment (see docs/deploy.md): EGRESS_PROBE_RESULT, YUGATE_CONFIG_DIR (the CLI's session), DEPLOYED_GITHUB_TOOL,
// DEPLOYED_GITHUB_ARGS, DEPLOYED_GITHUB_LABEL, DEPLOYED_HARNESS_NAMES, DEPLOYED_SECOND_HOSTNAME_URL,
// DEPLOYED_WORKER_NAME, DEPLOYED_APPROVAL_SECONDS, DEPLOYED_RELOGIN_SECONDS.
// `CHECK_DEPLOYED_LOOPBACK=1` (the rehearsal in test/e2e/deployed/run.mjs only) allows an http loopback URL, a
// shorter idle time for the cold start (DEPLOYED_IDLE_SECONDS), a shorter poll of the sign-in wait
// (DEPLOYED_RELOGIN_POLL_SECONDS) and the secret names given in
// CHECK_DEPLOYED_SECRET_NAMES instead of a `wrangler secret list`.
//
// Secrets: the check's own access and refresh tokens, its code and PKCE verifier live in memory. Nothing is written
// to disk, and every line printed passes through a redactor that knows them.
/* global fetch, AbortSignal, URLSearchParams, setTimeout */
import { spawnSync } from "node:child_process";
import { Buffer } from "node:buffer";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { Agent as HttpAgent, createServer, request as httpRequest } from "node:http";
import { Agent as HttpsAgent, request as httpsRequest } from "node:https";
import { performance } from "node:perf_hooks";
import process from "node:process";
import { fileURLToPath } from "node:url";
import {
  addedOverheads, harnessPatterns, judgeHarnesses, judgeProbe, listedAsConnected, median, modernRequest, needsSignIn, NotChecked, percentile,
  redactor, serverTiming, Verdicts,
} from "./deployed-lib.mjs";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const LATENCY_P95_MS = 15;
const COLD_START_MS = 300;
const WARM_CALLS = 200;
const IDLE_SECONDS = 15 * 60 + 30;
const COLD_BASELINE_CALLS = 5;
const EDGE_BASELINE_RADIUS = 5;
const CHECK_CLIENT = "yugate check-001 (revoke me)";
const env = process.env;

// ---- arguments ----------------------------------------------------------------------------------------------------
const args = process.argv.slice(2);
const waived = [];
let coldStart = false;
let target;
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--cold-start") coldStart = true;
  else if (args[i] === "--waive") waived.push(args[++i] ?? "");
  else if (!target && !args[i].startsWith("--")) target = args[i];
  else usage(`unknown argument ${args[i]}`);
}
function usage(message) {
  console.error(`${message}\nusage: check-001.sh --deployed <https://gateway> [--cold-start] [--waive <case-id>]...`);
  process.exit(2);
}
if (!target) usage("no gateway URL");
const loopbackAllowed = env.CHECK_DEPLOYED_LOOPBACK === "1";
const parsed = URL.canParse(target) ? new URL(target) : null;
const isLoopback = parsed && ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
if (!parsed || parsed.pathname !== "/" || parsed.search || parsed.hash || parsed.username) usage("the URL must be an origin, like https://gate.example.com");
if (parsed.protocol !== "https:" && !(loopbackAllowed && isLoopback && parsed.protocol === "http:")) usage("the deployed gateway must be https");
if (isLoopback && !loopbackAllowed) usage("a loopback URL is not a deployed gateway");
const BASE = parsed.origin;
const HOST = parsed.hostname;

const redact = redactor();
const say = (line = "") => process.stdout.write(`${redact.clean(line)}\n`);
const verdicts = new Verdicts(waived);

async function check(id, work) {
  try {
    const detail = (await work()) ?? "";
    verdicts.record(id, "pass", detail);
    say(`  ok ${id}${detail ? `: ${detail}` : ""}`);
  } catch (error) {
    if (error instanceof NotChecked) {
      const row = verdicts.record(id, "notchecked", error.message);
      say(`  ${row.status === "waived" ? "WAIVED" : "NOT CHECKED"} ${id}: ${error.message}`);
    } else {
      verdicts.record(id, "fail", error.message);
      say(`  FAIL ${id}: ${error.message}`);
    }
  }
}
const expect = (condition, message) => {
  if (!condition) throw new Error(message);
};

/** One request that never follows a redirect and answers in 20 s or fails. */
async function http(path, { base = BASE, ...init } = {}) {
  let response;
  try {
    response = await fetch(`${base}${path}`, { redirect: "manual", signal: AbortSignal.timeout(20_000), ...init });
  } catch (error) {
    throw new Error(`${init.method ?? "GET"} ${base}${path}: ${error.message}${error.cause?.code ? ` (${error.cause.code})` : ""}`, { cause: error });
  }
  return { status: response.status, headers: response.headers, text: await response.text() };
}
const json = (text, what) => {
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(`${what} is not JSON`);
  }
};

// ---- the command line (the owner's own session) --------------------------------------------------------------------
function yugate(...argv) {
  const run = spawnSync(process.execPath, [`${ROOT}cli/yugate.mjs`, ...argv], {
    env: { ...env, YUGATE_URL: BASE },
    encoding: "utf8",
    timeout: 60_000,
  });
  if (run.status !== 0) throw new Error(`yugate ${argv.join(" ")} failed: ${(run.stderr || run.stdout || "no output").trim().slice(0, 300)}`);
  return run.stdout;
}

/** True when the command succeeded, false when it needs the owner to sign in again; anything else throws. */
function yugateOrSignIn(...argv) {
  try {
    yugate(...argv);
    return true;
  } catch (error) {
    if (needsSignIn(error.message)) return false;
    throw error;
  }
}

// ---- the check's own approval --------------------------------------------------------------------------------------
const session = { token: null, refresh: null, expiresAt: 0, grantId: null, clientId: null };

async function tokenRequest(params) {
  const response = await http("/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params).toString(),
  });
  const body = json(response.text, "the token response");
  expect(response.status === 200 && typeof body.access_token === "string", `the token endpoint answered ${response.status} ${body.error ?? ""}`);
  for (const secret of [body.access_token, body.refresh_token]) redact.add(secret);
  session.token = body.access_token;
  session.refresh = body.refresh_token ?? session.refresh;
  session.expiresAt = Date.now() + (body.expires_in ?? 3600) * 1000;
  session.grantId = body.access_token.split(":")[1] ?? null;
}

/** Registers a client, prints the URL for the owner, waits for the redirect on a loopback port, redeems the code. */
async function approve() {
  const server = createServer();
  const received = new Promise((resolve) => {
    server.on("request", (request, response) => {
      const url = new URL(request.url, "http://127.0.0.1");
      if (url.pathname !== "/callback") return void response.writeHead(404).end();
      response.writeHead(200, { "Content-Type": "text/plain" }).end("yugate check-001 got the approval. You can close this tab.");
      resolve(url.searchParams);
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const redirect = `http://127.0.0.1:${server.address().port}/callback`;
  try {
    // The registration names the real port the redirect will come to.
    const registered = await http("/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: CHECK_CLIENT, redirect_uris: [redirect], token_endpoint_auth_method: "none" }),
    });
    expect(registered.status === 201, `registration answered ${registered.status}`);
    session.clientId = json(registered.text, "the registration response").client_id;

    const verifier = randomBytes(48).toString("base64url");
    redact.add(verifier);
    const state = randomBytes(16).toString("base64url");
    const url = `${BASE}/authorize?${new URLSearchParams({
      response_type: "code", client_id: session.clientId, redirect_uri: redirect, scope: "mcp", state,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256", resource: `${BASE}/mcp`,
    })}`;
    const seconds = Number(env.DEPLOYED_APPROVAL_SECONDS ?? 300);
    say("");
    say(`    Owner action: open this URL in your browser, sign in with your passkey and approve the client`);
    say(`    "${CHECK_CLIENT}" for the profile that holds your GitHub connection (default). ${seconds} s.`);
    say(`    ${url}`);
    say("");
    const params = await Promise.race([
      received,
      new Promise((_, reject) => setTimeout(() => reject(new Error(`no approval within ${seconds} s`)), seconds * 1000)),
    ]);
    expect(params.get("state") === state, "the authorization response carried another state");
    expect(params.get("iss") === BASE, `the authorization response named issuer ${params.get("iss")}, not ${BASE}`);
    const code = params.get("code");
    expect(!!code && !params.get("error"), `the approval was refused: ${params.get("error") ?? "no code"}`);
    redact.add(code);
    await tokenRequest({ grant_type: "authorization_code", code, client_id: session.clientId, redirect_uri: redirect, code_verifier: verifier });
  } finally {
    server.close();
    server.closeAllConnections?.();
  }
}

async function ensureToken(minimumSeconds = 120) {
  if (!session.token) throw new NotChecked("the check has no approved token (deployed-owner-approval)");
  if (session.expiresAt - Date.now() > minimumSeconds * 1000) return;
  expect(!!session.refresh, "the access token expired and there is no refresh token");
  await tokenRequest({ grant_type: "refresh_token", refresh_token: session.refresh, client_id: session.clientId });
}

// ---- /mcp, by hand: one stateless 2026-07-28 client -----------------------------------------------------------------
const newAgent = (keepAlive) => new (parsed.protocol === "https:" ? HttpsAgent : HttpAgent)({ keepAlive, maxSockets: 1 });
const keptAlive = newAgent(true);

/**
 * One timed request: from sending to the last byte of the answer. `fresh` opens a new TCP (and TLS) connection for it
 * and closes it after; otherwise every request shares one kept-alive connection, so a run's requests pay for the
 * connection once. Never follows a redirect.
 */
function timedRequest(path, { method = "POST", headers = {}, body = "", fresh = false }) {
  const agent = fresh ? newAgent(false) : keptAlive;
  return new Promise((resolve, reject) => {
    const started = performance.now();
    const fail = (error) => reject(new Error(`${method} ${BASE}${path}: ${error.message}${error.code ? ` (${error.code})` : ""}`, { cause: error }));
    const send = parsed.protocol === "https:" ? httpsRequest : httpRequest;
    const outgoing = send(`${BASE}${path}`, { method, agent, timeout: 20_000, headers: { ...headers, "Content-Length": Buffer.byteLength(body) } }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("error", fail);
      response.on("end", () => {
        if (fresh) agent.destroy();
        resolve({ status: response.statusCode, headers: response.headers, text: Buffer.concat(chunks).toString("utf8"), wall: performance.now() - started });
      });
    });
    outgoing.on("timeout", () => outgoing.destroy(new Error("no answer within 20 s")));
    outgoing.on("error", (error) => {
      if (fresh) agent.destroy();
      fail(error);
    });
    outgoing.end(body);
  });
}

let rpcId = 0;
async function rpc(method, params, { fresh = false } = {}) {
  const request = modernRequest(method, params, ++rpcId);
  const response = await timedRequest("/mcp", { headers: { ...request.headers, Authorization: `Bearer ${session.token}` }, body: request.body, fresh });
  const frame = response.text.trim().startsWith("{") ? JSON.parse(response.text) : null;
  return {
    status: response.status, wall: response.wall, timing: serverTiming(response.headers["server-timing"] ?? null), result: frame?.result, error: frame?.error,
  };
}

/**
 * What the Worker answers by itself, without waking the Durable Object: `/mcp` with no token is a 401 at the edge
 * (src/worker.ts). Same body and connection as a call, so a call minus this is what the object, and the hop to it, added.
 */
async function edgeBaseline() {
  const request = modernRequest("tools/call", { name: githubTool(), arguments: githubArguments() }, ++rpcId);
  const response = await timedRequest("/mcp", { headers: request.headers, body: request.body });
  expect(response.status === 401, `the edge baseline (/mcp without a token) answered ${response.status}, not 401`);
  return response.wall;
}

const githubTool = () => env.DEPLOYED_GITHUB_TOOL || `${env.DEPLOYED_GITHUB_LABEL || "github"}__get_me`;
const githubArguments = () => (env.DEPLOYED_GITHUB_ARGS ? JSON.parse(env.DEPLOYED_GITHUB_ARGS) : {});
const callGithub = (options) => rpc("tools/call", { name: githubTool(), arguments: githubArguments() }, options);

function toolWorked(answer) {
  expect(answer.status === 200, `/mcp answered ${answer.status}`);
  expect(!answer.error, `the call failed with JSON-RPC error ${answer.error?.code}`);
  expect(answer.result && answer.result.isError !== true, `${githubTool()} returned a tool error`);
}

// ---- the cases ----------------------------------------------------------------------------------------------------
async function main() {
  say(`check-001 --deployed ${BASE}`);

  await check("deployed-url", async () => {
    expect(parsed.protocol === "https:" || loopbackAllowed, "not https");
    return HOST;
  });

  await check("deployed-401-challenge", async () => {
    const r = await http("/mcp", { method: "POST" });
    expect(r.status === 401, `answered ${r.status}, not 401`);
    const challenge = r.headers.get("www-authenticate") ?? "";
    expect(
      challenge.includes(`resource_metadata="${BASE}/.well-known/oauth-protected-resource/mcp"`) && /^Bearer /i.test(challenge),
      "the WWW-Authenticate header does not name the protected resource metadata of this origin",
    );
  });

  await check("deployed-metadata", async () => {
    const prm = await http("/.well-known/oauth-protected-resource/mcp");
    expect(prm.status === 200, `protected resource metadata answered ${prm.status}`);
    const resource = json(prm.text, "protected resource metadata");
    expect(resource.resource === `${BASE}/mcp`, `its resource is ${resource.resource}`);
    expect(resource.authorization_servers?.includes(BASE), "it does not name this origin as the authorization server");
    const as = await http("/.well-known/oauth-authorization-server");
    expect(as.status === 200, `authorization server metadata answered ${as.status}`);
    const meta = json(as.text, "authorization server metadata");
    expect(meta.issuer === BASE, `its issuer is ${meta.issuer}, not ${BASE}`);
    expect(JSON.stringify(meta.code_challenge_methods_supported) === '["S256"]', "PKCE is not S256 only");
    expect(meta.authorization_response_iss_parameter_supported === true, "iss in the authorization response is not advertised");
    for (const key of ["authorization_endpoint", "token_endpoint", "registration_endpoint"]) {
      expect(typeof meta[key] === "string" && new URL(meta[key]).origin === BASE, `${key} is not on ${BASE}`);
    }
  });

  await check("deployed-origin-403", async () => {
    for (const path of ["/mcp", "/token", "/register"]) {
      const r = await http(path, { method: "POST", headers: { Origin: "https://evil.test" } });
      expect(r.status === 403, `${path} with a foreign Origin answered ${r.status}`);
    }
  });

  await check("deployed-foreign-host", async () => {
    throw new NotChecked(
      "a foreign Host cannot be sent over the internet: Cloudflare routes by Host, so such a request never reaches the Worker. " +
        "Covered locally by live-host-origin and test/edge.test.ts; the second hostname is checked by deployed-second-hostname.",
    );
  });

  await check("deployed-second-hostname", async () => {
    const second = env.DEPLOYED_SECOND_HOSTNAME_URL;
    if (!second) throw new NotChecked("DEPLOYED_SECOND_HOSTNAME_URL is not set (the workers.dev address of the Worker, to see it is off)");
    expect(second !== BASE, "it is the gateway's own address");
    let answer;
    try {
      answer = await http("/.well-known/oauth-authorization-server", { base: second });
    } catch {
      return "no answer (not served)";
    }
    const served = answer.status === 200 && /"issuer"/.test(answer.text);
    expect(!served, `${second} serves the gateway: workers_dev is not off`);
    return `${second} answered ${answer.status}, not the gateway`;
  });

  await check("deployed-setup-410", async () => {
    for (const [method, path, body] of [["GET", "/setup"], ["POST", "/setup/options", '{"secret":"x"}']]) {
      // A browser sends its own Origin, which is what the edge expects on a POST from the setup page.
      const r = await http(path, { method, ...(body ? { headers: { "Content-Type": "application/json", Origin: BASE }, body } : {}) });
      expect(r.status === 410, `${method} ${path} answered ${r.status}, not 410`);
    }
  });

  await check("deployed-setup-secret-deleted", async () => {
    let names;
    if (loopbackAllowed && env.CHECK_DEPLOYED_SECRET_NAMES) {
      names = JSON.parse(env.CHECK_DEPLOYED_SECRET_NAMES); // the rehearsal has no Cloudflare account to ask
    } else {
      // The owner's own `wrangler login` asks Cloudflare; only secret names come back, never values.
      const run = spawnSync(`${ROOT}node_modules/.bin/wrangler`, ["secret", "list", "--name", env.DEPLOYED_WORKER_NAME || "yugate", "--format", "json"], {
        encoding: "utf8", timeout: 60_000, env: { ...env, WRANGLER_SEND_METRICS: "false" },
      });
      try {
        names = JSON.parse(run.stdout.slice(run.stdout.indexOf("["))).map((s) => s.name);
      } catch {
        throw new NotChecked("wrangler could not list the Worker's secrets (not signed in with `wrangler login`?)");
      }
    }
    expect(!names.includes("YUGATE_SETUP_SECRET"), "YUGATE_SETUP_SECRET is still set on the Worker");
    expect(names.includes("YUGATE_KEK_K1"), "YUGATE_KEK_K1 is not set on the Worker");
    return `the Worker holds ${names.length} secret(s), none of them the setup secret`;
  });

  await check("deployed-egress-probe", async () => {
    const file = env.EGRESS_PROBE_RESULT;
    if (!file) throw new NotChecked("EGRESS_PROBE_RESULT is not set (the JSON saved by scripts/egress-probe/run.mjs)");
    const problem = judgeProbe(json(readFileSync(file, "utf8"), file));
    expect(!problem, problem);
    const result = json(readFileSync(file, "utf8"), file);
    return `DoH works, probed ${result.at}; an unguarded fetch reached: ${result.fetch.reached.join(", ") || "nothing"}`;
  });

  await check("deployed-owner-approval", async () => {
    await approve();
    return `the check's own grant ${session.grantId} was approved`;
  });

  await check("deployed-github-call", async () => {
    await ensureToken();
    const list = await rpc("tools/list", {});
    expect(list.status === 200 && Array.isArray(list.result?.tools), `tools/list answered ${list.status}`);
    const names = list.result.tools.map((t) => t.name);
    expect(names.includes(githubTool()), `${githubTool()} is not in this grant's tool list (${names.length} tools); set DEPLOYED_GITHUB_TOOL`);
    const answer = await callGithub();
    toolWorked(answer);
    return `${githubTool()} returned a result (${answer.result.content?.length ?? 0} content block(s), not printed)`;
  });

  await check("deployed-latency-warm", async () => {
    await ensureToken();
    for (let i = 0; i < 5; i++) toolWorked(await callGithub());
    // The Workers clock advances only on I/O, so Server-Timing `total` minus `upstream` is 0 by construction in
    // production: it cannot see CPU or the hop from the Worker to the object. The figure is measured at the client:
    // wall time of each call, minus the upstream's time, minus an edge request sent just before it on the same
    // connection (the 401 the Worker answers itself).
    const calls = [];
    const baselines = [];
    for (let i = 0; i < WARM_CALLS; i++) {
      baselines.push(await edgeBaseline());
      const answer = await callGithub();
      toolWorked(answer);
      expect(answer.timing, "a response has no Server-Timing total and upstream");
      calls.push(answer);
    }
    const added = addedOverheads(calls.map((c) => ({ wall: c.wall, upstream: c.timing.upstream })), baselines, EDGE_BASELINE_RADIUS);
    const round = (n) => Math.round(n * 10) / 10;
    const p95 = percentile(added, 0.95);
    const line =
      `added over ${added.length} warm calls (wall minus upstream minus edge baseline): p50 ${round(percentile(added, 0.5))} ms, ` +
      `p95 ${round(p95)} ms, max ${round(Math.max(...added))} ms; edge baseline median ${round(median(baselines))} ms, ` +
      `wall median ${round(median(calls.map((c) => c.wall)))} ms, upstream median ${round(median(calls.map((c) => c.timing.upstream)))} ms; ` +
      `Server-Timing total minus upstream, informational: p95 ${round(percentile(calls.map((c) => c.timing.total - c.timing.upstream), 0.95))} ms`;
    expect(p95 <= LATENCY_P95_MS, `${line}; p95 is over ${LATENCY_P95_MS} ms`);
    return line;
  });

  // The cases that need the admin session come before the idle time: it ends after 15 idle minutes, and any admin
  // request during the idle time would wake the object and spoil the cold start.
  let grants = [];
  await check("deployed-harness-grants", async () => {
    grants = json(yugate("grant", "list", "--json"), "`yugate grant list --json`");
    const results = judgeHarnesses(grants, harnessPatterns(env.DEPLOYED_HARNESS_NAMES), "default");
    const lines = results.map((r) => `${r.harness.label}: ${r.approved ? "approved for default" : r.reason}`);
    const missing = results.filter((r) => !r.approved);
    expect(missing.length === 0, `${lines.join("; ")}. Active grants are named: ${grants.filter((g) => g.status === "active").map((g) => JSON.stringify(g.clientName)).join(", ") || "(none)"}. Map other names with DEPLOYED_HARNESS_NAMES`);
    return lines.join("; ");
  });

  await check("deployed-harness-tool-calls", async () => {
    const results = judgeHarnesses(grants, harnessPatterns(env.DEPLOYED_HARNESS_NAMES), "default");
    if (results.some((r) => !r.approved)) throw new NotChecked("a harness has no approved grant (deployed-harness-grants)");
    // lastToolOkAt records a successful tool call, not which tool. It evidences GitHub only when GitHub is all the
    // `default` profile holds.
    const profiles = yugate("profile", "list").split("\n").map((l) => l.split(/ {2,}/));
    const row = profiles.find(([name]) => name === "default");
    const connections = (row?.[1] ?? "").split(", ").filter(Boolean);
    const label = env.DEPLOYED_GITHUB_LABEL || "github";
    if (connections.length !== 1 || connections[0] !== label) {
      throw new NotChecked(`the default profile holds ${connections.join(", ") || "nothing"}, not only ${label}: a harness's recorded tool call cannot be tied to GitHub`);
    }
    const without = results.filter((r) => !r.toolOk);
    expect(without.length === 0, `no successful tool call recorded for ${without.map((r) => r.harness.label).join(", ")}`);
    return "each harness has a successful tool call on a profile that holds only GitHub";
  });

  await check("deployed-mcp-list", async () => {
    if (loopbackAllowed) throw new NotChecked("rehearsal: the harnesses' lists name the real hostname");
    const outputs = [];
    for (const tool of ["claude", "codex"]) {
      const run = spawnSync(tool, ["mcp", "list"], { encoding: "utf8", timeout: 90_000 });
      if (run.error?.code === "ENOENT") throw new NotChecked(`\`${tool}\` is not on this computer's PATH`);
      const seen = listedAsConnected(`${run.stdout}${run.stderr}`, HOST, tool);
      expect(seen.ok, `\`${tool} mcp list\`: ${seen.reason}`);
      outputs.push(`${tool}: ${seen.line.trim()}`);
    }
    return outputs.join(" | ");
  });

  await check("deployed-cold-start", async () => {
    if (!coldStart) throw new NotChecked("opt-in: run with --cold-start (it waits 15 idle minutes)");
    // Before the idle time, so that no request touches the gateway during it.
    await ensureToken(25 * 60);
    // The idle time closes the client's sockets, so the first call opens a new connection. Its baseline does too:
    // the median of a few warm calls, each on a connection of its own, taken just before the idle time.
    const warm = [];
    for (let i = 0; i < COLD_BASELINE_CALLS; i++) {
      const answer = await callGithub({ fresh: true });
      toolWorked(answer);
      expect(answer.timing, "a response has no Server-Timing");
      warm.push(answer.wall - answer.timing.upstream);
    }
    const baseline = median(warm);
    const idle = loopbackAllowed ? Number(env.DEPLOYED_IDLE_SECONDS ?? IDLE_SECONDS) : IDLE_SECONDS;
    say(`    idle for ${idle} s, no requests`);
    for (let left = idle; left > 0; left -= 300) await new Promise((resolve) => setTimeout(resolve, Math.min(left, 300) * 1000));
    const answer = await callGithub({ fresh: true });
    toolWorked(answer);
    expect(answer.timing, "the response has no Server-Timing");
    const cold = answer.wall - answer.timing.upstream - baseline;
    const round = (n) => Math.round(n);
    const line =
      `first call after ${idle} s, on a new connection: ${round(cold)} ms over the warm baseline ` +
      `(wall ${round(answer.wall)} ms - upstream ${round(answer.timing.upstream)} ms - baseline ${round(baseline)} ms; ` +
      `baseline is the median of ${warm.length} new-connection warm calls, ${round(Math.min(...warm))} to ${round(Math.max(...warm))} ms; ` +
      `Server-Timing added ${round(answer.timing.total - answer.timing.upstream)} ms, informational)`;
    expect(cold <= COLD_START_MS, `${line}; over ${COLD_START_MS} ms`);
    return line;
  });

  await check("deployed-check-grant-revoked", async () => {
    if (!session.grantId) throw new NotChecked("the check has no grant of its own to revoke");
    const revoke = ["grant", "revoke", session.grantId];
    const stillActive = (reason) =>
      new Error(`${reason}. Grant ${session.grantId} ("${CHECK_CLIENT}") may be STILL ACTIVE. Revoke it: YUGATE_URL=${BASE} node cli/yugate.mjs grant revoke ${session.grantId}`);
    let first;
    try {
      first = yugateOrSignIn(...revoke);
    } catch (error) {
      throw stillActive(error.message);
    }
    if (!first) {
      // The 15 idle minutes ended the owner's admin session. Wait for a new sign-in, polling with a cheap admin call.
      const seconds = Number(env.DEPLOYED_RELOGIN_SECONDS ?? 300);
      const poll = Number(env.DEPLOYED_RELOGIN_POLL_SECONDS ?? 5);
      const login = `node cli/yugate.mjs login --url ${BASE}`;
      say("");
      say("    Owner action: your admin session ended while the gateway idled. Sign in again now, in another terminal");
      say(`    (from the yugate directory, with the same YUGATE_CONFIG_DIR if you set one): ${login}`);
      say(`    The check then revokes its own grant ${session.grantId}. ${seconds} s.`);
      say("");
      const deadline = Date.now() + seconds * 1000;
      let revoked = false;
      while (!revoked && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, poll * 1000));
        try {
          revoked = yugateOrSignIn("grant", "list", "--json") && yugateOrSignIn(...revoke);
        } catch (error) {
          throw stillActive(error.message);
        }
      }
      if (!revoked) {
        say(`    THE CHECK'S GRANT ${session.grantId} IS STILL ACTIVE.`);
        throw new Error(
          `no admin sign-in within ${seconds} s, so grant ${session.grantId} ("${CHECK_CLIENT}") is STILL ACTIVE. ` +
            `Revoke it now: ${login} && YUGATE_URL=${BASE} node cli/yugate.mjs grant revoke ${session.grantId}`,
        );
      }
    }
    const answer = await rpc("tools/list", {});
    expect(answer.status === 401, `the very next request with the revoked token answered ${answer.status}, not 401`);
    return `grant ${session.grantId} revoked; its token is refused`;
  });
}

try {
  await main();
} catch (error) {
  say(`FAIL (unexpected): ${error.message}`);
  verdicts.record("deployed-unexpected", "fail", error.message);
}

say("");
for (const id of verdicts.unknownWaivers) say(`WARNING: --waive ${id} names no case`);
const waivedRows = verdicts.rows.filter((r) => r.status === "waived");
const count = (status) => verdicts.rows.filter((r) => r.status === status).length;
say(`${count("pass")} passed, ${verdicts.failed.length} failed, ${verdicts.notChecked.length} not checked, ${waivedRows.length} waived`);
for (const row of waivedRows) say(`  WAIVED ${row.id}: ${row.detail}`);
if (!verdicts.ok) {
  for (const row of [...verdicts.failed, ...verdicts.notChecked]) say(`  ${row.status === "fail" ? "FAIL" : "NOT CHECKED"} ${row.id}: ${row.detail}`);
  say("check-001 --deployed: FAILED (criterion 12 is not met)");
  process.exit(1);
}
say(waivedRows.length ? `check-001 --deployed: passed with ${waivedRows.length} waived case(s), listed above` : "check-001 --deployed: every case passed");
// A timer of the approval wait may still be pending.
process.exit(0);
