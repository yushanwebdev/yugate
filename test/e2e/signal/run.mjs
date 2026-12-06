// Signal steps 2, 5 and 6 of docs/work/001, as written: the connections `oauthfix-work`, `oauthfix-home` (one
// OAuth fixture, two accounts) and `keyfix`, the profiles `work` (oauthfix-work, keyfix) and `personal`
// (oauthfix-home, keyfix), all set up with the real `yugate` command line; three scripted clients (a modern
// one registered by Client ID Metadata Document, two legacy ones by Dynamic Client Registration) approved in
// headless Chromium with a virtual passkey. Then: tool lists, calls, the other profile's tools, a profile
// change, progress, reconnect elicitation (step 2); the latency guard (step 6); and the secret scan over every
// response, log line, fixture recording and stored file (step 5).
// SIGNAL_PLANT=response|header|mixup|cli|log|recording|state plants a canary in that source first, through the path
// that source is really captured by (a stand-in server answered by `gw()` and by the command line itself): the run must then fail.
// Usage: node test/e2e/signal/run.mjs [file to append passed case ids to] [work dir] [port]
/* global fetch, setTimeout, clearTimeout, URLSearchParams */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { Buffer } from "node:buffer";
import { createHash, randomBytes } from "node:crypto";
import process from "node:process";
import { appendFileSync, existsSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { scan } from "../../../scripts/check-001/scan.mjs";
import { startFixtures } from "../../fixtures/lib/all.mjs";
import { fetchRecording } from "./hops.mjs";

const [liveFile, givenWork, givenPort] = process.argv.slice(2);
const work = givenWork || mkdtempSync(join(tmpdir(), "signal-"));
const port = Number(givenPort || 8787);
const ISSUER = `http://localhost:${port}`;
const state = join(".wrangler", "state", "check-001-signal");
const log = join(work, "signal-gateway.log");
const config = join(work, `signal-config-${process.pid}`, "yugate");
const SECRET = randomBytes(32).toString("base64url");
const KEK = randomBytes(32).toString("base64");
const REDIRECT = "http://127.0.0.1:7777/callback";
const UPSTREAM = "https://oauthfix.test/mcp";
const MODERN = "2026-07-28";
const META = {
  version: "io.modelcontextprotocol/protocolVersion",
  info: "io.modelcontextprotocol/clientInfo",
  caps: "io.modelcontextprotocol/clientCapabilities",
};
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

let fixtures;
let gateway;
let browser;
let page;
let context;
const running = new Set();
const callbacks = [];
/** Responses the browser got whose body and headers are still being read. */
const pendingReads = new Set();
/** Everything a client of the gateway received, for the secret scan. */
const received = [];
/** `client` is who received it: the client_id of a token request, "browser", "cli" or "script". */
const record = (where, path, text, client = "script", headers = "") => received.push({ where, path, client, text, headers });
/** A request to the gateway from a script of this run; the response is kept for the scan, headers too. */
async function gw(path, init, base = ISSUER) {
  // Every hop of a redirect chain is kept, not only the last response the caller gets.
  const response = await fetchRecording(fetch, `${base}${path}`, init, (hop) => {
    const client = hop.path.startsWith("/token") && typeof init?.body === "string" ? (new URLSearchParams(init.body).get("client_id") ?? "script") : "script";
    record(`${hop.method} ${hop.path} (${hop.status})`, hop.path, hop.text, client, hop.headers);
  });
  return response;
}
/** Every admin session `yugate login` was given, and every browser session cookie the browser held. */
const adminSessions = new Set();
const browserSessions = new Set();
const SESSION_COOKIE = "__Host-yg_b";
async function noteSessions() {
  try {
    adminSessions.add(JSON.parse(readFileSync(join(config, "session.json"), "utf8")).session);
  } catch {
    // No session file yet.
  }
  for (const cookie of await context.cookies()) if (cookie.name === SESSION_COOKIE) browserSessions.add(cookie.value);
}
/** Authorization codes the CLI's sign-in redeemed, and the admin session it was given. */
const cliCodes = [];

/** A server of this run's own that answers every request the same way: where a planted canary comes from. */
async function standIn(status, headers, body) {
  const server = createServer((request, response) => {
    request.resume();
    response.writeHead(status, { "Content-Type": "application/json", ...headers }).end(body);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { url: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((resolve) => server.close(resolve)) };
}

/**
 * SIGNAL_PLANT: a canary is put where the scan reads it, by the same code that captures it for real: a response
 * of a stand-in server through `gw()` (response, header, mixup), the command line's own exchange with a stand-in
 * "gateway" (cli), or a file the scan reads (log, recording, state). Each must make the scan find it.
 */
async function plantCanary(plant, canary) {
  if (["response", "header", "mixup"].includes(plant)) {
    const [a, b] = [issued[0], issued.find((t) => t.client !== issued[0].client)];
    const escaped = canary.replaceAll("\\", "\\\\").replaceAll('"', '\\"');
    const answers = {
      response: [{}, `{"x":"${escaped}"}`],
      header: [{ "x-planted": canary }, "{}"],
      // Client A's token in client B's /token response.
      mixup: [{}, JSON.stringify({ access_token: a.value })],
    };
    const [headers, body] = answers[plant];
    const server = await standIn(200, headers, body);
    try {
      if (plant === "mixup") {
        await gw("/token", { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ grant_type: "refresh_token", client_id: b.client }).toString() }, server.url);
      } else {
        await gw("/mcp", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }, server.url);
      }
    } finally {
      await server.close();
    }
  } else if (plant === "cli") {
    // `yugate login` against a stand-in that answers its code exchange with the admin session in another field.
    const server = await standIn(400, {}, JSON.stringify({ error: "invalid_grant", debug: [...adminSessions][0] }));
    const planted = join(work, `signal-planted-config-${process.pid}`);
    try {
      const run = cli(["login", "--url", server.url, "--no-browser"], { env: { YUGATE_CONFIG_DIR: planted } });
      const url = new URL(await until(() => /(http:\/\/127\.0\.0\.1:\d+\/cli\/login\?\S+)/.exec(run.out)?.[1], "the stand-in sign-in URL"));
      const [port, state] = [url.searchParams.get("port"), url.searchParams.get("state")];
      await fetch(`http://127.0.0.1:${port}/callback?code=planted&state=${state}`);
      await run.done;
    } finally {
      await server.close();
      rmSync(planted, { recursive: true, force: true });
    }
  } else if (plant === "log") {
    appendFileSync(log, `{"event":"planted","note":"${encodeURIComponent(canary)}"}\n`);
  } else if (plant === "recording") {
    appendFileSync(join(work, "signal-records", "elsewhere.jsonl"), `${JSON.stringify({ planted: Buffer.from(canary).toString("base64") })}\n`);
  } else if (plant === "state") {
    writeFileSync(join(state, "planted.bin"), Buffer.concat([Buffer.from([0, 255]), Buffer.from(canary)]));
  } else {
    throw new Error(`unknown SIGNAL_PLANT ${plant}`);
  }
}

async function startGateway() {
  const probe = () => fetch(`${ISSUER}/.well-known/oauth-authorization-server`).then((r) => r.status, () => null);
  assert.equal(await probe(), null, `port ${port} is already in use`);
  const vars = { YUGATE_ISSUER: ISSUER, YUGATE_SETUP_SECRET: SECRET, YUGATE_KEK_K1: KEK, ...fixtures.env };
  const args = ["dev", "--local", "--ip", "127.0.0.1", "--port", String(port), "--persist-to", state];
  for (const [name, value] of Object.entries(vars)) args.push("--var", `${name}:${value}`);
  args.push("--show-interactive-dev-session=false");
  const out = openSync(log, "a");
  gateway = spawn("node_modules/.bin/wrangler", args, {
    stdio: ["ignore", out, out],
    detached: true,
    env: {
      ...process.env,
      WRANGLER_SEND_METRICS: "false",
      WRANGLER_LOG_PATH: join(work, "wrangler-logs"),
      WRANGLER_REGISTRY_PATH: join(work, "registry"),
      MINIFLARE_REGISTRY_PATH: join(work, "registry"),
    },
  });
  for (let i = 0; i < 60; i++) {
    if (await probe()) return;
    assert.equal(gateway.exitCode, null, "wrangler dev exited");
    await sleep(500);
  }
  throw new Error("wrangler dev did not answer within 30 s");
}
async function stopGateway() {
  if (!gateway || gateway.exitCode !== null) return;
  const exited = new Promise((resolve) => gateway.once("exit", resolve));
  process.kill(-gateway.pid, "SIGTERM");
  await exited;
}

/** The command line as a process of its own, with no controlling terminal. */
let captures = 0;
const CAPTURE_HOOK = fileURLToPath(new URL("./capture-fetch.mjs", import.meta.url));
function cli(args, { input = "", env = {} } = {}) {
  // Its own HTTP exchanges with the gateway are captured too: a hook loaded before it wraps `fetch`.
  const capture = join(work, `signal-cli-capture-${process.pid}-${captures++}.jsonl`);
  const child = spawn(process.execPath, ["--import", CAPTURE_HOOK, "cli/yugate.mjs", ...args], {
    env: { ...process.env, YUGATE_CONFIG_DIR: config, YUGATE_URL: "", SIGNAL_CAPTURE_FILE: capture, ...env },
    detached: true,
    stdio: ["pipe", "pipe", "pipe"],
  });
  child.stdin.end(input);
  running.add(child);
  const run = { child, out: "", err: "" };
  child.stdout.on("data", (d) => (run.out += d));
  child.stderr.on("data", (d) => (run.err += d));
  const timer = setTimeout(() => child.kill("SIGKILL"), 30_000);
  run.done = new Promise((resolve) =>
    child.on("close", (code) => {
      clearTimeout(timer);
      running.delete(child);
      const name = `yugate ${args[0]} ${args[1] ?? ""}`.trim();
      record(name, "cli", run.out + run.err, "cli");
      if (existsSync(capture)) {
        for (const line of readFileSync(capture, "utf8").split("\n").filter(Boolean)) {
          const exchange = JSON.parse(line);
          record(`${name}: ${exchange.method} ${exchange.path} (${exchange.status})`, exchange.path, exchange.text, "cli", exchange.headers);
        }
        rmSync(capture, { force: true });
      }
      resolve({ code, out: run.out, err: run.err });
    }),
  );
  return run;
}
async function ok(args, options) {
  const result = await cli(args, options).done;
  assert.equal(result.code, 0, `yugate ${args.join(" ")}: ${result.err}${result.out}`);
  return result.out;
}

async function until(read, what) {
  for (let i = 0; i < 200; i++) {
    const value = read();
    if (value) return value;
    await sleep(50);
  }
  throw new Error(`timed out waiting for ${what}`);
}
async function login() {
  const run = cli(["login", "--url", ISSUER, "--no-browser"]);
  const url = await until(() => /(http:\/\/localhost:\S+\/cli\/login\?\S+)/.exec(run.out)?.[1], "the sign-in URL");
  await page.goto(url);
  await page.click("#cli");
  await page.waitForURL(/^http:\/\/127\.0\.0\.1:\d+\/callback/);
  const code = new URL(page.url()).searchParams.get("code");
  if (code) cliCodes.push(code);
  const result = await run.done;
  assert.equal(result.code, 0, result.err);
  await noteSessions();
}

const pkce = () => {
  const verifier = randomBytes(48).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
};

async function tokenRequest(params) {
  const response = await gw("/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params).toString(),
  });
  return { status: response.status, body: await response.json().catch(() => ({})) };
}

/** Tokens issued, each with the client it was issued to. */
const issued = [];
/** A harness approved in the browser for `profile`: its tokens. `cimd` is a Client ID Metadata Document URL; else it registers. */
async function harness(name, profile, cimd) {
  let clientId = cimd;
  if (!clientId) {
    const registered = await gw("/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: name, redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }),
    });
    assert.equal(registered.status, 201);
    clientId = (await registered.json()).client_id;
  }
  const { verifier, challenge } = pkce();
  await page.goto(
    `${ISSUER}/authorize?${new URLSearchParams({
      response_type: "code", client_id: clientId, redirect_uri: REDIRECT, scope: "mcp", state: "st",
      code_challenge: challenge, code_challenge_method: "S256", resource: `${ISSUER}/mcp`,
    })}`,
  );
  if (await page.$("#authorize-signin")) await page.click("#authorize-signin");
  await page.waitForSelector("#consent");
  await page.selectOption("select[name=profile]", { label: profile });
  const seen = callbacks.length;
  await page.click("#approve");
  for (let i = 0; callbacks.length === seen && i < 100; i++) await sleep(100);
  const redirect = callbacks[seen];
  assert.ok(redirect, "the harness got no authorization response");
  const tokens = await tokenRequest({
    grant_type: "authorization_code", code: redirect.searchParams.get("code"), client_id: clientId,
    redirect_uri: REDIRECT, code_verifier: verifier,
  });
  assert.equal(tokens.status, 200, JSON.stringify(tokens.body));
  issued.push(
    { value: tokens.body.access_token, client: clientId, field: "access_token" },
    { value: tokens.body.refresh_token, client: clientId, field: "refresh_token" },
  );
  await noteSessions();
  return tokens.body.access_token;
}


/** Rows of the gateway's SQLite file (read only). */
async function rows(query, ...args) {
  const { DatabaseSync } = await import("node:sqlite");
  const files = [];
  const walk = (d) => {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, entry.name);
      if (entry.isDirectory()) walk(p);
      else if (p.endsWith(".sqlite")) files.push(p);
    }
  };
  walk(join(state, "v3", "do"));
  for (const file of files) {
    const db = new DatabaseSync(file, { readOnly: true });
    try {
      return db.prepare(query).all(...args);
    } catch {
      // Not the gateway's database.
    } finally {
      db.close();
    }
  }
  throw new Error(`no database answered: ${query}`);
}


let rpcId = 0;
/** One JSON-RPC request, written out by hand so each era's wire is exactly what the test says. */
async function rpc(token, method, params, headers = {}, { json = false } = {}) {
  const id = ++rpcId;
  const response = await gw("/mcp", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: json ? "application/json" : "application/json, text/event-stream",
      Authorization: `Bearer ${token}`,
      ...headers,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const text = await response.text();
  const frames = [...text.matchAll(/^data: (.*)$/gm)].map((m) => JSON.parse(m[1]));
  const all = frames.length ? frames : text.trim().startsWith("{") ? [JSON.parse(text)] : [];
  const final = all.find((f) => f.id === id);
  const progress = all.filter((f) => f.method === "notifications/progress").map((f) => f.params.message);
  return { status: response.status, headers: response.headers, text, result: final?.result, error: final?.error, progress };
}

/** A client of one era for a grant. `progress` asks for progress notifications under that token. */
function client(token, era, { url = false } = {}) {
  const declared = url ? { elicitation: { url: {} } } : {};
  if (era === MODERN) {
    const call = (method, params, extra = {}, options) =>
      rpc(token, method, {
        ...params,
        _meta: { [META.version]: MODERN, [META.info]: { name: "harness", version: "1.0.0" }, [META.caps]: declared, ...extra._meta },
        ...Object.fromEntries(Object.entries(extra).filter(([k]) => k !== "_meta")),
      }, { "MCP-Protocol-Version": MODERN, "Mcp-Method": method, ...(params?.name ? { "Mcp-Name": params.name } : {}) }, options);
    return {
      list: () => call("tools/list", {}),
      call: (name, args = {}, extra, options) => call("tools/call", { name, arguments: args }, extra, options),
    };
  }
  const headers = { "MCP-Protocol-Version": era };
  return {
    init: () => rpc(token, "initialize", { protocolVersion: era, capabilities: declared, clientInfo: { name: "harness", version: "1.0.0" } }, headers),
    list: () => rpc(token, "tools/list", {}, headers),
    call: (name, args = {}, extra = {}, options) => rpc(token, "tools/call", { name, arguments: args, ...(extra._meta ? { _meta: extra._meta } : {}) }, headers, options),
  };
}

async function check(id, fn) {
  try {
    await fn();
  } catch (error) {
    console.error(`FAIL [${id}]`);
    throw error;
  }
  if (liveFile) appendFileSync(liveFile, `${id}\n`);
  console.log(`  ok ${id}`);
}

const filesUnder = (dir) =>
  existsSync(dir) ? readdirSync(dir, { recursive: true }).map((name) => join(dir, name)).filter((p) => statSync(p).isFile()) : [];

const KEYFIX_TOOLS = ["whoami", "slow", "echo_credential", "described", "invisible_description", "resource_content", "needs_input"];

async function run() {
  rmSync(state, { recursive: true, force: true });
  rmSync(config, { recursive: true, force: true });
  const recordDir = join(work, "signal-records");
  rmSync(recordDir, { recursive: true, force: true });
  fixtures = await startFixtures({ recordDir });
  const { oauthfix, keyfix } = fixtures.fixtures;
  const { keyfixKey, workAccount, personalAccount, preRegisteredClient: pre } = fixtures.canaries;
  const post = (path, body) => fetch(`${oauthfix.control}${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body ?? {}) });
  const toolCalls = async (fixture) => ((await (await fetch(`${fixture.control}/requests`)).json()).requests).filter((r) => r.rpc?.method === "tools/call");

  /** The ticket page with a passkey, up to the upstream's authorization URL (not followed). */
  async function startAt(ticketUrl, label) {
    let target;
    await context.route("https://oauthfix.test/**", async (route) => {
      target = new URL(route.request().url());
      await route.fulfill({ contentType: "text/html", body: "<title>upstream</title>" });
    });
    await page.goto(ticketUrl);
    assert.match(await page.textContent("main"), new RegExp(label));
    await page.click("#continue");
    await until(() => target, "the redirect to the upstream");
    await page.waitForURL("https://oauthfix.test/**");
    await context.unroute("https://oauthfix.test/**");
    return target;
  }
  /** The upstream approves as `account`: the callback URL it sends the browser to. */
  async function approve(target, account) {
    const answer = await fetch(`${oauthfix.url}${target.pathname}?${target.searchParams}&account=${account}`, { redirect: "manual" });
    assert.equal(answer.status, 302);
    return new URL(answer.headers.get("location"));
  }
  const finish = async (back, label) => {
    const response = await page.goto(back.href);
    assert.equal(response.status(), 200, await page.content());
    assert.match(await page.textContent("main"), new RegExp(label));
  };
  const cliTicket = async (label) => {
    const out = await ok(["connection", "signin", label, "--no-browser"]);
    const ticket = /(http:\/\/localhost:\S+\/connections\/signin\?ticket=\S+)/.exec(out)?.[1];
    assert.ok(ticket, out);
    return ticket;
  };
  const follow = async (url, label, account) => finish(await approve(await startAt(url, label), account), label);
  const accountOf = (answer) => answer.result?.structuredContent?.account;
  const refused = (answer) => Boolean(answer.error || answer.result?.isError);
  const names = (answer) => answer.result.tools.map((t) => t.name).sort();

  try {
    await startGateway();
    browser = await chromium.launch();
    context = await browser.newContext();
    context.setDefaultTimeout(10_000);
    await context.route("http://127.0.0.1:7777/**", async (route) => {
      callbacks.push(new URL(route.request().url()));
      await route.fulfill({ contentType: "text/plain", body: "harness" });
    });
    page = await context.newPage();
    // Every body the browser got from the gateway counts as a response.
    // The headers are kept whatever the body does: a redirect has no body to read, and still has headers.
    page.on("response", (response) => {
      if (!response.url().startsWith(ISSUER)) return;
      const read = Promise.allSettled([response.text(), response.allHeaders()]).then(([body, head]) => {
        const text = body.status === "fulfilled" ? body.value : "";
        const headers = head.status === "fulfilled" ? head.value : {};
        record(`browser ${response.request().method()} ${response.url()}`, new URL(response.url()).pathname, text, "browser", Object.entries(headers).map(([k, v]) => `${k}: ${v}`).join("\n"));
        for (const [, value] of (headers["set-cookie"] ?? "").matchAll(new RegExp(`${SESSION_COOKIE}=([^;\\s]+)`, "g"))) browserSessions.add(value);
      });
      pendingReads.add(read);
      void read.finally(() => pendingReads.delete(read));
    });
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
        isUserVerified: true, automaticPresenceSimulation: true,
      },
    });
    await page.goto(`${ISSUER}/setup`);
    await page.fill("#secret", SECRET);
    await Promise.all([page.waitForURL(`${ISSUER}/login`), page.click("#register")]);
    await login();

    // ---- Signal: the setup, through the command line --------------------------------------------
    await check("live-e2e-setup", async () => {
      await ok(["profile", "create", "work"]);
      await ok(["profile", "create", "personal"]);
      await ok(
        ["connection", "add", "oauthfix-work", UPSTREAM, "--oauth", "--oauth-client-id", pre.client_id, "--client-secret-stdin", "--profile", "work", "--yes"],
        { input: `${pre.client_secret}\n` },
      );
      await ok(["connection", "add", "oauthfix-home", UPSTREAM, "--oauth", "--profile", "personal", "--yes"]);
      await ok(["connection", "add", "keyfix", "https://keyfix.test/mcp", "--api-key-stdin", "--profile", "work", "--profile", "personal", "--yes"], { input: `${keyfixKey}\n` });
      for (const [label, account] of [["oauthfix-work", "work"], ["oauthfix-home", "personal"]]) {
        await finish(await approve(await startAt(await cliTicket(label), label), account), label);
      }
      // Signed in, the connections join their profiles only when the owner confirms their tools.
      await ok(["connection", "confirm", "oauthfix-work", "--profile", "work", "--yes"]);
      await ok(["connection", "confirm", "oauthfix-home", "--profile", "personal", "--yes"]);
      const list = await ok(["connection", "list"]);
      for (const label of ["oauthfix-work", "oauthfix-home", "keyfix"]) assert.match(list, new RegExp(`${label}\\s+(oauth|api_key)\\s+ready`));
      const profiles = await ok(["profile", "list"]);
      assert.match(profiles, /work\s+keyfix, oauthfix-work/);
      assert.match(profiles, /personal\s+keyfix, oauthfix-home/);
    });

    // The three clients: 2026-07-28 by Client ID Metadata Document for `work`, 2025-11-25 and 2025-06-18 by DCR for `personal`.
    let modern;
    let legacy;
    let older;
    let legacyToken;
    await check("live-e2e-clients", async () => {
      modern = client(await harness("Modern harness", "work", "https://cimd.test/modern.json"), MODERN, { url: true });
      legacyToken = await harness("Legacy harness", "personal");
      legacy = client(legacyToken, "2025-11-25", { url: true });
      older = client(await harness("Older harness", "personal"), "2025-06-18", { url: true });
      await legacy.init();
      await older.init();
      const grants = JSON.parse(await ok(["grant", "list", "--json"]));
      assert.deepEqual(grants.map((g) => g.registration).sort(), ["cimd", "dcr", "dcr"]);
      assert.deepEqual(grants.map((g) => g.profile.name ?? g.profile.id).sort(), ["personal", "personal", "work"]);
    });

    await check("live-e2e-tools-list", async () => {
      const keyfixNames = KEYFIX_TOOLS.map((n) => `keyfix__${n}`);
      for (const [who, c, label] of [["modern", modern, "oauthfix-work"], ["legacy", legacy, "oauthfix-home"], ["older", older, "oauthfix-home"]]) {
        const listed = await c.list();
        // What oauthfix defines (test/fixtures/oauthfix.mjs), written out here, not read from the response.
        const upstream = ["count", "whoami"].map((n) => `${label}__${n}`);
        assert.deepEqual(names(listed), [...keyfixNames, ...upstream].sort(), `${who}: exactly the tools of its profile: ${listed.text.slice(0, 300)}`);
        assert.ok(names(listed).every((n) => n.startsWith(`${label}__`) || n.startsWith("keyfix__")), who);
      }
    });

    await check("live-e2e-calls", async () => {
      for (const [who, c, label, account] of [["modern", modern, "oauthfix-work", "work"], ["legacy", legacy, "oauthfix-home", "personal"], ["older", older, "oauthfix-home", "personal"]]) {
        assert.equal(accountOf(await c.call(`${label}__whoami`)), account, who);
        assert.equal(accountOf(await c.call("keyfix__whoami")), "keyfix", who);
      }
    });

    await check("live-e2e-other-profile", async () => {
      const before = (await toolCalls(oauthfix)).length;
      const tickets = (await rows("SELECT count(*) AS n FROM tickets"))[0].n;
      for (const [who, c, name] of [["modern", modern, "oauthfix-home__whoami"], ["legacy", legacy, "oauthfix-work__whoami"], ["older", older, "oauthfix-work__whoami"]]) {
        const answer = await c.call(name);
        assert.ok(refused(answer), `${who}: ${answer.text}`);
        assert.match(answer.error?.message ?? "", /unknown tool/i, who);
      }
      assert.equal((await toolCalls(oauthfix)).length, before, "the OAuth fixture saw a call the profile may not make");
      assert.equal((await rows("SELECT count(*) AS n FROM tickets"))[0].n, tickets);
    });

    await check("live-e2e-profile-change", async () => {
      await login(); // a change of membership needs a passkey sign-in from the last 10 minutes
      await ok(["profile", "remove", "personal", "keyfix"]);
      const before = (await toolCalls(keyfix)).length;
      for (const [who, c] of [["legacy", legacy], ["older", older]]) {
        const listed = await c.list();
        assert.ok(names(listed).every((n) => !n.startsWith("keyfix__")), `${who} still lists keyfix tools`);
        assert.ok(names(listed).includes("oauthfix-home__whoami"), who);
        assert.ok(refused(await c.call("keyfix__whoami")), `${who} could still call keyfix`);
      }
      assert.ok(names(await modern.list()).includes("keyfix__whoami"), "the work profile lost keyfix");
      assert.equal((await toolCalls(keyfix)).length, before, "keyfix saw a call after its removal");
      await ok(["profile", "add", "personal", "keyfix"]);
      for (const c of [legacy, older]) {
        assert.ok(names(await c.list()).includes("keyfix__whoami"));
        assert.equal(accountOf(await c.call("keyfix__whoami")), "keyfix");
      }
    });

    await check("live-e2e-progress", async () => {
      const slow = (tag) => ({ tag, steps: 3, delayMs: 80 });
      // Only the modern client asks for progress: the legacy call running beside it gets none.
      let [m, l] = await Promise.all([
        modern.call("keyfix__slow", slow("MOD"), { _meta: { progressToken: "pm" } }),
        legacy.call("keyfix__slow", slow("LEG")),
      ]);
      assert.deepEqual(m.progress, ["MOD 1/3", "MOD 2/3", "MOD 3/3"], m.text);
      assert.deepEqual(l.progress, [], l.text);
      assert.equal(m.result.structuredContent.tag, "MOD");
      assert.equal(l.result.structuredContent.tag, "LEG");
      // Both ask: each gets its own.
      [m, l] = await Promise.all([
        modern.call("keyfix__slow", slow("MOD"), { _meta: { progressToken: "pm2" } }),
        legacy.call("keyfix__slow", slow("LEG"), { _meta: { progressToken: "pm2" } }),
      ]);
      assert.deepEqual(m.progress, ["MOD 1/3", "MOD 2/3", "MOD 3/3"], m.text);
      assert.deepEqual(l.progress, ["LEG 1/3", "LEG 2/3", "LEG 3/3"], l.text);
    });

    await check("live-e2e-reconnect", async () => {
      assert.ok((await post("/revoke-tokens", {})).ok);
      const answer = await modern.call("oauthfix-work__whoami");
      assert.equal(answer.result?.resultType, "input_required", answer.text);
      const request = answer.result.inputRequests.reconnect;
      assert.equal(request.params.mode, "url");
      assert.match(request.params.message, /oauthfix-work/);
      await follow(request.params.url, "oauthfix-work", "work");
      const retry = await modern.call("oauthfix-work__whoami", {}, { requestState: answer.result.requestState, inputResponses: { reconnect: { action: "accept" } } });
      assert.equal(accountOf(retry), "work", retry.text);

      const second = await legacy.call("oauthfix-home__whoami");
      assert.equal(second.error?.code, -32042, second.text);
      const [elicitation] = second.error.data.elicitations;
      assert.equal(elicitation.mode, "url");
      await follow(elicitation.url, "oauthfix-home", "personal");
      assert.equal(accountOf(await legacy.call("oauthfix-home__whoami")), "personal");

      assert.ok((await post("/revoke-tokens", { account: "personal" })).ok);
      const last = await older.call("oauthfix-home__whoami");
      assert.equal(last.result?.isError, true, last.text);
      assert.match(JSON.stringify(last.result.content), /oauthfix-home/);
      assert.match(JSON.stringify(last.result.content), /yugate connection signin oauthfix-home/);
      assert.ok(!last.text.includes("ticket="), "a 2025-06-18 client was given a link");
    });

    // ---- Signal step 6: the latency guard -------------------------------------------------------------
    await check("live-latency", async () => {
      const timings = [];
      const one = async () => {
        const answer = await modern.call("keyfix__whoami", {}, undefined, { json: true });
        assert.equal(accountOf(answer), "keyfix", answer.text);
        const header = answer.headers.get("server-timing") ?? "";
        const total = /total;dur=(\d+(?:\.\d+)?)/.exec(header)?.[1];
        const upstream = /upstream;dur=(\d+(?:\.\d+)?)/.exec(header)?.[1];
        assert.ok(total !== undefined && upstream !== undefined, `no Server-Timing on a JSON response: ${header}`);
        return Number(total) - Number(upstream);
      };
      for (let i = 0; i < 20; i++) await one(); // warm
      for (let i = 0; i < 200; i++) timings.push(await one());
      timings.sort((a, b) => a - b);
      const p95 = timings[Math.ceil(timings.length * 0.95) - 1];
      console.log(`    gateway-added time over ${timings.length} warm calls: p50 ${timings[100]} ms, p95 ${p95} ms, max ${timings.at(-1)} ms`);
      assert.ok(p95 <= 10, `p95 ${p95} ms is over 10 ms`);
    });

    // ---- Signal step 5: the secret scan ----------------------------------------------------------------
    await check("live-secret-scan", async () => {
      await noteSessions();
      await Promise.allSettled([...pendingReads]);
      assert.equal(adminSessions.size, 2, "login() runs twice: each admin session must be captured");
      assert.ok(browserSessions.size >= 1, "no browser session cookie was captured");
      // The scan's own proof on this run: a canary planted in one source must be found. It goes in through the path
      // that source is really captured by, before anything is read back for the scan.
      if (process.env.SIGNAL_PLANT) await plantCanary(process.env.SIGNAL_PLANT, keyfixKey);
      const oauthState = JSON.stringify(await (await fetch(`${oauthfix.control}/state`)).json());
      const dcrSecrets = [...new Set(oauthState.match(/dcr-secret-[0-9a-f]+/g) ?? [])];
      const recordings = readdirSync(recordDir).map((name) => ({
        where: name, fixture: name.replace(/\.jsonl$/, ""), text: readFileSync(join(recordDir, name), "utf8"),
      }));
      const verifiers = [...new Set(recordings.filter((r) => r.fixture === "oauthfix").flatMap((r) => [...r.text.matchAll(/code_verifier=([^&"\\]{43,})/g)].map((m) => decodeURIComponent(m[1]))))];
      assert.ok(verifiers.length >= 2, "no upstream PKCE verifier was recorded");
      assert.ok(cliCodes.length >= 2, "no CLI login code was captured");
      assert.ok(issued.length >= 6, "no issued tokens were captured");
      const secrets = [
        { name: "keyfix key", value: keyfixKey, allow: { recordings: ["keyfix"] } },
        { name: "work account canary", value: workAccount, allow: { recordings: ["oauthfix"] } },
        { name: "personal account canary", value: personalAccount, allow: { recordings: ["oauthfix"] } },
        { name: "pre-registered client secret", value: pre.client_secret, allow: { recordings: ["oauthfix"] } },
        { name: "key-encryption key", value: KEK },
        { name: "setup secret", value: SECRET },
        // An admin session is given to the command line, in the response to its own token request.
        ...[...adminSessions].map((value, i) => ({ name: `admin session ${i + 1}`, value, allow: { responses: [{ path: /^\/cli\/token$/, client: "cli", field: "session" }] } })),
        // A browser session is set on the browser, in a header, once the passkey was checked.
        ...[...browserSessions].map((value, i) => ({ name: `browser session ${i + 1}`, value, allow: { responses: [{ path: /^\/(login|cli\/login)(\/|$)/, client: "browser", in: "headers", field: "set-cookie", cookie: SESSION_COOKIE }] } })),
        // The code is handed to the browser, once, by the page that checked the passkey.
        ...cliCodes.map((value, i) => ({ name: `CLI login code ${i + 1}`, value, allow: { responses: [{ path: /^\/cli\/login\/verify$/, client: "browser", field: "redirectTo" }] } })),
        ...dcrSecrets.map((value, i) => ({ name: `upstream client secret ${i + 1}`, value, allow: { recordings: ["oauthfix"] } })),
        ...verifiers.map((value, i) => ({ name: `upstream PKCE verifier ${i + 1}`, value, allow: { recordings: ["oauthfix"] } })),
        // A token is in its own field of the body of the /token response to the client it was issued to, nowhere else.
        ...issued.filter((t) => t.value).flatMap(({ value, client, field }, i) => [
          { name: `issued token ${i + 1}`, value, allow: { responses: [{ path: /^\/token$/, client, field }] } },
          { name: `issued token ${i + 1} secret`, value: value.split(":")[2] ?? value, allow: { responses: [{ path: /^\/token$/, client, field }] } },
        ]),
      ];
      // The gateway's log, wrangler's own files, and each stored file.
      const logs = [log, ...filesUnder(join(work, "wrangler-logs"))].filter(existsSync).map((file) => ({ where: file, text: readFileSync(file) }));
      const stored = () => filesUnder(state).map((file) => ({ where: file, bytes: readFileSync(file) }));
      await Promise.allSettled([...pendingReads]);
      const sources = { secrets, responses: [...received], logs, recordings, stored: stored() };
      const sizes = `${sources.responses.length} responses, ${sources.logs.length} log files, ${sources.recordings.length} recordings, ${sources.stored.length} stored files, ${secrets.length} secrets`;
      console.log(`    scanning ${sizes}`);
      assert.ok(sources.responses.length > 100 && sources.logs.length > 0 && sources.recordings.length >= 4 && sources.stored.length > 0, "a source of the scan is empty");
      const found = scan(sources);
      assert.deepEqual(found, [], `the secret scan found:\n${found.join("\n")}`);
    });
  } catch (error) {
    console.error(existsSync(log) ? readFileSync(log, "utf8").split("\n").slice(-20).join("\n") : "");
    throw error;
  } finally {
    for (const child of running) child.kill("SIGKILL");
    await browser?.close();
    await stopGateway();
    await fixtures.close();
    rmSync(config, { recursive: true, force: true });
    if (!givenWork) rmSync(work, { recursive: true, force: true });
  }
}

await run();
