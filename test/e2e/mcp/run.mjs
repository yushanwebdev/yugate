// Plan step 7 end to end: the gateway core behind the real stack. Grants are approved in headless
// Chromium, connections added with the real `yugate` command line, and the `keyfix` fixture is
// reached through `/mcp` by clients of all three protocol revisions, with the availability check
// of criterion 13 (hung Client ID Metadata fetches and streaming calls while the owner works).
// Usage: node test/e2e/mcp/run.mjs [file to append passed case ids to] [work dir] [port]
/* global fetch, setTimeout, clearTimeout, URLSearchParams, AbortSignal */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { Buffer } from "node:buffer";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, openSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { chromium } from "playwright";
import { startFixtures } from "../../fixtures/lib/all.mjs";

const [liveFile, givenWork, givenPort] = process.argv.slice(2);
const work = givenWork || mkdtempSync(join(tmpdir(), "mcp-"));
const port = Number(givenPort || 8787);
const ISSUER = `http://localhost:${port}`;
const state = join(".wrangler", "state", "check-001-mcp");
const log = join(work, "mcp-gateway.log");
const config = join(work, `mcp-config-${process.pid}`, "yugate");
const SECRET = randomBytes(32).toString("base64url");
const KEK = randomBytes(32).toString("base64");
const REDIRECT = "http://127.0.0.1:7777/callback";
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

let fixtures;
let gateway;
let browser;
let page;
let context;
const running = new Set();
/** Authorization responses that reached the harness's redirect URI. */
const callbacks = [];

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
function cli(args, { input = "" } = {}) {
  const child = spawn(process.execPath, ["cli/yugate.mjs", ...args], {
    env: { ...process.env, YUGATE_CONFIG_DIR: config, YUGATE_URL: "" },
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
/** `yugate login`, with the passkey checked in the browser. */
async function login() {
  const run = cli(["login", "--url", ISSUER, "--no-browser"]);
  const url = await until(() => /(http:\/\/localhost:\S+\/cli\/login\?\S+)/.exec(run.out)?.[1], "the sign-in URL");
  await page.goto(url);
  await page.click("#cli");
  await page.waitForURL(/^http:\/\/127\.0\.0\.1:\d+\/callback/);
  const result = await run.done;
  assert.equal(result.code, 0, result.err);
}

const pkce = () => {
  const verifier = randomBytes(48).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
};

async function register(name) {
  const response = await fetch(`${ISSUER}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ client_name: name, redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }),
  });
  assert.equal(response.status, 201);
  return (await response.json()).client_id;
}

/** One approval in the browser, its code redeemed: the tokens and the grant id. */
async function connect(clientId) {
  const { verifier, challenge } = pkce();
  await page.goto(
    `${ISSUER}/authorize?${new URLSearchParams({
      response_type: "code", client_id: clientId, redirect_uri: REDIRECT, scope: "mcp", state: "st",
      code_challenge: challenge, code_challenge_method: "S256", resource: `${ISSUER}/mcp`,
    })}`,
  );
  if (await page.$("#authorize-signin")) await page.click("#authorize-signin");
  await page.waitForSelector("#consent");
  const seen = callbacks.length;
  const answered = page.waitForResponse((r) => new URL(r.url()).pathname === "/authorize/approve");
  await page.click("#approve");
  assert.equal((await answered).status(), 200);
  for (let i = 0; callbacks.length === seen && i < 100; i++) await sleep(100);
  const redirect = callbacks[seen];
  assert.ok(redirect, "the harness got no authorization response");
  const tokens = await tokenRequest({
    grant_type: "authorization_code", code: redirect.searchParams.get("code"), client_id: clientId,
    redirect_uri: REDIRECT, code_verifier: verifier,
  });
  assert.equal(tokens.status, 200, JSON.stringify(tokens.body));
  return { clientId, ...tokens.body, id: tokens.body.access_token.split(":")[1] };
}

async function tokenRequest(params) {
  const response = await fetch(`${ISSUER}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params).toString(),
  });
  return { status: response.status, body: await response.json().catch(() => ({})) };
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

const TOOLS = ["whoami", "slow", "echo_credential", "described", "invisible_description", "resource_content", "needs_input"];
const ERAS = ["2026-07-28", "2025-11-25", "2025-06-18"];
const encodings = (key) => [
  key,
  Buffer.from(key).toString("base64"),
  Buffer.from(key).toString("base64url"),
  encodeURIComponent(key),
  JSON.stringify(key).slice(1, -1),
];
const MCP_HEADERS = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };

/** A client of one protocol revision for the grant; its progress arrives with each call. */
async function mcpClient(era, token) {
  if (era === "2025-06-18") {
    // The oldest revision, spoken by hand: `initialize`, then the calls.
    const texts = [];
    let id = 0;
    const post = async (method, params) => {
      const response = await fetch(`${ISSUER}/mcp`, {
        method: "POST",
        headers: { ...MCP_HEADERS, Authorization: `Bearer ${token}`, "MCP-Protocol-Version": "2025-06-18" },
        body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
      });
      const text = await response.text();
      texts.push(text);
      const data = [...text.matchAll(/^data: (.*)$/gm)].map((m) => JSON.parse(m[1]));
      const frames = data.length ? data : text.trim().startsWith("{") ? [JSON.parse(text)] : [];
      return { response, text, frames, final: frames.find((f) => f.id === id) };
    };
    await post("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "older", version: "1" } });
    return {
      era, texts,
      async list() {
        const reply = await post("tools/list", {});
        return { tools: reply.final.result.tools, result: reply.final.result, headers: reply.response.headers };
      },
      async call(name, args = {}, { onprogress } = {}) {
        const reply = await post("tools/call", { name, arguments: args, ...(onprogress ? { _meta: { progressToken: `p${id}` } } : {}) });
        for (const frame of reply.frames) {
          if (frame.method === "notifications/progress") onprogress?.(frame.params);
        }
        return { result: reply.final?.result, error: reply.final?.error };
      },
      close: async () => {},
    };
  }
  const client = new Client(
    { name: "harness", version: "1.0.0" },
    era === "2026-07-28" ? { capabilities: {}, versionNegotiation: { mode: { pin: "2026-07-28" } } } : { capabilities: {} },
  );
  const texts = [];
  const spy = async (input, init) => {
    const response = await fetch(input, init);
    response.clone().text().then((t) => texts.push(t), () => {});
    return response;
  };
  await client.connect(
    new StreamableHTTPClientTransport(new URL(`${ISSUER}/mcp`), { fetch: spy, requestInit: { headers: { Authorization: `Bearer ${token}` } } }),
  );
  return {
    era, texts,
    async list() {
      const result = await client.listTools(undefined, { cacheMode: "bypass" });
      return { tools: result.tools, result };
    },
    async call(name, args = {}, options = {}) {
      try {
        return { result: await client.request({ method: "tools/call", params: { name, arguments: args } }, options) };
      } catch (error) {
        return { error: { code: error.code, message: error.message } };
      }
    },
    close: () => client.close(),
  };
}

async function run() {
  rmSync(state, { recursive: true, force: true });
  rmSync(config, { recursive: true, force: true });
  fixtures = await startFixtures({ recordDir: join(work, "mcp-records") });
  const keyfix = fixtures.fixtures.keyfix;
  const key = fixtures.canaries.keyfixKey;
  const control = (path, init) => fetch(`${keyfix.control}${path}`, init);
  const upstreamCalls = async (name) =>
    ((await (await control("/requests")).json()).requests).filter((r) => r.rpc?.method === "tools/call" && (!name || r.rpc.name === name));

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
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const authenticator = {
      options: {
        protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
        isUserVerified: true, automaticPresenceSimulation: true,
      },
    };
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", authenticator);
    await page.goto(`${ISSUER}/setup`);
    await page.fill("#secret", SECRET);
    await Promise.all([page.waitForURL(`${ISSUER}/login`), page.click("#register")]);
    await login();

    await ok(["profile", "create", "two"]);
    await ok(["connection", "add", "keyfix", "https://keyfix.test/mcp", "--api-key-stdin", "--profile", "default", "--yes"], { input: `${key}\n` });
    await ok(["connection", "add", "other", "https://keyfix.test/mcp", "--api-key-stdin", "--profile", "two", "--yes"], { input: `${key}\n` });
    const grant = await connect(await register("MCP harness"));
    const token = grant.access_token;

    for (const era of ERAS) {
      await check(`live-mcp-era-${era}`, async () => {
        const client = await mcpClient(era, token);
        const { tools, result } = await client.list();
        assert.deepEqual(tools.map((t) => t.name).sort(), TOOLS.map((n) => `keyfix__${n}`).sort());
        assert.ok(tools.every((t) => !t.name.startsWith("other__")));
        if (era !== "2025-06-18") assert.ok(result.ttlMs === 0 || era === "2025-11-25", JSON.stringify(result).slice(0, 200));
        const whoami = tools.find((t) => t.name === "keyfix__whoami");
        assert.match(whoami.description, /^\[keyfix\] /);
        const called = await client.call("keyfix__whoami");
        assert.deepEqual(called.result.structuredContent, { account: "keyfix" }, JSON.stringify(called));
        await client.close();
      });
    }

    await check("live-mcp-outside-profile", async () => {
      const client = await mcpClient("2025-11-25", token);
      await control("/requests", { method: "DELETE" });
      for (const name of ["other__whoami", "keyfix__nothing", "whoami"]) {
        const answered = await client.call(name);
        assert.ok(answered.error || answered.result?.isError, `${name}: ${JSON.stringify(answered)}`);
      }
      assert.deepEqual(await upstreamCalls(), [], "the fixture saw a tools/call the grant may not make");
      await client.close();
    });

    await check("live-mcp-profile-change", async () => {
      const client = await mcpClient("2026-07-28", token);
      await ok(["profile", "remove", "default", "keyfix"]);
      assert.deepEqual((await client.list()).tools, []);
      await control("/requests", { method: "DELETE" });
      assert.ok((await client.call("keyfix__whoami")).error);
      assert.deepEqual(await upstreamCalls(), []);
      await ok(["profile", "add", "default", "keyfix"]);
      assert.equal((await client.list()).tools.length, TOOLS.length);
      assert.deepEqual((await client.call("keyfix__whoami")).result.structuredContent, { account: "keyfix" });
      await client.close();
    });

    await check("live-mcp-progress", async () => {
      const a = await mcpClient("2025-11-25", token);
      const b = await mcpClient("2026-07-28", token);
      const seenA = [];
      const seenB = [];
      const [ra, rb] = await Promise.all([
        a.call("keyfix__slow", { tag: "AAA", steps: 3, delayMs: 30 }, { onprogress: (p) => seenA.push(p.message) }),
        b.call("keyfix__slow", { tag: "BBB", steps: 3, delayMs: 30 }, { onprogress: (p) => seenB.push(p.message) }),
      ]);
      assert.deepEqual([ra.result.structuredContent.tag, rb.result.structuredContent.tag], ["AAA", "BBB"]);
      assert.deepEqual(seenA, ["AAA 1/3", "AAA 2/3", "AAA 3/3"]);
      assert.deepEqual(seenB, ["BBB 1/3", "BBB 2/3", "BBB 3/3"]);
      await a.close();
      await b.close();
    });

    await check("live-mcp-redaction", async () => {
      const all = encodings(key);
      for (const era of ERAS) {
        const client = await mcpClient(era, token);
        const progress = [];
        for (const into of ["result", "error", "structured", "progress", "protocol_error", "http_error", "log"]) {
          const answered = await client.call(
            "keyfix__echo_credential", { into, encoding: "all" },
            { onprogress: (p) => progress.push(p.message ?? "") },
          );
          const text = JSON.stringify(answered) + progress.join("");
          for (const form of all) assert.ok(!text.includes(form), `${era} ${into}: a credential form got through`);
        }
        assert.ok(client.texts.every((t) => all.every((form) => !t.includes(form))), `${era}: the wire carried a credential`);
        const resource = await client.call("keyfix__resource_content");
        assert.deepEqual(resource.result.content.map((c) => c.type), ["text", "text", "text"], JSON.stringify(resource));
        await client.close();
      }
      await control("/config", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ echoInDescription: true }) });
      const client = await mcpClient("2025-11-25", token);
      const listed = JSON.stringify(await client.list());
      assert.ok(all.every((form) => !listed.includes(form)));
      assert.match(listed, /described/);
      await control("/reset", { method: "POST" });
      await client.close();
    });

    await check("live-mcp-bearer-in-arguments", async () => {
      const client = await mcpClient("2025-11-25", token);
      await control("/requests", { method: "DELETE" });
      const secret = token.split(":")[2];
      for (const args of [{ tag: token }, { tag: `x ${secret} y` }, { tag: Buffer.from(token).toString("base64") }]) {
        const answered = await client.call("keyfix__slow", { ...args, steps: 1 });
        assert.ok(answered.error || answered.result?.isError, JSON.stringify(answered));
      }
      assert.deepEqual(await upstreamCalls(), []);
      await client.close();
    });

    await check("live-mcp-timing", async () => {
      const client = await mcpClient("2025-06-18", token);
      const json = await fetch(`${ISSUER}/mcp`, {
        method: "POST",
        headers: { ...MCP_HEADERS, Accept: "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      });
      await json.text();
      const header = json.headers.get("server-timing");
      if (json.headers.get("content-type")?.startsWith("application/json")) assert.match(header ?? "", /total;dur=\d+/);
      await client.close();
    });

    await check("live-mcp-availability", async () => {
      // Criterion 13: four hung metadata fetches and twenty streaming calls, and the owner still signs in,
      // approves a harness and revokes a grant, each within 2 s.
      const cimd = fixtures.fixtures.cimdfix.control;
      const authorizeUrl = (clientId, state) => `${ISSUER}/authorize?${new URLSearchParams({
        response_type: "code", client_id: clientId, redirect_uri: REDIRECT, scope: "mcp", state,
        code_challenge: pkce().challenge, code_challenge_method: "S256", resource: `${ISSUER}/mcp`,
      })}`;
      // A consent the owner has already opened (its metadata fetched), for a harness with a metadata document,
      // in a second tab with the same passkey: the sign-in below uses the first.
      const tab = await context.newPage();
      const session = await context.newCDPSession(tab);
      await session.send("WebAuthn.enable");
      const { authenticatorId: copy } = await session.send("WebAuthn.addVirtualAuthenticator", authenticator);
      const syncPasskey = async () => {
        // The sign-in counted a use: the second tab's copy needs the current counter.
        await session.send("WebAuthn.clearCredentials", { authenticatorId: copy });
        const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
        for (const credential of credentials) await session.send("WebAuthn.addCredential", { authenticatorId: copy, credential });
      };
      await syncPasskey();
      await tab.goto(authorizeUrl("https://cimd.test/modern.json", "st"));
      await tab.waitForSelector("#consent");
      const known = new Set(JSON.parse(await ok(["grant", "list", "--json"])).map((g) => g.id));
      // The owner's own browser session: without it /authorize shows the sign-in page and never fetches anything.
      const cookie = (await context.cookies()).filter((c) => c.name === "__Host-yg_b").map((c) => `${c.name}=${c.value}`).join("; ");
      assert.ok(cookie, "no browser session cookie");
      const hung = [0, 1, 2, 3].map((i) =>
        fetch(authorizeUrl(`https://cimd.test/slow${i}.json`, "s"), { headers: { Cookie: cookie }, signal: AbortSignal.timeout(30_000) }).catch(() => null),
      );
      assert.equal((await fetch(`${cimd}/barriers/slow/wait?n=4&timeoutMs=8000`)).status, 200, "four metadata fetches are not hanging at cimdfix");
      const client = await mcpClient("2025-11-25", token);
      const first = new Set();
      const streaming = Array.from({ length: 20 }, (_, i) =>
        client.call("keyfix__slow", { tag: "load", steps: 3, delayMs: 10, barrier: "load" }, { onprogress: () => first.add(i) }),
      );
      // Each response has started (its first progress arrived) and is held open at the upstream.
      assert.equal((await control("/barriers/load/wait?n=20&timeoutMs=8000")).status, 200, "the twenty calls are not all streaming");
      for (let i = 0; first.size < 20 && i < 100; i++) await sleep(50);
      assert.equal(first.size, 20, `${first.size} of twenty streams delivered progress`);
      const timed = async (what, fn) => {
        const started = Date.now();
        const value = await fn();
        const took = Date.now() - started;
        console.log(`    ${what}: ${took} ms`);
        assert.ok(took < 2000, `${what} took ${took} ms with the load on`);
        return value;
      };
      await timed("sign-in", () => login());
      await syncPasskey();
      await timed("approval", async () => {
        const answered = tab.waitForResponse((r) => new URL(r.url()).pathname === "/authorize/approve");
        await tab.click("#approve");
        const response = await answered;
        assert.equal(response.status(), 200, "the approval was refused");
      });
      await timed("revoke", async () => {
        const target = JSON.parse(await ok(["grant", "list", "--json"])).find((g) => !known.has(g.id));
        assert.ok(target, "the approval left no grant to revoke");
        assert.match(await ok(["grant", "revoke", target.id]), /Revoked grant/);
      });
      await fetch(`${cimd}/barriers/slow/release`, { method: "POST" });
      await control("/barriers/load/release", { method: "POST" });
      const done = await Promise.all(streaming);
      assert.ok(done.every((r) => r.result?.structuredContent?.tag === "load"), JSON.stringify(done.find((r) => !r.result)));
      const answers = await Promise.all(hung);
      assert.deepEqual(answers.map((r) => r?.status), [200, 200, 200, 200], "the four hung fetches did not complete");
      await tab.close();
      await client.close();
    });

    await check("live-mcp-revoked", async () => {
      assert.match(await ok(["grant", "revoke", grant.id]), /Revoked grant/);
      const response = await fetch(`${ISSUER}/mcp`, {
        method: "POST", headers: { ...MCP_HEADERS, Authorization: `Bearer ${token}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      assert.equal(response.status, 401);
    });

    await check("live-mcp-no-secret-logged", async () => {
      const logged = readFileSync(log, "utf8");
      assert.ok(!logged.includes(token) && !logged.includes(grant.refresh_token) && !logged.includes(SECRET));
      for (const form of encodings(key)) assert.ok(!logged.includes(form));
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
