// Plan step 6 end to end: grants approved in headless Chromium (Client ID Metadata Documents from the
// fixtures, and Dynamic Client Registration), then listed and revoked with the real `yugate` command
// line, and the token endpoint under attack from outside.
// Usage: node test/e2e/grants/run.mjs [file to append passed case ids to] [work dir] [port]
/* global fetch, setTimeout, clearTimeout, URLSearchParams */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { chromium } from "playwright";
import { startFixtures } from "../../fixtures/lib/all.mjs";

const [liveFile, givenWork, givenPort] = process.argv.slice(2);
const work = givenWork || mkdtempSync(join(tmpdir(), "grants-"));
const port = Number(givenPort || 8787);
const ISSUER = `http://localhost:${port}`;
const state = join(".wrangler", "state", "check-001-grants");
const log = join(work, "grants-gateway.log");
const config = join(work, `grants-config-${process.pid}`, "yugate");
const SECRET = randomBytes(32).toString("base64url");
const KEK = randomBytes(32).toString("base64");
const REDIRECT = "http://127.0.0.1:7777/callback";
const MODERN = "https://cimd.test/modern.json";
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

/** The object's own SQLite file. */
function database(fn) {
  const dir = join(state, "v3", "do");
  for (const name of readdirSync(dir, { recursive: true })) {
    if (!name.endsWith(".sqlite")) continue;
    const db = new DatabaseSync(join(dir, name));
    try {
      db.exec("PRAGMA busy_timeout = 5000");
      if (db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'grant_meta'").get()) return fn(db);
    } finally {
      db.close();
    }
  }
  throw new Error("no gateway database found");
}
const keysOf = (grantId) =>
  database((db) =>
    db.prepare("SELECT count(*) AS n FROM oauth_kv WHERE k = ? OR k LIKE ?").get(`grant:owner:${grantId}`, `token:owner:${grantId}:%`).n,
  );

/** The command line as a process of its own, with no controlling terminal. */
function cli(args) {
  const child = spawn(process.execPath, ["cli/yugate.mjs", ...args], {
    env: { ...process.env, YUGATE_CONFIG_DIR: config, YUGATE_URL: "" },
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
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
async function ok(args) {
  const result = await cli(args).done;
  assert.equal(result.code, 0, `yugate ${args.join(" ")}: ${result.err}${result.out}`);
  return result.out;
}
async function refused(args, expected) {
  const result = await cli(args).done;
  assert.equal(result.code, 1, `yugate ${args.join(" ")} should fail: ${result.out}`);
  assert.match(result.err, expected);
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
const refresh = (grant, token = grant.refresh_token) =>
  tokenRequest({ grant_type: "refresh_token", client_id: grant.clientId, refresh_token: token });
/** 401 for a token that is refused; 200 for one the gateway core serves (a `ping`). */
const mcpStatus = async (token) =>
  (
    await fetch(`${ISSUER}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    })
  ).status;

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

async function run() {
  rmSync(state, { recursive: true, force: true });
  rmSync(config, { recursive: true, force: true });
  fixtures = await startFixtures({ recordDir: join(work, "grants-records") });
  const recorded = async (name) => (await (await fetch(`${fixtures.fixtures[name].control}/requests`)).json()).requests;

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
    await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
        isUserVerified: true, automaticPresenceSimulation: true,
      },
    });
    await page.goto(`${ISSUER}/setup`);
    await page.fill("#secret", SECRET);
    await Promise.all([page.waitForURL(`${ISSUER}/login`), page.click("#register")]);

    await check("live-token-anonymous", async () => {
      // Nothing anonymous makes the gateway fetch a Client ID Metadata Document.
      const shaped = `owner:${"g".repeat(16)}:${"s".repeat(32)}`;
      for (const body of [
        { grant_type: "refresh_token", refresh_token: shaped },
        { grant_type: "authorization_code", code: shaped },
        { grant_type: "refresh_token", refresh_token: "garbage" },
        { grant_type: "client_credentials" },
        { token: shaped },
      ]) {
        const answered = await tokenRequest({ client_id: "https://cimd.test/slow.json", ...body });
        assert.ok([200, 400].includes(answered.status), JSON.stringify(answered));
        assert.notEqual(answered.body.error, "invalid_client");
      }
      assert.deepEqual(await recorded("cimdfix"), []);
      assert.deepEqual((await recorded("dohfix")).filter((r) => r.query.includes("cimd")), []);
    });

    await login();
    const first = await connect(MODERN);
    const second = await connect(MODERN);
    const legacy = await connect(await register("Legacy fixture harness"));

    await check("live-grant-list", async () => {
      const listed = JSON.parse(await ok(["grant", "list", "--json"]));
      assert.deepEqual(listed.map((g) => g.id), [first.id, second.id, legacy.id]);
      assert.deepEqual(listed.map((g) => g.registration), ["cimd", "cimd", "dcr"]);
      assert.deepEqual(listed.map((g) => g.status), ["active", "active", "active"]);
      assert.deepEqual(listed[0].profile, { id: "default", name: "default" });
      assert.equal(listed[0].clientName, "Modern fixture harness");
      const table = await ok(["grant", "list"]);
      for (const grant of [first, second, legacy]) {
        assert.ok(table.includes(grant.id));
        // Nothing that is a credential is shown.
        assert.ok(!table.includes(grant.access_token) && !table.includes(grant.refresh_token));
      }
      assert.match(table, /Legacy fixture harness\s+dcr\s+default/);
      console.log(table.trimEnd().replace(/^/gm, "    "));
      const text = JSON.stringify(listed);
      for (const grant of [first, second, legacy]) {
        assert.ok(!text.includes(grant.access_token) && !text.includes(grant.refresh_token));
      }
    });

    await check("live-grant-revoke", async () => {
      assert.match(await ok(["grant", "revoke", first.id]), /Revoked grant/);
      assert.equal(await mcpStatus(first.access_token), 401);
      const refused = await refresh(first);
      assert.deepEqual([refused.status, refused.body.error], [400, "invalid_grant"]);
      assert.equal(keysOf(first.id), 0);
      const row = database((db) => db.prepare("SELECT revoke_reason, cleanup_done_at FROM grant_meta WHERE grant_id = ?").get(first.id));
      assert.equal(row.revoke_reason, "owner");
      assert.ok(row.cleanup_done_at);
    });

    await check("live-grant-two-installs", async () => {
      // The other installation of the same Client ID Metadata Document client is untouched.
      assert.equal(await mcpStatus(second.access_token), 200);
      const next = await refresh(second);
      assert.equal(next.status, 200, JSON.stringify(next.body));
      assert.equal(await mcpStatus(next.body.access_token), 200);
      Object.assign(second, next.body);
    });

    await check("live-grant-revoke-twice", async () => {
      assert.match(await ok(["grant", "revoke", first.id]), /already revoked/);
      const listed = JSON.parse(await ok(["grant", "list", "--json"]));
      assert.deepEqual(listed.map((g) => g.status), ["revoked", "active", "active"]);
      assert.equal(listed[0].revokeReason, "owner");
      const after = await ok(["grant", "list"]);
      assert.match(after, /revoked \(owner\)/);
      console.log(after.trimEnd().replace(/^/gm, "    "));
      await refused(["grant", "revoke", "n".repeat(16)], /no such grant/);
      await refused(["grant", "revoke", "x"], /16 characters/);
      await refused(["grant", "revoke"], /usage/);
    });

    await check("live-grant-reuse", async () => {
      // A thief replays the replaced refresh token: once is a retry, twice revokes the grant.
      const harness = await refresh(legacy);
      assert.equal(harness.status, 200);
      const thief = await refresh(legacy);
      assert.equal(thief.status, 200);
      const again = await refresh(legacy);
      assert.deepEqual([again.status, again.body.error], [400, "invalid_grant"]);
      assert.equal(await mcpStatus(harness.body.access_token), 401);
      assert.equal(await mcpStatus(thief.body.access_token), 401);
      assert.equal((await refresh(legacy, harness.body.refresh_token)).status, 400);
      assert.equal(keysOf(legacy.id), 0);
      const listed = JSON.parse(await ok(["grant", "list", "--json"]));
      const row = listed.find((g) => g.id === legacy.id);
      assert.deepEqual([row.status, row.revokeReason, row.cleanupPending], ["revoked", "refresh_reuse", false]);
    });

    await check("live-grant-step-up", async () => {
      // Revoking needs a passkey sign-in from the last 10 minutes; listing does not.
      database((db) => db.prepare("UPDATE admin_sessions SET auth_at = auth_at - ?").run(11 * 60_000));
      await refused(["grant", "revoke", second.id], /passkey sign-in/);
      assert.equal(await mcpStatus(second.access_token), 200);
      await ok(["grant", "list"]);
      await login();
      assert.match(await ok(["grant", "revoke", second.id]), /Revoked grant/);
      assert.equal(await mcpStatus(second.access_token), 401);
    });

    await check("live-grant-no-secret-logged", async () => {
      const logged = readFileSync(log, "utf8");
      for (const grant of [first, second, legacy]) {
        assert.ok(!logged.includes(grant.access_token) && !logged.includes(grant.refresh_token));
      }
      assert.ok(!logged.includes(SECRET));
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
