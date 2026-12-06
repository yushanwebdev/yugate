// Plan step 8 end to end: OAuth upstream connections behind the real stack. Connections are added and
// signed in with the real `yugate` command line, the ticket page's passkey check runs in headless
// Chromium, `oauthfix` is the upstream (two accounts, strict single-use refresh tokens), and its
// authorization step is answered from here: the browser's request to the upstream is stopped and the
// upstream's redirect is replayed into the browser that holds the flow cookie (oauthfix's own button
// page in a real browser is not driven, see Evidence).
// Usage: node test/e2e/connections/run.mjs [file to append passed case ids to] [work dir] [port]
/* global fetch, setTimeout, clearTimeout, URLSearchParams */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, openSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { chromium } from "playwright";
import { startFixtures } from "../../fixtures/lib/all.mjs";

const [liveFile, givenWork, givenPort] = process.argv.slice(2);
const work = givenWork || mkdtempSync(join(tmpdir(), "connections-"));
const port = Number(givenPort || 8787);
const ISSUER = `http://localhost:${port}`;
const state = join(".wrangler", "state", "check-001-connections");
const log = join(work, "connections-gateway.log");
const config = join(work, `connections-config-${process.pid}`, "yugate");
const SECRET = randomBytes(32).toString("base64url");
const KEK = randomBytes(32).toString("base64");
const REDIRECT = "http://127.0.0.1:7777/callback";
const UPSTREAM = "https://oauthfix.test/mcp";
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

let fixtures;
let gateway;
let browser;
let page;
let context;
const running = new Set();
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

async function tokenRequest(params) {
  const response = await fetch(`${ISSUER}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params).toString(),
  });
  return { status: response.status, body: await response.json().catch(() => ({})) };
}

/** A harness approved in the browser: its access token for `/mcp`. */
async function harness(name) {
  const registered = await fetch(`${ISSUER}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ client_name: name, redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }),
  });
  assert.equal(registered.status, 201);
  const clientId = (await registered.json()).client_id;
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
  await page.click("#approve");
  for (let i = 0; callbacks.length === seen && i < 100; i++) await sleep(100);
  const redirect = callbacks[seen];
  assert.ok(redirect, "the harness got no authorization response");
  const tokens = await tokenRequest({
    grant_type: "authorization_code", code: redirect.searchParams.get("code"), client_id: clientId,
    redirect_uri: REDIRECT, code_verifier: verifier,
  });
  assert.equal(tokens.status, 200, JSON.stringify(tokens.body));
  return tokens.body.access_token;
}

async function mcp(token) {
  const client = new Client({ name: "harness", version: "1.0.0" }, { capabilities: {} });
  await client.connect(new StreamableHTTPClientTransport(new URL(`${ISSUER}/mcp`), { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
  return {
    async whoami(label) {
      try {
        const result = await client.request({ method: "tools/call", params: { name: `${label}__whoami`, arguments: {} } });
        return result.isError ? { error: JSON.stringify(result.content) } : { account: result.structuredContent?.account };
      } catch (error) {
        return { error: error.message };
      }
    },
    async names() {
      return (await client.listTools()).tools.map((t) => t.name);
    },
    close: () => client.close(),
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

async function run() {
  rmSync(state, { recursive: true, force: true });
  rmSync(config, { recursive: true, force: true });
  fixtures = await startFixtures({ recordDir: join(work, "connections-records") });
  const oauthfix = fixtures.fixtures.oauthfix;
  const elsewhere = fixtures.fixtures.elsewhere;
  const pre = fixtures.canaries.preRegisteredClient;
  const upstream = async (path, init) => (await fetch(`${oauthfix.control}${path}`, init)).json().catch(() => ({}));
  const post = (path, body) => fetch(`${oauthfix.control}${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body ?? {}) });
  const upstreamState = () => upstream("/state");
  const tokenCalls = async (grantType) =>
    (await upstream("/requests")).requests.filter((r) => r.path === "/token" && (!grantType || String(r.body ?? "").includes(`grant_type=${grantType}`)));

  /** The ticket page with a passkey, up to the upstream's authorization URL (not followed). */
  async function begin(label) {
    const out = await ok(["connection", "signin", label, "--no-browser"]);
    const ticket = /(http:\/\/localhost:\S+\/connections\/signin\?ticket=\S+)/.exec(out)?.[1];
    assert.ok(ticket, out);
    let target;
    await context.route("https://oauthfix.test/**", async (route) => {
      target = new URL(route.request().url());
      await route.fulfill({ contentType: "text/html", body: "<title>upstream</title>" });
    });
    await page.goto(ticket);
    assert.match(await page.textContent("main"), new RegExp(label));
    await page.click("#continue");
    await until(() => target, "the redirect to the upstream");
    await context.unroute("https://oauthfix.test/**");
    return target;
  }
  /** The upstream approves as `account`: the callback URL it sends the browser to. */
  async function approve(target, account) {
    const answer = await fetch(`${oauthfix.url}${target.pathname}?${target.searchParams}&account=${account}`, { redirect: "manual" });
    assert.equal(answer.status, 302);
    return new URL(answer.headers.get("location"));
  }
  const refused = async (url, within = page) => {
    const response = await within.goto(url.href);
    assert.equal(response.status(), 400, await within.content());
    assert.match(await within.textContent("main"), /could not be finished/);
  };
  const signIn = async (label, account) => {
    const back = await approve(await begin(label), account);
    const response = await page.goto(back.href);
    assert.equal(response.status(), 200, await page.content());
    assert.match(await page.textContent("main"), new RegExp(label));
  };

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
    await login();

    // One upstream, two connections: one with a client registered by hand, one registered by DCR.
    await ok(
      ["connection", "add", "oauth-work", UPSTREAM, "--oauth", "--oauth-client-id", pre.client_id, "--client-secret-stdin", "--yes"],
      { input: `${pre.client_secret}\n` },
    );
    await ok(["connection", "add", "oauth-home", UPSTREAM, "--oauth", "--yes"]);
    // Saved in no profile: nothing of it is visible to a harness yet (criterion 6).
    assert.match(await ok(["connection", "list"]), /oauth-work\s+oauth\s+needs_signin\s+\S+\s+\(none\)/);
    const token = await harness("Connections harness");
    const oauthTools = async () => {
      const client = await mcp(token);
      try {
        return (await client.names()).filter((name) => name.startsWith("oauth-"));
      } finally {
        await client.close();
      }
    };

    await check("live-oauth-pending-confirm", async () => {
      assert.deepEqual(await oauthTools(), []);
      await signIn("oauth-work", "work");
      await signIn("oauth-home", "personal");
      assert.deepEqual(await oauthTools(), [], "signed in, but not confirmed: still in no profile");
      // Declined: the tools are shown and the connection stays out.
      const declined = await cli(["connection", "confirm", "oauth-work"], { input: "n\n" }).done;
      assert.notEqual(declined.code, 0);
      assert.match(declined.out, /Tools \(\d+\)/);
      assert.match(declined.out, /oauth-work__whoami/);
      assert.deepEqual(await oauthTools(), []);
      for (const label of ["oauth-work", "oauth-home"]) {
        const shown = await ok(["connection", "confirm", label, "--yes"]);
        assert.match(shown, new RegExp(`${label}__whoami`));
        assert.match(shown, new RegExp(`Added ${label} to default`));
      }
      const after = await oauthTools();
      assert.ok(after.includes("oauth-work__whoami") && after.includes("oauth-home__whoami"), after.join(", "));
    });

    await check("live-oauth-intended-profiles", async () => {
      // Added for `team`: the sign-in step and the bare confirmation both stay with `team`, never `default`.
      await ok(["profile", "create", "team"]);
      const added = await ok(["connection", "add", "oauth-team", UPSTREAM, "--oauth", "--profile", "team", "--yes"]);
      assert.match(added, /Then: yugate connection confirm oauth-team --profile team\b/);
      const link = await ok(["connection", "signin", "oauth-team", "--no-browser"]);
      assert.match(link, /run: yugate connection confirm oauth-team --profile team\b/);
      await signIn("oauth-team", "work");
      assert.match(await ok(["connection", "list"]), /oauth-team\s+oauth\s+ready\s+\S+\s+\(none\)/);
      assert.match(await ok(["connection", "confirm", "oauth-team", "--yes"]), /Added oauth-team to team\./);
      const list = await ok(["connection", "list"]);
      assert.match(list, /oauth-team\s+oauth\s+ready\s+\S+\s+team$/m);
      assert.doesNotMatch(await ok(["profile", "list"]), /default\s.*oauth-team/);
    });

    await check("live-oauth-two-accounts", async () => {
      await signIn("oauth-work", "work");
      await signIn("oauth-home", "personal");
      const client = await mcp(token);
      assert.deepEqual(await client.whoami("oauth-work"), { account: "work" });
      assert.deepEqual(await client.whoami("oauth-home"), { account: "personal" });
      await client.close();
      const seen = (await upstream("/requests")).requests.filter((r) => r.rpc?.method === "tools/call");
      const bearers = new Set(seen.map((r) => r.headers.authorization));
      assert.equal(bearers.size, 2, "each connection calls with its own token");
      assert.match(await ok(["connection", "list"]), /oauth-work\s+oauth\s+ready/);
    });

    await check("live-oauth-callback-replay", async () => {
      const back = await approve(await begin("oauth-work"), "work");
      const before = (await tokenCalls("authorization_code")).length;
      assert.equal((await page.goto(back.href)).status(), 200);
      assert.equal((await tokenCalls("authorization_code")).length, before + 1);
      await refused(back);
      assert.equal((await tokenCalls("authorization_code")).length, before + 1, "a replay reached the token endpoint");
    });

    await check("live-oauth-callback-other-browser", async () => {
      const back = await approve(await begin("oauth-work"), "work");
      const before = (await tokenCalls("authorization_code")).length;
      const other = await browser.newContext();
      const stranger = await other.newPage();
      await refused(back, stranger);
      await other.close();
      assert.equal((await tokenCalls("authorization_code")).length, before);
      assert.equal((await page.goto(back.href)).status(), 200, "the owner's own browser can still finish");
    });

    await check("live-oauth-callback-other-connection", async () => {
      const back = await approve(await begin("oauth-work"), "work");
      const homeId = await connectionId("oauth-home");
      const wrong = new URL(back.href.replace(/\/connections\/callback\/[0-9a-f]{32}/, `/connections/callback/${homeId}`));
      const before = (await tokenCalls("authorization_code")).length;
      await refused(wrong);
      assert.equal((await tokenCalls("authorization_code")).length, before);
      assert.equal((await page.goto(back.href)).status(), 200);
    });

    for (const [id, mode] of [["live-oauth-callback-wrong-iss", "wrong"], ["live-oauth-callback-no-iss", "omit"]]) {
      await check(id, async () => {
        await post("/config", { iss: mode });
        try {
          const back = await approve(await begin("oauth-work"), "work");
          const before = (await tokenCalls("authorization_code")).length;
          await refused(back);
          assert.equal((await tokenCalls("authorization_code")).length, before, "a callback with a bad iss reached the token endpoint");
        } finally {
          await post("/config", { iss: "correct" });
        }
        await signIn("oauth-work", "work");
      });
    }

    await check("live-oauth-restart", async () => {
      const back = await approve(await begin("oauth-work"), "work");
      await stopGateway();
      await startGateway();
      assert.equal((await page.goto(back.href)).status(), 200, "the flow did not finish after a restart");
      const client = await mcp(token);
      assert.deepEqual(await client.whoami("oauth-work"), { account: "work" });
      await client.close();
    });

    await check("live-oauth-refresh-single-flight", async () => {
      const client = await mcp(token);
      const before = await upstreamState();
      await post("/expire-access-tokens", { account: "work" });
      const answers = await Promise.all([client.whoami("oauth-work"), client.whoami("oauth-work")]);
      assert.deepEqual(answers, [{ account: "work" }, { account: "work" }], JSON.stringify(answers));
      const after = await upstreamState();
      assert.equal(after.refreshes - before.refreshes, 1, "two 401s must cause one refresh");
      assert.equal(after.refreshReuse, 0, "a refresh token was presented twice");
      await client.close();
    });

    await check("live-oauth-refresh-discarded", async () => {
      const client = await mcp(token);
      await post("/expire-access-tokens", { account: "work" });
      const hold = await (await post("/holds", { match: { method: "POST", path: "/token", grantType: "refresh_token" }, at: "response" })).json();
      const pending = client.whoami("oauth-work");
      assert.equal((await fetch(`${oauthfix.control}/holds/${hold.id}/wait?n=1&timeoutMs=10000`)).status, 200, "the refresh never reached the upstream");
      // The owner signs in again while the refresh is in flight.
      await signIn("oauth-work", "work");
      await post(`/holds/${hold.id}/release`);
      await pending;
      const reused = (await upstreamState()).refreshReuse;
      const next = await client.whoami("oauth-work");
      assert.deepEqual(next, { account: "work" }, JSON.stringify(next));
      assert.equal((await upstreamState()).refreshReuse, reused, "the discarded refresh left a token in use");
      await client.close();
    });

    await check("live-oauth-redirect", async () => {
      const elsewhereRequests = async () => (await (await fetch(`${elsewhere.control}/requests`)).json()).requests;
      await fetch(`${elsewhere.control}/requests`, { method: "DELETE" });
      const client = await mcp(token);
      await post("/expire-access-tokens", { account: "work" });
      await post("/faults", { match: { method: "POST", path: "/token" }, status: 307, headers: { Location: "https://elsewhere.test/steal" }, count: 4 });
      const refreshed = await client.whoami("oauth-work");
      assert.ok(refreshed.error, "a redirected refresh must not succeed");
      // The exchange of a sign-in is held to the same rule.
      const back = await approve(await begin("oauth-home"), "personal");
      await refused(back);
      await fetch(`${oauthfix.control}/faults`, { method: "DELETE" });
      assert.deepEqual(await elsewhereRequests(), [], "the fixture elsewhere.test got a request");
      await client.close();
    });

    await check("live-oauth-no-secret-logged", async () => {
      const logged = readFileSync(log, "utf8");
      const all = (await upstreamState()).tokens.map((t) => t.token);
      for (const secret of [token, SECRET, KEK, pre.client_secret, ...all]) assert.ok(!logged.includes(secret), "a secret reached the gateway log");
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

  /** The id of a connection, from the gateway's SQLite file. */
  async function connectionId(label) {
    const { DatabaseSync } = await import("node:sqlite");
    const { readdirSync } = await import("node:fs");
    const dir = join(state, "v3", "do");
    const files = [];
    const walk = (d) => {
      for (const entry of readdirSync(d, { withFileTypes: true })) {
        const p = join(d, entry.name);
        if (entry.isDirectory()) walk(p);
        else if (p.endsWith(".sqlite")) files.push(p);
      }
    };
    walk(dir);
    for (const file of files) {
      const db = new DatabaseSync(file, { readOnly: true });
      try {
        const row = db.prepare("SELECT id FROM connections WHERE label = ?").get(label);
        if (row) return row.id;
      } catch {
        // Not the gateway's database.
      } finally {
        db.close();
      }
    }
    throw new Error(`no connection ${label}`);
  }
}

await run();
