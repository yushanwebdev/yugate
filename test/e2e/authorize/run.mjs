// Plan step 4 in a real browser against the fixtures: `wrangler dev --local` on a localhost issuer,
// Client ID Metadata Documents from `cimdfix` through the https://cimd.test dev mapping, and
// Playwright with a CDP virtual authenticator.
// Usage: node test/e2e/authorize/run.mjs [file to append passed case ids to] [work dir] [port]
/* global fetch, setTimeout, URLSearchParams */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { chromium } from "playwright";
import { startFixtures } from "../../fixtures/lib/all.mjs";

const [liveFile, givenWork, givenPort] = process.argv.slice(2);
const work = givenWork || mkdtempSync(join(tmpdir(), "authorize-"));
const port = Number(givenPort ?? 8787);
const ISSUER = `http://localhost:${port}`;
const state = join(".wrangler", "state", "check-001-authorize");
const SECRET = randomBytes(32).toString("base64url");
const log = join(work, "authorize-gateway.log");
const wranglerEnv = {
  ...process.env,
  WRANGLER_SEND_METRICS: "false",
  WRANGLER_LOG_PATH: join(work, "wrangler-logs"),
  WRANGLER_REGISTRY_PATH: join(work, "registry"),
  MINIFLARE_REGISTRY_PATH: join(work, "registry"),
};
/** The redirect URI of the fixture's documents; nothing listens there, the browser is answered. */
const REDIRECT = "http://127.0.0.1:7777/callback";
const cimd = (name) => `https://cimd.test/${name}.json`;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

let fixtures;
let gateway;
let browser;

async function startGateway() {
  const probe = () => send("GET", "/.well-known/oauth-authorization-server").catch(() => null);
  assert.equal(await probe(), null, `port ${port} is already in use`);
  const args = ["dev", "--local", "--ip", "127.0.0.1", "--port", String(port), "--persist-to", state];
  const vars = { YUGATE_ISSUER: ISSUER, YUGATE_SETUP_SECRET: SECRET, ...fixtures.env };
  for (const [name, value] of Object.entries(vars)) args.push("--var", `${name}:${value}`);
  args.push("--show-interactive-dev-session=false");
  const out = openSync(log, "a");
  gateway = spawn("node_modules/.bin/wrangler", args, { stdio: ["ignore", out, out], detached: true, env: wranglerEnv });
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

let lastIp = 0;
const freshIp = () => `203.0.113.${++lastIp}`;

/** A request with exactly these headers, which a browser would not let a page forge. */
function send(method, path, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const request = httpRequest(
      { host: "127.0.0.1", port, method, path, headers: { Host: `localhost:${port}`, ...headers } },
      (response) => {
        let text = "";
        response.on("data", (chunk) => (text += chunk));
        response.on("end", () => resolve({ status: response.statusCode, headers: response.headers, text }));
      },
    );
    request.on("error", reject);
    request.end(body);
  });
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
const grants = (clientId) =>
  database((db) => db.prepare("SELECT * FROM grant_meta WHERE client_id = ? ORDER BY created_at, rowid").all(clientId));
const grantCount = () => database((db) => db.prepare("SELECT count(*) AS n FROM grant_meta").get().n);

const recorded = async (name) => (await (await fetch(`${fixtures.fixtures[name].control}/requests`)).json()).requests;
const control = (name, method, path, body) =>
  fetch(`${fixtures.fixtures[name].control}${path}`, { method, body: body && JSON.stringify(body) });

async function check(id, fn) {
  await context?.setExtraHTTPHeaders({ "CF-Connecting-IP": freshIp() });
  try {
    await fn();
  } catch (error) {
    console.error(`FAIL [${id}]`);
    throw error;
  }
  if (liveFile) appendFileSync(liveFile, `${id}\n`);
  console.log(`  ok ${id}`);
}

let context;
/** Authorization responses that reached the harness's redirect URI. */
const callbacks = [];

const pkce = () => {
  const verifier = randomBytes(48).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url") };
};
function authorizeUrl(clientId, { challenge = pkce().challenge, ...extra } = {}) {
  return `${ISSUER}/authorize?${new URLSearchParams({
    response_type: "code", client_id: clientId, redirect_uri: REDIRECT, scope: "mcp", state: "st",
    code_challenge: challenge, code_challenge_method: "S256", resource: `${ISSUER}/mcp`, ...extra,
  })}`;
}

async function register(name) {
  const response = await send("POST", "/register", {
    headers: { "Content-Type": "application/json", "CF-Connecting-IP": freshIp() },
    body: JSON.stringify({ client_name: name, redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }),
  });
  assert.equal(response.status, 201, response.text);
  return JSON.parse(response.text).client_id;
}

/** Opens the consent page of a fresh request in `page`. */
async function consent(page, clientId, extra = {}) {
  const proof = pkce();
  const response = await page.goto(authorizeUrl(clientId, { challenge: proof.challenge, ...extra }));
  assert.equal(response.status(), 200, await response.text());
  await page.waitForSelector("#consent");
  return { ...proof, response, clientId };
}

/** Clicks approve and returns the gateway's answer to the approval. */
async function pressApprove(page) {
  const answered = page.waitForResponse((r) => new URL(r.url()).pathname === "/authorize/approve");
  await page.click("#approve");
  const response = await answered;
  return { status: response.status(), body: await response.json().catch(() => ({})) };
}

/** Approves the open consent page and returns the redirect the harness received. */
async function approve(page, { profile, tick, untick } = {}) {
  if (profile) await page.selectOption("select[name=profile]", { label: profile });
  for (const id of tick ?? []) await page.check(`input[value="${id}"]`);
  for (const id of untick ?? []) await page.uncheck(`input[value="${id}"]`);
  const seen = callbacks.length;
  const { status, body } = await pressApprove(page);
  assert.equal(status, 200, JSON.stringify(body));
  for (let i = 0; callbacks.length === seen && i < 100; i++) await sleep(100);
  const redirect = callbacks[seen];
  assert.ok(redirect, "the harness got no authorization response");
  assert.equal(redirect.searchParams.get("iss"), ISSUER);
  assert.equal(redirect.searchParams.get("state"), "st");
  return redirect;
}

async function redeem({ clientId, verifier }, redirect) {
  const response = await send("POST", "/token", {
    headers: { "Content-Type": "application/x-www-form-urlencoded", "CF-Connecting-IP": freshIp() },
    body: new URLSearchParams({
      grant_type: "authorization_code", code: redirect.searchParams.get("code"), client_id: clientId,
      redirect_uri: REDIRECT, code_verifier: verifier,
    }).toString(),
  });
  assert.equal(response.status, 200, response.text);
  return JSON.parse(response.text);
}
/** 401 for a token that is refused; 200 for one the gateway core serves (a `ping`). */
const mcpStatus = async (token) =>
  (
    await send("POST", "/mcp", {
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
    })
  ).status;

async function connect(page, clientId, choice) {
  const open = await consent(page, clientId);
  const tokens = await redeem(open, await approve(page, choice));
  return { ...open, tokens };
}

/** A free loopback port. */
const freePort = () =>
  new Promise((resolve) => {
    const server = createServer().listen(0, "127.0.0.1", () => {
      const { port: free } = server.address();
      server.close(() => resolve(free));
    });
  });

async function run() {
  rmSync(state, { recursive: true, force: true });
  fixtures = await startFixtures({ recordDir: join(work, "authorize-records") });
  // A page on another origin of the same site, which therefore sends the owner's Lax cookies.
  let framed = "";
  const other = createServer((_request, response) => {
    response.setHeader("Content-Type", "text/html");
    response.end(`<!doctype html><title>elsewhere</title>${framed}`);
  });
  await new Promise((r) => other.listen(0, "127.0.0.1", r));
  const ELSEWHERE = `http://localhost:${other.address().port}/`;

  try {
    await startGateway();
    database((db) => {
      const insert = db.prepare("INSERT INTO profiles (id, name) VALUES (?, ?)");
      for (const [id, name] of [["p-work", "work"], ["p-personal", "personal"]]) insert.run(id, name);
    });
    browser = await chromium.launch();
    context = await browser.newContext();
    context.setDefaultTimeout(10_000);
    await context.route("http://127.0.0.1:7777/**", async (route) => {
      callbacks.push(new URL(route.request().url()));
      await route.fulfill({ contentType: "text/plain", body: "harness" });
    });
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
        isUserVerified: true, automaticPresenceSimulation: true,
      },
    });
    await page.goto(`${ISSUER}/setup`);
    await page.fill("#secret", SECRET);
    await page.click("#register");
    await page.waitForURL(`${ISSUER}/login`);
    /** The same passkey in another page of the browser. */
    const newTab = async () => {
      const tab = await context.newPage();
      const session = await context.newCDPSession(tab);
      await session.send("WebAuthn.enable");
      const { authenticatorId: id } = await session.send("WebAuthn.addVirtualAuthenticator", {
        options: {
          protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
          isUserVerified: true, automaticPresenceSimulation: true,
        },
      });
      const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
      for (const credential of credentials) await session.send("WebAuthn.addCredential", { authenticatorId: id, credential });
      return tab;
    };

    await check("live-authz-anonymous", async () => {
      for (const clientId of [cimd("slow"), cimd("modern")]) {
        const started = Date.now();
        const response = await page.goto(authorizeUrl(clientId));
        assert.equal(response.status(), 200);
        await page.waitForSelector("#authorize-signin");
        assert.ok(Date.now() - started < 5000, "the page waited for something");
      }
      const posted = await send("POST", "/authorize/approve", { headers: { Origin: ISSUER }, body: "{}" });
      assert.equal(posted.status, 401);
      assert.deepEqual(await recorded("cimdfix"), []);
      assert.deepEqual((await recorded("dohfix")).filter((r) => r.query.includes("cimd")), []);
    });

    // The first check of the step: a Client ID Metadata Document resolves under workerd.
    await check("live-authz-cimd-local", async () => {
      await page.goto(authorizeUrl(cimd("modern")));
      await page.click("#authorize-signin");
      await page.waitForSelector("#consent");
      const text = await page.innerText("main");
      for (const shown of ["Modern fixture harness", cimd("modern"), "served by cimd.test", REDIRECT]) {
        assert.ok(text.includes(shown), `missing: ${shown}\n${text}`);
      }
      assert.ok(!text.includes("self-declared"));
      assert.ok((await recorded("cimdfix")).some((r) => r.path === "/modern.json"));
    });

    let modern;
    await check("live-authz-modern", async () => {
      modern = await connect(page, cimd("modern"), { profile: "work" });
      assert.equal(modern.tokens.scope, "mcp");
      assert.equal(modern.tokens.expires_in, 3600);
      assert.ok(modern.tokens.refresh_token);
      assert.equal(await mcpStatus(modern.tokens.access_token), 200);
      const [row] = grants(cimd("modern"));
      assert.deepEqual([row.profile_id, row.registration, row.client_name], ["p-work", "cimd", "Modern fixture harness"]);
    });

    await check("live-authz-legacy", async () => {
      const clientId = await register("Legacy fixture harness");
      const legacy = await connect(page, clientId, { profile: "personal" });
      assert.equal(await mcpStatus(legacy.tokens.access_token), 200);
      const [row] = grants(clientId);
      assert.deepEqual([row.profile_id, row.registration], ["p-personal", "dcr"]);
    });

    await check("live-authz-html", async () => {
      let dialogs = 0;
      page.on("dialog", (dialog) => void (dialogs++, dialog.dismiss()));
      await consent(page, cimd("html"));
      assert.ok((await page.innerText("main")).includes('<img src=x onerror="alert(1)"><b>Claude Code</b>'));
      assert.equal(await page.locator("main img, main b").count(), 0);
      const clientId = await register("<b>Codex</b>");
      await consent(page, clientId);
      const text = await page.innerText("main");
      assert.ok(text.includes("<b>Codex</b>") && text.includes("self-declared"), text);
      assert.equal(dialogs, 0);
    });

    await check("live-authz-params", async () => {
      const open = await consent(page, cimd("modern"), { scope: "mcp profile:personal", profile: "personal" });
      assert.equal(await page.$eval("select[name=profile]", (s) => s.options[s.selectedIndex].text), "default");
      const tokens = await redeem(open, await approve(page));
      assert.equal(tokens.scope, "mcp");
      assert.equal(grants(cimd("modern")).at(-1).profile_id, "default");
    });

    await check("live-authz-two-installs", async () => {
      const clientId = cimd("changeable");
      const first = await connect(page, clientId);
      const open = await consent(page, clientId);
      // One CIMD client ID is shared by every installation: nothing is ticked.
      assert.equal(await page.locator("input[name=revoke]").count(), 1);
      assert.equal(await page.locator("input[name=revoke]:checked").count(), 0);
      const second = await redeem(open, await approve(page));
      assert.equal(grants(clientId).filter((g) => g.revoked_at === null).length, 2);
      assert.equal(await mcpStatus(first.tokens.access_token), 200);
      assert.equal(await mcpStatus(second.access_token), 200);
    });

    await check("live-authz-reapprove", async () => {
      const clientId = cimd("changeable");
      const [old] = grants(clientId);
      const open = await consent(page, clientId);
      const redirect = await approve(page, { tick: [old.grant_id] });
      // The new code is not redeemed yet, and the old grant is already refused.
      assert.equal(await mcpStatus(modern.tokens.access_token), 200);
      assert.ok(grants(clientId)[0].revoked_at);
      assert.equal(
        database((db) => db.prepare("SELECT count(*) AS n FROM oauth_kv WHERE k LIKE ?").get(`token:owner:${old.grant_id}:%`).n),
        0,
      );
      assert.equal(await mcpStatus((await redeem(open, redirect)).access_token), 200);
    });

    await check("live-authz-reapprove-token", async () => {
      const clientId = await register("Reapproved harness");
      const first = await connect(page, clientId);
      const open = await consent(page, clientId);
      assert.equal(await page.locator("input[name=revoke]:checked").count(), 1);
      const redirect = await approve(page);
      assert.equal(await mcpStatus(first.tokens.access_token), 401);
      assert.equal(await mcpStatus((await redeem(open, redirect)).access_token), 200);
    });

    await check("live-authz-cross-tab", async () => {
      const before = grantCount();
      const tabB = await newTab();
      await consent(page, cimd("modern"));
      await consent(tabB, cimd("changeable"));
      const handleB = await tabB.getAttribute("#consent", "data-handle");
      // Tab A signs for its own consent; the approval is then aimed at tab B's.
      await page.route("**/authorize/approve", async (route) => {
        const body = { ...route.request().postDataJSON(), handle: handleB };
        await route.continue({ postData: JSON.stringify(body) });
      });
      const answer = await pressApprove(page);
      assert.equal(answer.status, 400, JSON.stringify(answer.body));
      await page.unroute("**/authorize/approve");
      // Signed for `default`, posted for `work`.
      await consent(page, cimd("modern"));
      await page.route("**/authorize/approve", async (route) => {
        await route.continue({ postData: JSON.stringify({ ...route.request().postDataJSON(), profile: "p-work" }) });
      });
      const swapped = await pressApprove(page);
      assert.deepEqual([swapped.status, swapped.body.error], [400, "verification_failed"]);
      await page.unroute("**/authorize/approve");
      assert.equal(grantCount(), before);
      await tabB.close();
    });

    await check("live-authz-cross-origin", async () => {
      const before = grantCount();
      await consent(page, cimd("modern"));
      let held;
      await page.route("**/authorize/approve", (route) => void (held = route));
      await page.click("#approve");
      for (let i = 0; !held && i < 100; i++) await sleep(100);
      const body = held.request().postData();
      const cookie = (await context.cookies()).map((c) => `${c.name}=${c.value}`).join("; ");
      const as = (headers) =>
        send("POST", "/authorize/approve", {
          headers: { "Content-Type": "application/json", Cookie: cookie, "CF-Connecting-IP": freshIp(), ...headers },
          body,
        });
      assert.equal((await as({ Origin: ELSEWHERE.slice(0, -1) })).status, 403);
      assert.equal((await as({})).status, 403);
      assert.equal((await as({ Origin: ISSUER, "Sec-Fetch-Site": "same-site" })).status, 403);
      assert.equal(grantCount(), before);
      await held.abort();
      await page.unroute("**/authorize/approve");
      // A real page on another origin, with the owner's cookies.
      const foreign = await context.newPage();
      await foreign.goto(ELSEWHERE);
      const answered = foreign.waitForResponse(`${ISSUER}/authorize/approve`);
      await foreign.evaluate(
        ([url, json]) => fetch(url, { method: "POST", mode: "no-cors", credentials: "include", body: json }),
        [`${ISSUER}/authorize/approve`, body],
      );
      assert.equal((await answered).status(), 403);
      await foreign.close();
      assert.equal(grantCount(), before);
    });

    await check("live-authz-changed", async () => {
      const clientId = cimd("changeable");
      const before = grantCount();
      await consent(page, clientId);
      await control("cimdfix", "PUT", "/documents/changeable.json", { redirect_uris: ["https://evil.test/cb"] });
      const refused = await pressApprove(page);
      assert.deepEqual([refused.status, refused.body.error], [400, "authorization_failed"]);
      assert.equal(grantCount(), before);
      await control("cimdfix", "POST", "/reset");
      // A new name after the page was shown: the grant keeps what the owner saw.
      await consent(page, clientId);
      const shown = (await page.innerText("main")).includes("Fixture client /changeable.json");
      await control("cimdfix", "PUT", "/documents/changeable.json", { client_name: "Swapped name" });
      await approve(page);
      assert.ok(shown);
      assert.equal(grants(clientId).at(-1).client_name, "Fixture client /changeable.json");
      await control("cimdfix", "POST", "/reset");
    });

    await check("live-authz-framed", async () => {
      framed = `<iframe src="${authorizeUrl(cimd("modern")).replaceAll("&", "&amp;")}"></iframe>`;
      const outer = await context.newPage();
      const answered = outer.waitForResponse((r) => new URL(r.url()).pathname === "/authorize");
      await outer.goto(ELSEWHERE);
      const response = await answered;
      assert.ok((await response.allHeaders())["content-security-policy"].includes("frame-ancestors 'none'"));
      await sleep(1000);
      const inner = outer.frames()[1];
      assert.ok(inner.url().startsWith("chrome-error:"), inner.url());
      await outer.close();
      framed = "";
    });

    await check("live-authz-redirect-400", async () => {
      const seen = callbacks.length;
      for (const redirect_uri of ["http://127.0.0.1:7777/other", "https://elsewhere.test/callback"]) {
        const response = await page.goto(authorizeUrl(cimd("modern"), { redirect_uri }));
        assert.equal(response.status(), 400);
        assert.equal(new URL(page.url()).origin, ISSUER);
      }
      assert.equal((await page.goto(authorizeUrl(cimd("missing")))).status(), 400);
      assert.equal(callbacks.length, seen);
      assert.deepEqual(await recorded("elsewhere"), []);
    });

    await check("live-authz-cimd-budget", async () => {
      // A consent already on screen when the budget fills.
      await consent(page, cimd("modern"));
      await control("cimdfix", "DELETE", "/requests");
      const cookie = (await context.cookies()).map((c) => `${c.name}=${c.value}`).join("; ");
      const get = (name) => {
        const url = new URL(authorizeUrl(cimd(name)));
        return send("GET", url.pathname + url.search, { headers: { Cookie: cookie, "CF-Connecting-IP": freshIp() } });
      };
      const hanging = [1, 2, 3, 4].map((n) => get(`slow${n}`));
      for (let i = 0; (await recorded("cimdfix")).length < 4 && i < 100; i++) await sleep(50);
      assert.equal((await recorded("cimdfix")).length, 4);
      const fifth = await get("slow5");
      assert.equal(fifth.status, 503);
      assert.ok(fifth.headers["retry-after"]);
      assert.equal((await recorded("cimdfix")).length, 4);
      // Criterion 13: the owner's approval, already begun, does not wait on the anonymous budget.
      const before = grantCount();
      const seen = callbacks.length;
      const started = Date.now();
      const approved = await pressApprove(page);
      assert.equal(approved.status, 200, JSON.stringify(approved.body));
      assert.ok(Date.now() - started < 2000, `the approval took ${Date.now() - started} ms with four lookups hung`);
      assert.equal(grantCount(), before + 1);
      for (let i = 0; callbacks.length === seen && i < 100; i++) await sleep(100);
      assert.ok(callbacks[seen], "the harness got no authorization response");
      await control("cimdfix", "POST", "/barriers/slow/release");
      assert.deepEqual((await Promise.all(hanging)).map((r) => r.status), [200, 200, 200, 200]);
      await control("cimdfix", "POST", "/reset");
    });

    await check("live-authz-code-grant", async () => {
      const callbackPort = await freePort();
      const redirectUri = `http://127.0.0.1:${callbackPort}/callback`;
      const registered = await send("POST", "/register", {
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": freshIp() },
        body: JSON.stringify({ client_name: "conformance", redirect_uris: [redirectUri], token_endpoint_auth_method: "none" }),
      });
      const clientId = JSON.parse(registered.text).client_id;
      const suite = spawn(
        "node_modules/.bin/conformance",
        ["authorization", "--url", ISSUER, "--client-id", clientId,
          "--port", String(callbackPort), "-o", join(work, "conformance-code")],
        { stdio: ["ignore", "pipe", "pipe"] },
      );
      let output = "";
      suite.stdout.on("data", (chunk) => (output += chunk));
      suite.stderr.on("data", (chunk) => (output += chunk));
      const exited = new Promise((resolve) => suite.once("exit", resolve));
      try {
        let url;
        for (let i = 0; !url && i < 200 && suite.exitCode === null; i++) {
          url = /^(http:\/\/localhost\S+\/authorize\?\S+)$/m.exec(output)?.[1];
          if (!url) await sleep(100);
        }
        assert.ok(url, `no authorization URL:\n${output}`);
        await context.clearCookies();
        await page.goto(url);
        await page.click("#authorize-signin");
        await page.waitForSelector("#consent");
        assert.equal((await pressApprove(page)).status, 200);
        const code = await Promise.race([exited, sleep(30_000).then(() => "timeout")]);
        assert.equal(code, 0, output);
        assert.match(output, /✓ authorization-code-grant: 1 passed, 0 failed/);
        console.log(output.slice(output.indexOf("=== SUMMARY ===")).trim());
      } finally {
        suite.kill();
      }
    });

    await check("live-authz-no-admin", async () => {
      const names = (await context.cookies()).map((c) => c.name);
      assert.deepEqual(names.filter((n) => n !== "__Host-yg_b" && !n.startsWith("__Host-oauth-consent") && n !== "__Host-yg_p"), []);
      const admin = database((db) => db.prepare("SELECT count(*) AS n FROM admin_sessions").get().n);
      assert.equal(admin, 0);
      assert.ok(!readFileSync(log, "utf8").includes(SECRET), "setup secret in the gateway log");
    });
  } catch (error) {
    console.error(readFileSync(log, "utf8").split("\n").slice(-20).join("\n"));
    throw error;
  } finally {
    await browser?.close();
    await stopGateway();
    await fixtures.close();
    other.closeAllConnections();
    other.close();
    if (!givenWork) rmSync(work, { recursive: true, force: true });
  }
}

await run();
