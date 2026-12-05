// Plan step 3 in a real browser: Playwright with CDP virtual authenticators against
// `wrangler dev --local`. The issuer is on localhost: WebAuthn takes no IP address as an RP ID.
// Usage: node test/e2e/passkeys/run.mjs [file to append passed case ids to] [work dir] [port]
/* global process, console, URL, Buffer, window, document, navigator, fetch, PublicKeyCredential, setTimeout */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { appendFileSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { createServer, request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { chromium } from "playwright";

const [liveFile, givenWork, givenPort] = process.argv.slice(2);
const work = givenWork ?? mkdtempSync(join(tmpdir(), "passkeys-"));
const port = Number(givenPort ?? 8787);
const ISSUER = `http://localhost:${port}`;
const state = join(".wrangler", "state", "check-001-passkeys");
const SECRET = randomBytes(32).toString("base64url");
const log = join(work, "passkeys-gateway.log");

let gateway;
async function startGateway(secret) {
  const probe = () => send("GET", "/.well-known/oauth-authorization-server").catch(() => null);
  assert.equal(await probe(), null, `port ${port} is already in use`);
  const args = ["dev", "--local", "--ip", "127.0.0.1", "--port", String(port), "--persist-to", state];
  args.push("--var", `YUGATE_ISSUER:${ISSUER}`, "--show-interactive-dev-session=false");
  if (secret) args.push("--var", `YUGATE_SETUP_SECRET:${secret}`);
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
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("wrangler dev did not answer within 30 s");
}
async function stopGateway() {
  if (!gateway) return;
  const exited = new Promise((r) => gateway.once("exit", r));
  if (gateway.exitCode === null) {
    process.kill(-gateway.pid, "SIGTERM");
    await exited;
  }
  gateway = undefined;
}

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
const post = (path, body, headers = {}) =>
  send("POST", path, {
    headers: { Origin: ISSUER, "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });

/** The object's own SQLite file, read and aged from outside the gateway. */
function database(fn) {
  const dir = join(state, "v3", "do");
  for (const name of readdirSync(dir, { recursive: true })) {
    if (!name.endsWith(".sqlite")) continue;
    const db = new DatabaseSync(join(dir, name));
    try {
      db.exec("PRAGMA busy_timeout = 5000");
      if (db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'passkeys'").get()) return fn(db);
    } finally {
      db.close();
    }
  }
  throw new Error("no gateway database found");
}
const passkeyCount = () => database((db) => db.prepare("SELECT count(*) AS n FROM passkeys").get().n);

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

let browser;
let lastIp = 0;
/** A browser of its own, with its own client IP and virtual authenticator. */
async function device({ verifiesUser = true } = {}) {
  const ip = `203.0.113.${++lastIp}`;
  const context = await browser.newContext({ extraHTTPHeaders: { "CF-Connecting-IP": ip } });
  context.setDefaultTimeout(10_000);
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  let authenticatorId;
  const addAuthenticator = async () => {
    if (authenticatorId) await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId });
    ({ authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: verifiesUser,
        isUserVerified: verifiesUser,
        automaticPresenceSimulation: true,
      },
    }));
  };
  await addAuthenticator();
  /** Moves the passkeys to an authenticator that cannot verify who is holding it. */
  const loseUserVerification = async () => {
    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    verifiesUser = false;
    await addAuthenticator();
    for (const credential of credentials) await cdp.send("WebAuthn.addCredential", { authenticatorId, credential });
    return credentials.map((c) => Buffer.from(c.credentialId, "base64").toString("base64url"));
  };
  const regainUserVerification = async () => {
    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    verifiesUser = true;
    await addAuthenticator();
    for (const credential of credentials) await cdp.send("WebAuthn.addCredential", { authenticatorId, credential });
  };
  return { context, page, addAuthenticator, loseUserVerification, regainUserVerification };
}

/** Clicks `button` and returns the gateway's answer to the POST at `path`. */
async function ceremony(page, button, path) {
  const answered = page.waitForResponse((r) => new URL(r.url()).pathname === path);
  await page.click(button);
  const response = await answered;
  return { status: response.status(), body: await response.json().catch(() => ({})), request: response.request() };
}
const cookies = async (context) => (await context.cookies()).map((c) => `${c.name}=${c.value}`).join("; ");

async function setupPage(d) {
  await d.page.goto(`${ISSUER}/setup`);
  await d.page.fill("#secret", SECRET);
}
/** Asks for user verification no more, as a tampered page or a weak client would. */
const discourageVerification = (page, path, allowCredentials) =>
  page.route(`**${path}`, async (route) => {
    const response = await route.fetch();
    const options = await response.json();
    if (options.authenticatorSelection) options.authenticatorSelection.userVerification = "discouraged";
    else Object.assign(options, { userVerification: "discouraged", allowCredentials });
    await route.fulfill({ response, json: options });
  });

/** Runs the WebAuthn ceremony on another origin of the same RP ID, with the gateway's options. */
async function signElsewhere(page, optionsPath, kind, optionsBody, elsewhere) {
  const options = await page.evaluate(
    async ([path, body]) =>
      (await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body })).json(),
    [optionsPath, JSON.stringify(optionsBody)],
  );
  const back = page.url();
  await page.goto(elsewhere);
  const credential = await page.evaluate(
    async ([json, method]) => {
      const result =
        method === "create"
          ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(json) })
          : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(json) });
      return result.toJSON();
    },
    [options, kind],
  );
  await page.goto(back);
  return credential;
}
const postFromPage = (page, path, body) =>
  page.evaluate(
    async ([url, json]) => {
      const response = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: json });
      return { status: response.status, body: await response.json() };
    },
    [path, JSON.stringify(body)],
  );

const failed = { status: 400, error: "verification_failed" };
const outcome = ({ status, body }) => ({ status, error: body.error });

async function run() {
  rmSync(state, { recursive: true, force: true });
  const other = createServer((_request, response) => {
    response.setHeader("Content-Type", "text/html");
    response.end("<!doctype html><title>elsewhere</title>");
  });
  await new Promise((r) => other.listen(0, "127.0.0.1", r));
  const ELSEWHERE = `http://localhost:${other.address().port}/`;

  try {
    await startGateway(undefined);
    await check("live-passkey-setup-503", async () => {
      assert.equal((await send("GET", "/setup")).status, 503);
      assert.equal((await post("/setup/options", { secret: "" })).status, 503);
    });
    await stopGateway();

    await startGateway(SECRET);
    browser = await chromium.launch();

    await check("live-passkey-setup-limit", async () => {
      const from = (ip, secret) => post("/setup/options", { secret }, { "CF-Connecting-IP": ip });
      for (let i = 0; i < 5; i++) assert.equal((await from("198.51.100.1", "wrong")).status, 403);
      const limited = await from("198.51.100.1", SECRET);
      assert.equal(limited.status, 429);
      assert.ok(Number(limited.headers["retry-after"]) > 0);
      assert.equal((await from("198.51.100.2", "wrong")).status, 403);
      assert.equal((await from("198.51.100.2", SECRET)).status, 200);
    });

    await check("live-passkey-setup-refused", async () => {
      const weak = await device({ verifiesUser: false });
      await discourageVerification(weak.page, "/setup/options");
      await setupPage(weak);
      assert.deepEqual(outcome(await ceremony(weak.page, "#register", "/setup/verify")), failed);

      const foreign = await device();
      await setupPage(foreign);
      const credential = await signElsewhere(foreign.page, "/setup/options", "create", { secret: SECRET }, ELSEWHERE);
      assert.deepEqual(outcome(await postFromPage(foreign.page, "/setup/verify", credential)), failed);
      assert.equal(passkeyCount(), 0);
    });

    let owner;
    await check("live-passkey-setup-race", async () => {
      const racers = [await device(), await device()];
      const held = [];
      for (const racer of racers) {
        await racer.page.route("**/setup/verify", (route) => void held.push(route));
        await setupPage(racer);
        await racer.page.click("#register");
      }
      for (let i = 0; held.length < 2 && i < 100; i++) await new Promise((r) => setTimeout(r, 100));
      assert.equal(held.length, 2, "both browsers reached completion");
      const answers = racers.map((r) => r.page.waitForResponse("**/setup/verify"));
      await Promise.all(held.map((route) => route.continue()));
      const statuses = (await Promise.all(answers)).map((r) => r.status());
      assert.deepEqual([...statuses].sort(), [200, 410]);
      assert.equal(passkeyCount(), 1);
      owner = racers[statuses.indexOf(200)];
      await owner.page.unroute("**/setup/verify");
    });

    await check("live-passkey-setup-once", async () => {
      assert.equal((await send("GET", "/setup")).status, 410);
      assert.equal((await post("/setup/options", { secret: SECRET })).status, 410);
      assert.equal((await post("/setup/verify", {})).status, 410);
      await stopGateway();
      await startGateway(SECRET);
      assert.equal((await send("GET", "/setup")).status, 410);
    });

    const { page, context } = owner;
    let signIn;
    await check("live-passkey-signin", async () => {
      await page.goto(`${ISSUER}/login`);
      signIn = await ceremony(page, "#signin", "/login/verify");
      assert.equal(signIn.status, 200);
      await page.waitForURL(`${ISSUER}/passkeys`);
      const session = (await context.cookies()).find((c) => c.name === "__Host-yg_b");
      assert.deepEqual(
        [session.secure, session.httpOnly, session.sameSite, session.path],
        [true, true, "Lax", "/"],
      );
      assert.equal(await page.evaluate(() => document.cookie), "");
      assert.equal(await page.evaluate(() => typeof window.SimpleWebAuthnBrowser), "object");
    });

    await check("live-passkey-session-pages-only", async () => {
      const cookie = await cookies(context);
      const mcp = await post("/mcp", {}, { Cookie: cookie });
      assert.equal(mcp.status, 401);
      const token = /__Host-yg_b=([^;]+)/.exec(cookie)[1];
      assert.equal((await post("/mcp", {}, { Authorization: `Bearer ${token}` })).status, 401);
    });

    await check("live-passkey-replay", async () => {
      const fresh = await device();
      await fresh.page.goto(`${ISSUER}/login`);
      // The signed request from the sign-in above, with the pre-auth cookie it was bound to.
      const replay = await send("POST", "/login/verify", {
        headers: await signIn.request.allHeaders().then((h) => ({
          Origin: ISSUER,
          "Content-Type": "application/json",
          Cookie: h.cookie,
        })),
        body: signIn.request.postData(),
      });
      assert.deepEqual([replay.status, JSON.parse(replay.text).error], [400, "challenge_expired"]);
      assert.equal(replay.headers["set-cookie"]?.some((c) => c.startsWith("__Host-yg_b=")) ?? false, false);
    });

    await check("live-passkey-bogus-signature", async () => {
      await page.goto(`${ISSUER}/login`);
      await page.route("**/login/verify", async (route) => {
        const body = route.request().postDataJSON();
        const signature = Buffer.from(body.response.signature, "base64url");
        signature[signature.length - 1] ^= 1;
        body.response.signature = signature.toString("base64url");
        await route.continue({ postData: JSON.stringify(body) });
      });
      assert.deepEqual(outcome(await ceremony(page, "#signin", "/login/verify")), failed);
      await page.unroute("**/login/verify");
    });

    await check("live-passkey-uv-off", async () => {
      await page.goto(`${ISSUER}/login`);
      const known = (await owner.loseUserVerification()).map((id) => ({ type: "public-key", id }));
      // Naming the credential too: Chrome asks for verification to find a discoverable one.
      await discourageVerification(page, "/login/options", known);
      assert.deepEqual(outcome(await ceremony(page, "#signin", "/login/verify")), failed);
      await page.unroute("**/login/options");
      await owner.regainUserVerification();
    });

    await check("live-passkey-wrong-origin", async () => {
      await page.goto(`${ISSUER}/login`);
      const credential = await signElsewhere(page, "/login/options", "get", {}, ELSEWHERE);
      assert.deepEqual(outcome(await postFromPage(page, "/login/verify", credential)), failed);
    });

    await check("live-passkey-cross-origin", async () => {
      // A page on another origin posting to the gateway.
      await page.goto(ELSEWHERE);
      const answered = page.waitForResponse(`${ISSUER}/login/options`);
      await page.evaluate((url) => fetch(url, { method: "POST", mode: "no-cors", body: "{}" }), `${ISSUER}/login/options`);
      assert.equal((await answered).status(), 403);

      // A good assertion is refused from another origin, and accepted from the gateway's own.
      await page.goto(`${ISSUER}/login`);
      let held;
      await page.route("**/login/verify", (route) => void (held = route));
      await page.click("#signin");
      for (let i = 0; !held && i < 100; i++) await new Promise((r) => setTimeout(r, 100));
      const body = held.request().postData();
      const cookie = await cookies(context);
      const as = (headers) =>
        send("POST", "/login/verify", {
          headers: { "Content-Type": "application/json", Cookie: cookie, ...headers },
          body,
        });
      assert.equal((await as({ Origin: ELSEWHERE.slice(0, -1) })).status, 403);
      assert.equal((await as({})).status, 403);
      assert.equal((await as({ Origin: ISSUER, "Sec-Fetch-Site": "same-site" })).status, 403);
      assert.equal((await as({ Origin: ISSUER, "Sec-Fetch-Site": "same-origin" })).status, 200);
      await held.abort();
      await page.unroute("**/login/verify");
    });

    await check("live-passkey-add", async () => {
      await page.goto(`${ISSUER}/login`);
      assert.equal((await ceremony(page, "#signin", "/login/verify")).status, 200);
      await page.waitForURL(`${ISSUER}/passkeys`);
      await owner.addAuthenticator(); // a second device
      assert.equal((await ceremony(page, "#add", "/passkeys/verify")).status, 200);
      assert.equal(passkeyCount(), 2);
      await context.clearCookies();
      await page.goto(`${ISSUER}/login`);
      assert.equal((await ceremony(page, "#signin", "/login/verify")).status, 200);
      await page.waitForURL(`${ISSUER}/passkeys`);
    });

    await check("live-passkey-add-refused", async () => {
      await owner.addAuthenticator(); // a third device
      await page.goto(`${ISSUER}/passkeys`);
      // The sign-in is now more than 5 minutes old; the session itself is still live.
      database((db) => db.exec("UPDATE browser_sessions SET auth_at = auth_at - 301000"));
      assert.deepEqual(outcome(await ceremony(page, "#add", "/passkeys/options")), {
        status: 403,
        error: "recent_sign_in_required",
      });
      await context.clearCookies();
      assert.deepEqual(outcome(await ceremony(page, "#add", "/passkeys/options")), {
        status: 401,
        error: "sign_in_required",
      });
      await page.goto(`${ISSUER}/passkeys`);
      assert.equal(page.url(), `${ISSUER}/login`);
      assert.equal(passkeyCount(), 2);
    });

    await check("live-passkey-no-secret-logged", async () => {
      assert.ok(!readFileSync(log, "utf8").includes(SECRET), "setup secret in the gateway log");
    });
  } catch (error) {
    console.error(readFileSync(log, "utf8").split("\n").slice(-20).join("\n"));
    throw error;
  } finally {
    await browser?.close();
    await stopGateway();
    other.close();
    if (!givenWork) rmSync(work, { recursive: true, force: true });
  }
}

await run();
