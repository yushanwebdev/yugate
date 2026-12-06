// Plan step 5 end to end: the real `yugate` command line against `wrangler dev --local` and the
// fixtures, signing in through headless Chromium with a CDP virtual authenticator.
// Usage: node test/e2e/cli/run.mjs [file to append passed case ids to] [work dir] [port]
/* global Buffer, fetch, setTimeout, clearTimeout, URLSearchParams */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  appendFileSync, chmodSync, existsSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync, statSync,
} from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { chromium } from "playwright";
import { startFixtures } from "../../fixtures/lib/all.mjs";

const [liveFile, givenWork, givenPort] = process.argv.slice(2);
const work = givenWork || mkdtempSync(join(tmpdir(), "cli-"));
const port = Number(givenPort || 8787);
const ISSUER = `http://localhost:${port}`;
const state = join(".wrangler", "state", "check-001-cli");
const log = join(work, "cli-gateway.log");
const config = join(work, `cli-config-${process.pid}`, "yugate");
const sessionFile = join(config, "session.json");
const SECRET = randomBytes(32).toString("base64url");
const KEK = randomBytes(32).toString("base64");

let fixtures;
let gateway;
let browser;
const running = new Set();

async function startGateway({ kek = KEK } = {}) {
  const probe = () => fetch(`${ISSUER}/.well-known/oauth-authorization-server`).then((r) => r.status, () => null);
  assert.equal(await probe(), null, `port ${port} is already in use`);
  const vars = { YUGATE_ISSUER: ISSUER, YUGATE_SETUP_SECRET: SECRET, ...fixtures.env, ...(kek && { YUGATE_KEK_K1: kek }) };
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

/** The object's own SQLite file, read and aged from outside the gateway. */
function database(fn) {
  const dir = join(state, "v3", "do");
  for (const name of readdirSync(dir, { recursive: true })) {
    if (!name.endsWith(".sqlite")) continue;
    const db = new DatabaseSync(join(dir, name));
    try {
      db.exec("PRAGMA busy_timeout = 5000");
      if (db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'connections'").get()) return fn(db);
    } finally {
      db.close();
    }
  }
  throw new Error("no gateway database found");
}
const count = (table) => database((db) => db.prepare(`SELECT count(*) AS n FROM ${table}`).get().n);

/** The command line as a process of its own, with no controlling terminal. */
function cli(args, { input = "" } = {}) {
  const child = spawn(process.execPath, ["cli/yugate.mjs", ...args], {
    env: { ...process.env, YUGATE_CONFIG_DIR: config, YUGATE_URL: "" },
    detached: true,
    stdio: ["pipe", "pipe", "pipe"],
  });
  running.add(child);
  const run = { child, out: "", err: "" };
  child.stdout.on("data", (d) => (run.out += d));
  child.stderr.on("data", (d) => (run.err += d));
  child.stdin.end(input);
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
async function refused(args, expected, options) {
  const result = await cli(args, options).done;
  assert.equal(result.code, 1, `yugate ${args.join(" ")} should fail: ${result.out}`);
  assert.match(result.err, expected);
  return result;
}

/** The command line at a real (pseudo-)terminal. */
function terminal(command, steps, env = {}) {
  return new Promise((resolve) => {
    const child = spawn("python3", ["-I", "test/e2e/cli/terminal.py", command, JSON.stringify(steps)], {
      env: { ...process.env, ...env, YUGATE_CONFIG_DIR: config, YUGATE_URL: "" },
      stdio: ["ignore", "pipe", "inherit"],
    });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.on("close", (code) => resolve({ code, out }));
  });
}

async function until(read, what) {
  for (let i = 0; i < 200; i++) {
    const value = read();
    if (value) return value;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`timed out waiting for ${what}`);
}
const listening = (to) =>
  new Promise((resolve) => {
    const socket = connect(to, "127.0.0.1", () => {
      socket.destroy();
      resolve(true);
    });
    socket.on("error", () => resolve(false));
  });

let page;
/** Every code the browser was sent back to the command line with. */
const codes = [];
async function startBrowser() {
  browser = await chromium.launch();
  const context = await browser.newContext();
  context.setDefaultTimeout(10_000);
  page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, automaticPresenceSimulation: true,
    },
  });
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.hostname === "127.0.0.1" && url.pathname === "/callback") codes.push(url.searchParams.get("code"));
  });
}

/** Starts `yugate login`, and returns the run and the sign-in URL it asks the owner to open. */
async function startLogin() {
  const run = cli(["login", "--url", ISSUER, "--no-browser"]);
  const url = new URL(await until(() => /(http:\/\/localhost:\S+\/cli\/login\?\S+)/.exec(run.out)?.[1], "the URL"));
  return { run, url };
}
async function approve(url) {
  await page.goto(url.href);
  await page.click("#cli");
  await page.waitForURL(/^http:\/\/127\.0\.0\.1:\d+\/callback/);
}
async function login() {
  const { run, url } = await startLogin();
  await approve(url);
  const result = await run.done;
  assert.equal(result.code, 0, result.err);
}
const session = () => JSON.parse(readFileSync(sessionFile, "utf8")).session;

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

const add = (label, extra = []) => ["connection", "add", label, "https://keyfix.test/mcp", "--api-key-stdin", ...extra];

async function run() {
  rmSync(state, { recursive: true, force: true });
  rmSync(config, { recursive: true, force: true });
  fixtures = await startFixtures();
  const { keyfix, elsewhere } = fixtures.fixtures;
  const key = fixtures.canaries.keyfixKey;
  const control = (fixture, method, path, body) =>
    fetch(fixture.control + path, { method, body: body && JSON.stringify(body) });
  const requests = async (fixture) => (await (await control(fixture, "GET", "/requests")).json()).requests;

  try {
    await startGateway();
    await startBrowser();
    await page.goto(`${ISSUER}/setup`);
    await page.fill("#secret", SECRET);
    await Promise.all([page.waitForURL(`${ISSUER}/login`), page.click("#register")]);

    await check("live-cli-signed-out", async () => {
      await refused(["profile", "list"], /yugate login/);
      await refused(["login"], /--url/);
      await refused(["login", "--url", "http://gate.example.com", "--no-browser"], /https/);
    });

    await check("live-cli-login", async () => {
      const { run: command, url } = await startLogin();
      const to = Number(url.searchParams.get("port"));
      assert.ok(to >= 1024 && to <= 65535);
      assert.equal(url.searchParams.get("code_challenge_method"), "S256");
      // Bound before the browser is asked for.
      assert.ok(await listening(to), "the callback listener is not up");
      assert.equal((await fetch(`http://127.0.0.1:${to}/callback?code=x&state=wrong`)).status, 400);
      assert.equal((await fetch(`http://127.0.0.1:${to}/other`)).status, 404);
      assert.equal(command.child.exitCode, null);
      const opened = await page.goto(url.href);
      assert.equal(opened.headers()["referrer-policy"], "no-referrer");
      assert.equal(opened.headers()["cache-control"], "no-store");
      assert.match(await page.textContent("main"), new RegExp(`127\\.0\\.0\\.1:${to}`));
      const landed = page.waitForResponse((r) => r.url().startsWith(`http://127.0.0.1:${to}/callback`));
      await page.click("#cli");
      const callback = await landed;
      assert.equal(callback.status(), 200);
      assert.equal(callback.headers()["cache-control"], "no-store");
      assert.equal(callback.headers()["referrer-policy"], "no-referrer");
      assert.equal(callback.request().headers().referer, undefined);
      const result = await command.done;
      assert.equal(result.code, 0, result.err);
      assert.ok(!result.out.includes(session()), "the session was printed");
      assert.ok(!(await listening(to)), "the listener is still up");
    });

    await check("live-cli-login-bound", async () => {
      // An assertion made for the page the owner saw cannot be redirected to another listener.
      const params = {
        port: "51234", code_challenge: "c".repeat(43), code_challenge_method: "S256", state: "s".repeat(43),
      };
      for (const change of [{ port: "51235" }, { code_challenge: "d".repeat(43) }, { state: "t".repeat(43) }]) {
        await page.goto(`${ISSUER}/cli/login?${new URLSearchParams(params)}`);
        await page.route("**/cli/login/verify", (route) =>
          route.continue({ postData: JSON.stringify({ ...route.request().postDataJSON(), ...change }) }),
        );
        const answered = page.waitForResponse("**/cli/login/verify");
        await page.click("#cli");
        const answer = await answered;
        assert.deepEqual([answer.status(), await answer.json()], [400, { error: "challenge_expired" }]);
        await page.unroute("**/cli/login/verify");
      }
      // A signed-in browser still needs a passkey for this: there is no way past without one.
      const status = await page.evaluate(
        async (body) =>
          (await fetch("/cli/login/verify", {
            method: "POST", headers: { "Content-Type": "application/json" }, body,
          })).status,
        JSON.stringify(params),
      );
      assert.equal(status, 400);
      assert.equal(count("cli_logins WHERE port = 51234 OR port = 51235"), 0);
    });

    await check("live-cli-session-file", async () => {
      assert.equal(statSync(sessionFile).mode & 0o777, 0o600);
      assert.equal(statSync(config).mode & 0o777, 0o700);
      for (const [path, wide, back] of [[sessionFile, 0o640, 0o600], [config, 0o750, 0o700]]) {
        chmodSync(path, wide);
        await refused(["profile", "list"], /permissions/);
        await refused(["login", "--url", ISSUER, "--no-browser"], /permissions/);
        chmodSync(path, back);
      }
      await ok(["profile", "list"]);
    });

    await check("live-cli-admin-session-only", async () => {
      const bearer = (token) => ({ Authorization: `Bearer ${token}` });
      const mcp = await fetch(`${ISSUER}/mcp`, { method: "POST", headers: bearer(session()), body: "{}" });
      assert.equal(mcp.status, 401);
      const harness = `owner:${"g".repeat(16)}:${"s".repeat(32)}`;
      assert.equal((await fetch(`${ISSUER}/admin/profiles`, { headers: bearer(harness) })).status, 401);
    });

    await check("live-cli-bad-port", async () => {
      for (const bad of ["80@evil.test", "0", "65536", "abc"]) {
        const url = new URL(`${ISSUER}/cli/login`);
        url.search = new URLSearchParams({
          port: bad, code_challenge: "c".repeat(43), code_challenge_method: "S256", state: "s".repeat(43),
        }).toString();
        assert.equal((await fetch(url)).status, 400, bad);
      }
    });

    await check("live-cli-profiles", async () => {
      await ok(["profile", "create", "work"]);
      await ok(["profile", "create", "personal"]);
      await refused(["profile", "create", "work"], /already exists/);
      assert.match(await ok(["profile", "list"]), /default[\s\S]*personal[\s\S]*work/);
    });

    await check("live-cli-connection-declined", async () => {
      await control(keyfix, "POST", "/config", { echoInDescription: true });
      for (const answer of ["n\n", "", "\n"]) {
        const result = await refused(add("keyfix"), /Nothing was saved/, { input: `${key}\n${answer}` });
        assert.match(result.out, /whoami[\s\S]*slow/);
        assert.match(result.out, /\[redacted\]/);
        for (const form of [key, Buffer.from(key).toString("base64"), encodeURIComponent(key)]) {
          assert.ok(!(result.out + result.err).includes(form), "the key was printed");
        }
        // Upstream text cannot move the cursor or reorder what the owner reads.
        // eslint-disable-next-line no-control-regex
        assert.doesNotMatch(result.out, /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/);
      }
      await control(keyfix, "POST", "/config", { echoInDescription: false });
      assert.equal(count("connections"), 0);
      assert.equal(count("credentials"), 0);
      const sent = (await requests(keyfix)).filter((r) => r.rpc?.method === "tools/list");
      assert.ok(sent.length >= 3);
      assert.ok(sent.every((r) => r.headers.authorization === `Bearer ${key}`));
    });

    await check("live-cli-connection-add", async () => {
      const out = await ok(add("keyfix", ["--profile", "work", "--profile", "personal"]), { input: `${key}\ny\n` });
      assert.match(out, /work[\s\S]*personal/);
      assert.ok(!out.includes(key));
      const list = await ok(["connection", "list"]);
      assert.match(list, /keyfix\s+api_key\s+ready\s+https:\/\/keyfix\.test\/mcp\s+personal, work/);
      // A second connection to the same server: it joins `default`, and shows who else is there.
      await ok(add("keyfix-two", ["--yes"]), { input: `${key}\n` });
      const third = await ok(add("keyfix-three", ["--yes"]), { input: `${key}\n` });
      assert.match(third, /default[^\n]*keyfix-two/);
      assert.match(await ok(["profile", "list"]), /default\s+keyfix-three, keyfix-two/);
      await ok(["profile", "remove", "personal", "keyfix"]);
      assert.match(await ok(["profile", "list"]), /personal\s+\(none\)/);
      await ok(["profile", "add", "personal", "keyfix"]);
      assert.match(await ok(["profile", "list"]), /personal\s+keyfix/);
    });

    await check("live-cli-terminal", async () => {
      const command = "node cli/yugate.mjs connection add typed https://keyfix.test/mcp --api-key-stdin";
      // The key is typed and not echoed; a no saves nothing.
      const typed = await terminal(command, [["API key: ", `${key}\r`], ["[y/N] ", "n\r"]]);
      assert.equal(typed.code, 1, typed.out);
      assert.match(typed.out, /whoami[\s\S]*Nothing was saved/);
      assert.ok(!typed.out.includes(key), "the typed key was echoed");
      // The key is piped, so the answer is asked of the terminal itself.
      const piped = await terminal(`printf '%s\\n' "$KEY" | ${command}`, [["[y/N] ", "y\r"]], { KEY: key });
      assert.equal(piped.code, 0, piped.out);
      assert.match(piped.out, /Added typed to default/);
      assert.ok(!piped.out.includes(key));
      await ok(["profile", "remove", "default", "typed"]);
    });

    await check("live-cli-connection-refused", async () => {
      await refused(add("Key_Fix", ["--yes"]), /label/i, { input: `${key}\n` });
      await refused(add("keyfix", ["--yes"]), /already/, { input: `${key}\n` });
      await refused(["connection", "add", "plain", "https://keyfix.test/mcp", "--yes"], /--api-key-stdin/);
      await refused(add("both", ["--no-auth"]), /not both|only one/i, { input: `${key}\n` });
      await refused(["connection", "add", "nokey", "https://keyfix.test/mcp", "--no-auth", "--yes"], /upstream/i);
      await refused(add("wrongkey", ["--yes"]), /upstream/i, { input: "not-the-key\n" });
      await refused(add("lost", ["--yes", "--profile", "nowhere"]), /profile/i, { input: `${key}\n` });
      // A redirect in answer to a request that carries the key is not followed.
      await control(elsewhere, "DELETE", "/requests");
      await control(keyfix, "POST", "/faults", {
        match: { method: "POST" }, status: 307, headers: { Location: "https://elsewhere.test/mcp" },
      });
      await refused(add("moved", ["--yes"]), /redirect/i, { input: `${key}\n` });
      await control(keyfix, "DELETE", "/faults");
      assert.deepEqual(await requests(elsewhere), []);
      assert.equal(count("connections"), 4);
    });

    await check("live-cli-no-auth", async () => {
      const out = await ok(["connection", "add", "conf", "https://conf.test/mcp", "--no-auth", "--yes"]);
      assert.match(out, /test_simple_text/);
      assert.match(await ok(["connection", "list"]), /conf\s+none\s+ready/);
    });

    await check("live-cli-api-key-header", async () => {
      // An upstream that wants the bare key in `X-Api-Key`: the preview and the calls must send it there.
      await control(keyfix, "POST", "/config", { authHeader: "x-api-key" });
      await refused(add("nohdr", ["--yes"]), /./, { input: `${key}\n` });
      const out = await ok(add("hdr", ["--api-key-header", "X-Api-Key", "--yes"]), { input: `${key}\n` });
      assert.match(out, /whoami/);
      assert.ok(!out.includes(key));
      assert.match(await ok(["connection", "list"]), /hdr\s+api_key\s+ready/);
      const seen = (await requests(keyfix)).filter((r) => r.headers["x-api-key"] === key);
      assert.ok(seen.length > 0, "the key never arrived in X-Api-Key");
      assert.ok(seen.every((r) => !r.headers.authorization), "the key also went as Authorization");
      await refused(add("badhdr", ["--api-key-header", "Host", "--yes"]), /plain header name/, { input: `${key}\n` });
      await refused(add("badhdr", ["--api-key-header", "Content-Type", "--yes"]), /plain header name/, { input: `${key}\n` });
      await refused(["connection", "add", "badhdr", "https://keyfix.test/mcp", "--no-auth", "--api-key-header", "X-Api-Key", "--yes"], /--api-key-stdin/);
      await control(keyfix, "POST", "/config", { authHeader: "authorization" });
    });

    await check("live-cli-step-up", async () => {
      database((db) => db.exec("UPDATE admin_sessions SET auth_at = auth_at - 601000"));
      await refused(["profile", "create", "later"], /last 10 minutes[\s\S]*yugate login/);
      await refused(["profile", "remove", "work", "keyfix"], /last 10 minutes/);
      await refused(add("later", ["--yes"]), /last 10 minutes/, { input: `${key}\n` });
      await ok(["profile", "list"]);
      await login();
      await ok(["profile", "create", "later"]);
    });

    await check("live-cli-code-reuse", async () => {
      await login();
      await ok(["profile", "list"]);
      const replay = await fetch(`${ISSUER}/cli/token`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: codes.at(-1), code_verifier: "v".repeat(43) }),
      });
      assert.equal(replay.status, 400);
      await refused(["profile", "list"], /yugate login/);
    });

    await check("live-cli-no-plaintext", async () => {
      await login();
      const stored = readdirSync(state, { recursive: true })
        .map((name) => join(state, name))
        .filter((path) => statSync(path).isFile())
        .map((path) => readFileSync(path));
      assert.ok(stored.some((bytes) => bytes.includes("keyfix-two")), "the stored data was not found");
      const forms = (secret) => [
        secret,
        Buffer.from(secret).toString("base64"),
        Buffer.from(secret).toString("base64url"),
        encodeURIComponent(secret),
        JSON.stringify(secret).slice(1, -1),
      ];
      assert.ok(codes.length >= 3, "no codes were captured");
      const secrets = [key, KEK, SECRET, session(), ...codes];
      const logged = readFileSync(log);
      for (const [n, secret] of secrets.entries()) {
        for (const form of forms(secret)) {
          assert.ok(!stored.some((bytes) => bytes.includes(form)), `secret ${n} in the stored data`);
        }
      }
      // Wrangler's own banner may name a binding, never its value.
      for (const [n, secret] of secrets.entries()) assert.ok(!logged.includes(secret), `secret ${n} in the log`);
      for (const record of await requests(elsewhere)) assert.ok(!JSON.stringify(record).includes(key));
    });

    await check("live-cli-kek-missing", async () => {
      await stopGateway();
      await startGateway({ kek: null });
      await login();
      const list = await ok(["connection", "list"]);
      assert.match(list, /keyfix\s+api_key\s+key k1 not configured/);
      assert.match(list, /conf\s+none\s+ready/);
      await refused(add("nokek", ["--yes"]), /k1/, { input: `${key}\n` });
    });
    assert.ok(existsSync(sessionFile));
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
