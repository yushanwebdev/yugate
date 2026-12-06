// Rehearsal of `check-001.sh --deployed` against a local gateway (the real thing needs the owner's Cloudflare account
// and the four real harnesses). The gateway runs under workerd with the fixtures behind it; four harnesses are
// approved for `default` in headless Chromium with a virtual passkey, and each calls a tool. The check then runs
// as a process of its own: the owner's step (opening the printed URL and approving) is done by the browser here.
// What this cannot show: a foreign Host (no way over the internet either), `wrangler secret list` (names given
// instead), `claude mcp list` and `codex mcp list`, workers.dev, and Cloudflare's own latency and cold start.
// Usage: node test/e2e/deployed/run.mjs [file to append passed case ids to] [work dir] [port]
/* global fetch, setTimeout, clearTimeout, URLSearchParams */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { chromium } from "playwright";
import { modernRequest } from "../../../scripts/check-001/deployed-lib.mjs";
import { startFixtures } from "../../fixtures/lib/all.mjs";

const [liveFile, givenWork, givenPort] = process.argv.slice(2);
const work = givenWork || mkdtempSync(join(tmpdir(), "deployed-"));
const port = Number(givenPort || 8787);
const ISSUER = `http://localhost:${port}`;
const state = join(".wrangler", "state", "check-001-deployed");
const log = join(work, "deployed-gateway.log");
const config = join(work, `deployed-config-${process.pid}`, "yugate");
const SECRET = randomBytes(32).toString("base64url");
const KEK = randomBytes(32).toString("base64");
const REDIRECT = "http://127.0.0.1:7777/callback";
const TOKEN_SHAPE = /owner:[A-Za-z0-9_-]{16}:[A-Za-z0-9_-]{32}/;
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

/** A process of its own, with no controlling terminal; `out` fills as it prints. */
function start(file, args, { input = "", env = {} } = {}) {
  const child = spawn(process.execPath, [file, ...args], {
    env: { ...process.env, YUGATE_CONFIG_DIR: config, YUGATE_URL: "", ...env },
    detached: true,
    stdio: ["pipe", "pipe", "pipe"],
  });
  child.stdin.end(input);
  running.add(child);
  const run = { child, out: "", err: "" };
  child.stdout.on("data", (d) => (run.out += d));
  child.stderr.on("data", (d) => (run.err += d));
  const timer = setTimeout(() => child.kill("SIGKILL"), 120_000);
  run.done = new Promise((resolve) =>
    child.on("close", (code) => {
      clearTimeout(timer);
      running.delete(child);
      resolve({ code, out: run.out, err: run.err });
    }),
  );
  return run;
}
const cli = (args, options) => start("cli/yugate.mjs", args, options);
async function ok(args, options) {
  const result = await cli(args, options).done;
  assert.equal(result.code, 0, `yugate ${args.join(" ")}: ${result.err}${result.out}`);
  return result.out;
}
async function until(read, what) {
  for (let i = 0; i < 400; i++) {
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

async function register(name) {
  const response = await fetch(`${ISSUER}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ client_name: name, redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }),
  });
  assert.equal(response.status, 201);
  return (await response.json()).client_id;
}

/** The consent page for `url`, approved for the default profile once the passkey is checked. */
async function approveAt(url, expectRedirect) {
  await page.goto(url);
  if (await page.$("#authorize-signin")) await page.click("#authorize-signin");
  await page.waitForSelector("#consent");
  const answered = page.waitForResponse((r) => new URL(r.url()).pathname === "/authorize/approve");
  await page.click("#approve");
  assert.equal((await answered).status(), 200);
  if (expectRedirect) await page.waitForURL(expectRedirect);
}

async function harness(name) {
  const verifier = randomBytes(48).toString("base64url");
  const seen = callbacks.length;
  const clientId = await register(name);
  await approveAt(
    `${ISSUER}/authorize?${new URLSearchParams({
      response_type: "code", client_id: clientId, redirect_uri: REDIRECT, scope: "mcp", state: "st",
      code_challenge: createHash("sha256").update(verifier).digest("base64url"), code_challenge_method: "S256", resource: `${ISSUER}/mcp`,
    })}`,
  );
  for (let i = 0; callbacks.length === seen && i < 100; i++) await sleep(100);
  const redirect = callbacks[seen];
  assert.ok(redirect, `${name} got no authorization response`);
  const response = await fetch(`${ISSUER}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code", code: redirect.searchParams.get("code"), client_id: clientId, redirect_uri: REDIRECT, code_verifier: verifier,
    }).toString(),
  });
  assert.equal(response.status, 200);
  return (await response.json()).access_token;
}

async function callTool(token, name) {
  const request = modernRequest("tools/call", { name, arguments: {} }, 1);
  const response = await fetch(`${ISSUER}/mcp`, { method: "POST", headers: { ...request.headers, Authorization: `Bearer ${token}` }, body: request.body });
  const body = await response.json();
  assert.ok(body.result && !body.result.isError, JSON.stringify(body));
}

/** The stored admin session made one the gateway does not know: what 15 idle minutes do to it. */
function endAdminSession() {
  const file = join(config, "session.json");
  const stored = JSON.parse(readFileSync(file, "utf8"));
  writeFileSync(file, JSON.stringify({ ...stored, session: randomBytes(32).toString("base64url") }), { mode: 0o600 });
}

/**
 * Runs the check as its own process and does the owner's steps when it prints them: approving in the browser and,
 * with `endSession`, the admin session ending during the idle time and (with `relogin`) the owner signing in again.
 */
async function runCheck(args, env = {}, { endSession = false, relogin = false } = {}) {
  const run = start("scripts/check-001/deployed.mjs", [ISSUER, ...args], {
    env: {
      CHECK_DEPLOYED_LOOPBACK: "1",
      DEPLOYED_IDLE_SECONDS: "3",
      DEPLOYED_RELOGIN_POLL_SECONDS: "1",
      DEPLOYED_GITHUB_TOOL: "github__whoami",
      DEPLOYED_SECOND_HOSTNAME_URL: "http://127.0.0.1:1",
      CHECK_DEPLOYED_SECRET_NAMES: '["YUGATE_KEK_K1"]',
      EGRESS_PROBE_RESULT: join(work, "probe.json"),
      YUGATE_URL: ISSUER,
      ...env,
    },
  });
  const url = await until(() => /(http:\/\/localhost:\d+\/authorize\?\S+)/.exec(run.out)?.[1], "the approval URL");
  await approveAt(url, /^http:\/\/127\.0\.0\.1:\d+\/callback/);
  if (endSession) {
    await until(() => /idle for \d+ s/.test(run.out), "the idle time");
    endAdminSession();
  }
  if (relogin) {
    await until(() => /Owner action: your admin session ended/.test(run.out), "the request to sign in again");
    await login();
  }
  return run.done;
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

const PASSING_PROBE = {
  probe: "yugate-egress-probe", at: "2026-12-06T00:00:00.000Z", colo: "TEST",
  doh: { ok: true, perName: [], results: [] },
  nodeDns: { ok: false, results: [{ name: "example.com", type: "A", ok: false }] },
  fetch: { reached: [], results: [{ kind: "ip-literal", host: "127.0.0.1", ok: false, error: "refused", ms: 1 }] },
};
const WAIVE = ["--waive", "deployed-foreign-host", "--waive", "deployed-mcp-list"];

async function run() {
  rmSync(state, { recursive: true, force: true });
  rmSync(config, { recursive: true, force: true });
  writeFileSync(join(work, "probe.json"), JSON.stringify(PASSING_PROBE));
  fixtures = await startFixtures({ recordDir: join(work, "deployed-records") });
  const key = fixtures.canaries.keyfixKey;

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
      options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
    });
    await page.goto(`${ISSUER}/setup`);
    await page.fill("#secret", SECRET);
    await Promise.all([page.waitForURL(`${ISSUER}/login`), page.click("#register")]);
    await login();

    // The GitHub stand-in: an API-key upstream labelled `github`, the only connection of `default`.
    await ok(["connection", "add", "github", "https://keyfix.test/mcp", "--api-key-stdin", "--profile", "default", "--yes"], { input: `${key}\n` });
    for (const name of ["Claude Code", "Codex CLI", "Claude Desktop", "Antigravity"]) await callTool(await harness(name), "github__whoami");

    await check("live-deployed-rehearsal-pass", async () => {
      const result = await runCheck(["--cold-start", ...WAIVE], {}, { endSession: true, relogin: true });
      assert.equal(result.code, 0, result.out + result.err);
      for (const id of [
        "deployed-url", "deployed-401-challenge", "deployed-metadata", "deployed-origin-403", "deployed-second-hostname",
        "deployed-setup-410", "deployed-setup-secret-deleted", "deployed-egress-probe", "deployed-owner-approval", "deployed-github-call",
        "deployed-latency-warm", "deployed-cold-start", "deployed-harness-grants", "deployed-harness-tool-calls", "deployed-check-grant-revoked",
      ]) assert.match(result.out, new RegExp(`^  ok ${id}`, "m"), `${id} did not pass:\n${result.out}`);
      assert.match(result.out, /WAIVED deployed-foreign-host/);
      assert.match(result.out, /WAIVED deployed-mcp-list/);
      assert.match(result.out, /passed with 2 waived case/);
      assert.match(result.out, /added over 200 warm calls \(wall minus upstream minus edge baseline\): p50 \S+ ms, p95 \S+ ms, max \S+ ms; edge baseline median/);
      assert.match(result.out, /Server-Timing total minus upstream, informational/);
      assert.match(result.out, /first call after 3 s, on a new connection: -?\d+ ms over the warm baseline \(wall \d+ ms - upstream \d+ ms - baseline \d+ ms; baseline is the median of 5 new-connection warm calls/);
      // The harness cases come before the idle time (no admin request wakes the object during it), the revoke after.
      const at = (text) => result.out.indexOf(text);
      assert.ok(at("ok deployed-harness-tool-calls") < at("idle for 3 s"), "the harness cases must run before the idle time");
      assert.ok(at("idle for 3 s") < at("ok deployed-cold-start") && at("ok deployed-cold-start") < at("Owner action: your admin session ended"));
      assert.ok(at("Owner action: your admin session ended") < at("ok deployed-check-grant-revoked"));
      assert.match(result.out, /node cli\/yugate\.mjs login --url http:\/\/localhost:\d+/);
      // No token, code or authorization header is ever printed.
      assert.ok(!TOKEN_SHAPE.test(result.out + result.err), "the output holds a token");
      assert.ok(!/code_verifier|refresh_token|Bearer owner/.test(result.out + result.err));
    });

    await check("live-deployed-rehearsal-own-grant", async () => {
      const grants = JSON.parse(await ok(["grant", "list", "--json"]));
      const own = grants.filter((g) => g.clientName.startsWith("yugate check-001"));
      assert.equal(own.length, 1);
      assert.equal(own[0].status, "revoked", "the check left its own grant active");
      assert.equal(own[0].profile.name, "default");
      assert.equal(grants.filter((g) => g.status === "active").length, 4, "the four harness grants must be untouched");
    });

    await check("live-deployed-rehearsal-refuses", async () => {
      // Nothing waived: foreign Host, the cold start (no flag) and the CLI lists are NOT CHECKED, so the run fails.
      // A harness that is not there and a setup secret that is still set fail it as well.
      const result = await runCheck([], {
        DEPLOYED_HARNESS_NAMES: '{"antigravity":"^nothing like this$"}',
        CHECK_DEPLOYED_SECRET_NAMES: '["YUGATE_KEK_K1","YUGATE_SETUP_SECRET"]',
      });
      assert.equal(result.code, 1, result.out);
      assert.match(result.out, /NOT CHECKED deployed-foreign-host: a foreign Host cannot be sent over the internet/);
      assert.match(result.out, /NOT CHECKED deployed-cold-start: opt-in/);
      assert.match(result.out, /FAIL deployed-harness-grants: .*Antigravity: no active grant/);
      assert.match(result.out, /FAIL deployed-setup-secret-deleted: YUGATE_SETUP_SECRET is still set/);
      assert.match(result.out, /NOT CHECKED deployed-harness-tool-calls/);
      assert.match(result.out, /criterion 12 is not met/);
      assert.ok(!/passed with|every case passed/.test(result.out));
      // Its own grant is revoked even so.
      const grants = JSON.parse(await ok(["grant", "list", "--json"]));
      assert.equal(grants.filter((g) => g.clientName.startsWith("yugate check-001") && g.status === "revoked").length, 2);
    });

    await check("live-deployed-rehearsal-relogin-timeout", async () => {
      // The admin session ends during the idle time and nobody signs in again: the check fails loudly, names its
      // grant and the revoke command, and the grant is still active (the check cannot revoke without the owner).
      const result = await runCheck(["--cold-start", ...WAIVE], { DEPLOYED_RELOGIN_SECONDS: "3" }, { endSession: true });
      assert.equal(result.code, 1, result.out);
      assert.match(result.out, /ok deployed-cold-start/);
      assert.match(result.out, /Owner action: your admin session ended/);
      const id = /FAIL deployed-check-grant-revoked: no admin sign-in within 3 s, so grant (\S{16}) \("yugate check-001 \(revoke me\)"\) is STILL ACTIVE\. Revoke it now: .*node cli\/yugate\.mjs grant revoke \1/.exec(result.out)?.[1];
      assert.ok(id, `the failure does not name the grant and the revoke command:\n${result.out}`);
      assert.match(result.out, /THE CHECK'S GRANT \S+ IS STILL ACTIVE/);
      await login();
      const left = JSON.parse(await ok(["grant", "list", "--json"])).find((g) => g.id === id);
      assert.equal(left?.status, "active", "the grant should be left active for the owner to revoke");
      await ok(["grant", "revoke", id]);
      assert.equal(JSON.parse(await ok(["grant", "list", "--json"])).find((g) => g.id === id)?.status, "revoked");
    });

    await check("live-deployed-rehearsal-bad-input", async () => {
      const refuse = async (args, env) => (await start("scripts/check-001/deployed.mjs", args, { env }).done).code;
      assert.equal(await refuse(["http://gate.example.com"], {}), 2, "http must be refused");
      assert.equal(await refuse([ISSUER], {}), 2, "a loopback URL is not a deployed gateway without the rehearsal switch");
      assert.equal(await refuse([ISSUER, "--nope"], { CHECK_DEPLOYED_LOOPBACK: "1" }), 2);
      assert.equal(await refuse([], {}), 2);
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
