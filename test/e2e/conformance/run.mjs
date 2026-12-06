// Signal step 1 (docs/work/001): the official conformance suite against the gateway, both revisions.
// The reference server is connection `conf`, alone in profile `conf`; the suite reaches it through
// the test adapter, which adds the bearer token and maps the tool names.
// Usage: node test/e2e/conformance/run.mjs [file to append passed case ids to] [work dir] [port]
/* global fetch, setTimeout, clearTimeout, URLSearchParams */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, readdirSync, writeFileSync, existsSync, mkdtempSync, openSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
async function connect(clientId, profile) {
  const { verifier, challenge } = pkce();
  await page.goto(
    `${ISSUER}/authorize?${new URLSearchParams({
      response_type: "code", client_id: clientId, redirect_uri: REDIRECT, scope: "mcp", state: "st",
      code_challenge: challenge, code_challenge_method: "S256", resource: `${ISSUER}/mcp`,
    })}`,
  );
  if (await page.$("#authorize-signin")) await page.click("#authorize-signin");
  await page.waitForSelector("#consent");
  if (profile) await page.selectOption("select[name=profile]", { label: profile });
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

import { startAdapter } from "../../../scripts/conformance/adapter.mjs";

const REVISIONS = ["2026-07-28", "2025-11-25"];
const OUT = join(work, "conformance-out");

/** The suite as a process of its own; its output and exit code. */
function suite(args) {
  return new Promise((resolve) => {
    const child = spawn("node_modules/.bin/conformance", args, { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, CI: "1" } });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    child.stderr.on("data", (d) => (out += d));
    const timer = setTimeout(() => child.kill("SIGKILL"), 280_000);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, out });
    });
  });
}

const lines = (file, section) => {
  const text = readFileSync(file, "utf8");
  const from = text.search(new RegExp(`^${section}:`, "m")) + section.length + 1;
  const body = text.slice(from).split(/^\w[\w-]*:/m)[0];
  return [...body.matchAll(/^ {2}- (?:id: )?(\S+)\s*$/gm)].map((m) => m[1]);
};

/** Every scenario of the frozen set ran and has results; every skipped check is allowed, with its reason. */
function verify(revision, dir) {
  const required = lines(`node_modules/@modelcontextprotocol/conformance/requirements/${revision}.yaml`, "server").map((n) => n.split(" ")[0]);
  const ran = new Map();
  for (const name of readdirSync(dir)) {
    const scenario = /^server-(.*)-\d{4}-\d\d-\d\dT/.exec(name)?.[1];
    if (!scenario) continue;
    const checks = JSON.parse(readFileSync(join(dir, name, "checks.json"), "utf8"));
    ran.set(scenario, [...(ran.get(scenario) ?? []), ...checks.map((c) => ({ ...c, scenario }))]);
  }
  const missing = required.filter((n) => !(ran.get(n)?.length > 0));
  assert.deepEqual(missing, [], `scenarios of ${revision} with no results`);
  const allowed = new Set(lines("scripts/conformance/allowed-skips.yaml", "skips"));
  const skipped = [...ran.values()].flat().filter((c) => c.status === "SKIPPED").map((c) => `${c.scenario}:${c.id}`);
  assert.deepEqual(skipped.filter((id) => !allowed.has(id)), [], `skipped checks of ${revision} not in allowed-skips.yaml`);
  console.log(`    ${revision}: ${required.length} scenarios with results, ${skipped.length} skipped checks, all allowed`);
}

async function run() {
  rmSync(state, { recursive: true, force: true });
  rmSync(config, { recursive: true, force: true });
  rmSync(OUT, { recursive: true, force: true });
  fixtures = await startFixtures({ recordDir: join(work, "conformance-records") });
  let adapter;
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
    await ok(["profile", "create", "conf"]);
    await ok(["connection", "add", "conf", "https://conf.test/mcp", "--no-auth", "--profile", "conf", "--yes"]);
    await ok(["profile", "remove", "default", "conf"]).catch(() => {});
    const grant = await connect(await register("Conformance suite"), "conf");
    adapter = await startAdapter({ gateway: ISSUER, token: grant.access_token });
    for (const revision of REVISIONS) {
      await check(`live-conformance-${revision}`, async () => {
        const dir = join(OUT, revision);
        const result = await suite([
          "server", "--url", `${adapter.url}/mcp`, "--requirements", revision,
          "--expected-failures", "scripts/conformance/baseline.yaml", "-o", dir,
        ]);
        writeFileSync(join(work, `suite-${revision}.txt`), result.out);
        console.log(result.out.split("\n").slice(-12).join("\n").replace(/^/gm, "    "));
        assert.equal(result.code, 0, `the suite exited ${result.code}`);
        verify(revision, dir);
      });
    }
  } catch (error) {
    console.error(existsSync(log) ? readFileSync(log, "utf8").split("\n").slice(-20).join("\n") : "");
    throw error;
  } finally {
    for (const child of running) child.kill("SIGKILL");
    await adapter?.close();
    await browser?.close();
    await stopGateway();
    await fixtures.close();
    rmSync(config, { recursive: true, force: true });
    if (!givenWork) rmSync(work, { recursive: true, force: true });
  }
}

await run();
