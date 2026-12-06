// Plan step 9 end to end: reconnect elicitation behind the real stack. Two OAuth connections (`oauthfix-work`
// in profile `work`, `oauthfix-home` in profile `personal`) are
// signed in with the real `yugate` command
// line; three harnesses (2026-07-28 declaring URL elicitation in `_meta`, 2025-11-25 declaring it at
// `initialize`, 2025-06-18) are approved in headless Chromium; then the upstream revokes every token and each
// harness's next call is answered per era. The link is opened in the browser, the passkey is checked on the
// ticket page, the owner signs in again at the upstream (answered from here, as in the connections stage:
// Playwright does not intercept redirects) and the harness's retry returns the account.
// Usage: node test/e2e/reconnect/run.mjs [file to append passed case ids to] [work dir] [port]
/* global fetch, setTimeout, clearTimeout, URLSearchParams */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { appendFileSync, existsSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright";
import { startFixtures } from "../../fixtures/lib/all.mjs";

const [liveFile, givenWork, givenPort] = process.argv.slice(2);
const work = givenWork || mkdtempSync(join(tmpdir(), "reconnect-"));
const port = Number(givenPort || 8787);
const ISSUER = `http://localhost:${port}`;
const state = join(".wrangler", "state", "check-001-reconnect");
const log = join(work, "reconnect-gateway.log");
const config = join(work, `reconnect-config-${process.pid}`, "yugate");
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

/** A harness approved in the browser for `profile`: its access token for `/mcp`. */
async function harness(name, profile) {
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
  return tokens.body.access_token;
}

let rpcId = 0;
/** One JSON-RPC request, written out by hand so each era's wire is exactly what the test says. */
async function rpc(token, method, params, headers = {}) {
  const id = ++rpcId;
  const response = await fetch(`${ISSUER}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", Authorization: `Bearer ${token}`, ...headers },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const text = await response.text();
  const frames = [...text.matchAll(/^data: (.*)$/gm)].map((m) => JSON.parse(m[1]));
  const all = frames.length ? frames : text.trim().startsWith("{") ? [JSON.parse(text)] : [];
  const final = all.find((f) => f.id === id);
  return { status: response.status, text, result: final?.result, error: final?.error };
}

/** A client of one era for a grant. */
function client(token, era, { url = false } = {}) {
  const declared = url ? { elicitation: { url: {} } } : {};
  if (era === MODERN) {
    const call = (method, params, extra = {}) =>
      rpc(token, method, {
        ...params,
        _meta: { [META.version]: MODERN, [META.info]: { name: "harness", version: "1.0.0" }, [META.caps]: declared },
        ...extra,
      }, { "MCP-Protocol-Version": MODERN, "Mcp-Method": method, ...(params?.name ? { "Mcp-Name": params.name } : {}) });
    return {
      list: () => call("tools/list", {}),
      call: (name, args = {}, extra) => call("tools/call", { name, arguments: args }, extra),
    };
  }
  const headers = { "MCP-Protocol-Version": era };
  return {
    init: () => rpc(token, "initialize", { protocolVersion: era, capabilities: declared, clientInfo: { name: "harness", version: "1.0.0" } }, headers),
    list: () => rpc(token, "tools/list", {}, headers),
    call: (name, args = {}) => rpc(token, "tools/call", { name, arguments: args }, headers),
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
const sqliteBytes = () => {
  const out = [];
  const walk = (d) => {
    for (const entry of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, entry.name);
      if (entry.isDirectory()) walk(p);
      else if (/\.sqlite(-wal|-shm)?$/.test(p)) out.push(readFileSync(p));
    }
  };
  walk(join(state, "v3", "do"));
  return out;
};

async function run() {
  rmSync(state, { recursive: true, force: true });
  rmSync(config, { recursive: true, force: true });
  fixtures = await startFixtures({ recordDir: join(work, "reconnect-records") });
  const oauthfix = fixtures.fixtures.oauthfix;
  const pre = fixtures.canaries.preRegisteredClient;
  const post = (path, body) => fetch(`${oauthfix.control}${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body ?? {}) });
  const toolCalls = async () => ((await (await fetch(`${oauthfix.control}/requests`)).json()).requests).filter((r) => r.rpc?.method === "tools/call");
  const seenTickets = [];

  /** The ticket page with a passkey, up to the upstream's authorization URL (not followed). */
  async function startAt(ticketUrl, label) {
    seenTickets.push(new URL(ticketUrl).searchParams.get("ticket"));
    let target;
    await context.route("https://oauthfix.test/**", async (route) => {
      target = new URL(route.request().url());
      await route.fulfill({ contentType: "text/html", body: "<title>upstream</title>" });
    });
    await page.goto(ticketUrl);
    assert.match(await page.textContent("main"), new RegExp(label));
    assert.match(await page.textContent("main"), /oauthfix\.test/);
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
  /** Follows a link a harness was given, to the end of the sign-in. */
  const follow = async (url, label, account) => finish(await approve(await startAt(url, label), account), label);
  const invalidPage = async (url) => {
    const response = await page.goto(url);
    assert.equal(response.status(), 400, await page.content());
  };
  const linkOf = (answer) => answer.result?.inputRequests?.reconnect?.params?.url;
  const accountOf = (answer) => answer.result?.structuredContent?.account;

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

    await ok(["profile", "create", "work"]);
    await ok(["profile", "create", "personal"]);
    await ok(
      ["connection", "add", "oauthfix-work", UPSTREAM, "--oauth", "--oauth-client-id", pre.client_id, "--client-secret-stdin", "--profile", "work", "--yes"],
      { input: `${pre.client_secret}\n` },
    );
    await ok(["connection", "add", "oauthfix-home", UPSTREAM, "--oauth", "--profile", "personal", "--yes"]);
    for (const [label, account] of [["oauthfix-work", "work"], ["oauthfix-home", "personal"]]) {
      await finish(await approve(await startAt(await cliTicket(label), label), account), label);
    }
    // Signed in, the connections join their profiles only when the owner confirms their tools.
    await ok(["connection", "confirm", "oauthfix-work", "--profile", "work", "--yes"]);
    await ok(["connection", "confirm", "oauthfix-home", "--profile", "personal", "--yes"]);

    // The three harnesses of the Signal: 2026-07-28 for `work`, 2025-11-25 and 2025-06-18 for `personal`.
    const modern = client(await harness("Modern harness", "work"), MODERN, { url: true });
    const legacyToken = await harness("Legacy harness", "personal");
    const legacy = client(legacyToken, "2025-11-25", { url: true });
    const older = client(await harness("Older harness", "personal"), "2025-06-18", { url: true });
    await legacy.init();
    await older.init();
    for (const [who, c, label, account] of [["modern", modern, "oauthfix-work", "work"], ["legacy", legacy, "oauthfix-home", "personal"], ["older", older, "oauthfix-home", "personal"]]) {
      const listed = await c.list();
      assert.ok(listed.result.tools.some((t) => t.name === `${label}__whoami`), `${who}: ${listed.text.slice(0, 300)}`);
      assert.equal(accountOf(await c.call(`${label}__whoami`)), account, who);
    }

    // The upstream ends both sign-ins.
    assert.ok((await post("/revoke-tokens", {})).ok);

    let modernState;
    await check("live-reconnect-modern", async () => {
      const answer = await modern.call("oauthfix-work__whoami");
      assert.equal(answer.result?.resultType, "input_required", answer.text);
      const request = answer.result.inputRequests.reconnect;
      assert.equal(request.method, "elicitation/create");
      assert.equal(request.params.mode, "url");
      assert.match(request.params.url, /^http:\/\/localhost:\d+\/connections\/signin\?ticket=[A-Za-z0-9_-]{43}$/);
      assert.match(request.params.message, /oauthfix-work/);
      assert.ok(answer.result.requestState);
      modernState = answer.result.requestState;
      const before = (await toolCalls()).length;
      await follow(request.params.url, "oauthfix-work", "work");
      const retry = await modern.call("oauthfix-work__whoami", {}, { requestState: modernState, inputResponses: { reconnect: { action: "accept" } } });
      assert.equal(accountOf(retry), "work", retry.text);
      assert.notEqual(retry.result.resultType, "input_required");
      assert.equal((await toolCalls()).length, before + 1, "the retry reached the upstream once");
    });

    await check("live-reconnect-2025-11-25", async () => {
      const answer = await legacy.call("oauthfix-home__whoami");
      assert.equal(answer.error?.code, -32042, answer.text);
      const [elicitation] = answer.error.data.elicitations;
      assert.equal(answer.error.data.elicitations.length, 1);
      assert.equal(elicitation.mode, "url");
      assert.match(elicitation.url, /\/connections\/signin\?ticket=[A-Za-z0-9_-]{43}$/);
      assert.ok(elicitation.elicitationId);
      await follow(elicitation.url, "oauthfix-home", "personal");
      assert.equal(accountOf(await legacy.call("oauthfix-home__whoami")), "personal");
    });

    await check("live-reconnect-2025-06-18", async () => {
      assert.ok((await post("/revoke-tokens", { account: "personal" })).ok);
      const tickets = (await rows("SELECT count(*) AS n FROM tickets WHERE purpose = 'reconnect'"))[0].n;
      const answer = await older.call("oauthfix-home__whoami");
      assert.equal(answer.error, undefined, answer.text);
      assert.equal(answer.result.isError, true);
      assert.match(JSON.stringify(answer.result.content), /oauthfix-home/);
      assert.match(JSON.stringify(answer.result.content), /yugate connection signin oauthfix-home/);
      assert.ok(!answer.text.includes("ticket="), "a 2025-06-18 harness was given a link");
      assert.equal((await rows("SELECT count(*) AS n FROM tickets WHERE purpose = 'reconnect'"))[0].n, tickets);
    });

    await check("live-reconnect-plain", async () => {
      // Without URL elicitation declared, in either era: the command, never a link.
      await post("/revoke-tokens", { account: "work" });
      const tickets = (await rows("SELECT count(*) AS n FROM tickets WHERE purpose = 'reconnect'"))[0].n;
      const modernPlain = await client(await harness("Modern, no elicitation", "work"), MODERN).call("oauthfix-work__whoami");
      assert.equal(modernPlain.result?.isError, true, modernPlain.text);
      assert.match(JSON.stringify(modernPlain.result.content), /yugate connection signin oauthfix-work/);
      const plainLegacy = client(await harness("Legacy, no elicitation", "work"), "2025-11-25");
      await plainLegacy.init();
      const legacyPlain = await plainLegacy.call("oauthfix-work__whoami");
      assert.equal(legacyPlain.result?.isError, true, legacyPlain.text);
      assert.match(JSON.stringify(legacyPlain.result.content), /yugate connection signin oauthfix-work/);
      for (const text of [modernPlain.text, legacyPlain.text]) assert.ok(!text.includes("ticket="));
      assert.equal((await rows("SELECT count(*) AS n FROM tickets WHERE purpose = 'reconnect'"))[0].n, tickets);
    });

    await check("live-reconnect-foreign-profile", async () => {
      // `work` is revoked and `personal`'s client names its tool: unknown tool, no link, no ticket.
      const tickets = (await rows("SELECT count(*) AS n FROM tickets"))[0].n;
      const before = (await toolCalls()).length;
      const answer = await legacy.call("oauthfix-work__whoami");
      assert.equal(answer.error?.code, -32602, answer.text);
      assert.match(answer.error.message, /unknown tool/i);
      assert.ok(!answer.text.includes("ticket="));
      const modernAnswer = await client(legacyToken, MODERN, { url: true }).call("oauthfix-work__whoami");
      assert.equal(modernAnswer.error?.code, -32602, modernAnswer.text);
      assert.ok(!modernAnswer.text.includes("ticket="));
      assert.equal((await rows("SELECT count(*) AS n FROM tickets"))[0].n, tickets);
      assert.equal((await toolCalls()).length, before);
    });

    await check("live-reconnect-ticket-misuse", async () => {
      // A used link, and a link whose flow is finished at another connection's callback.
      const first = await modern.call("oauthfix-work__whoami");
      const url = linkOf(first);
      assert.ok(url, first.text);
      const back = await approve(await startAt(url, "oauthfix-work"), "work");
      await invalidPage(url);
      const again = await page.request.post(`${ISSUER}/connections/signin/start`, {
        headers: { Origin: ISSUER, "Content-Type": "application/json" },
        data: { ticket: new URL(url).searchParams.get("ticket"), response: {} },
      });
      assert.equal(again.status(), 400);
      const personalId = (await rows("SELECT id FROM connections WHERE label = 'oauthfix-home'"))[0].id;
      const exchanges = async () => ((await (await fetch(`${oauthfix.control}/requests`)).json()).requests).filter((r) => r.path === "/token" && String(r.body ?? "").includes("authorization_code")).length;
      const before = await exchanges();
      const wrong = new URL(back.href.replace(/\/connections\/callback\/[0-9a-f]{32}/, `/connections/callback/${personalId}`));
      const refused = await page.goto(wrong.href);
      assert.equal(refused.status(), 400);
      assert.equal(await exchanges(), before, "another connection's callback reached the token endpoint");
      await finish(back, "oauthfix-work");
      assert.equal(accountOf(await modern.call("oauthfix-work__whoami")), "work");
    });

    await check("live-reconnect-state-modified", async () => {
      await post("/revoke-tokens", { account: "work" });
      const first = await modern.call("oauthfix-work__whoami", { n: 1 });
      const url = linkOf(first);
      assert.ok(url, first.text);
      await follow(url, "oauthfix-work", "work");
      const before = (await toolCalls()).length;
      const responses = { reconnect: { action: "accept" } };
      const state = first.result.requestState;
      const flipped = `${state.slice(0, -2)}${state.at(-2) === "A" ? "B" : "A"}${state.slice(-1)}`;
      for (const bad of [flipped, state.slice(1), `${state}x`, "garbage", modernState]) {
        const refused = await modern.call("oauthfix-work__whoami", { n: 1 }, { requestState: bad, inputResponses: responses });
        assert.equal(refused.error?.code, -32602, `${bad}: ${refused.text}`);
      }
      // The same state with other arguments is another call.
      const other = await modern.call("oauthfix-work__whoami", { n: 2 }, { requestState: state, inputResponses: responses });
      assert.equal(other.error?.code, -32602, other.text);
      assert.equal((await toolCalls()).length, before, "a refused retry reached the upstream");
      const good = await modern.call("oauthfix-work__whoami", { n: 1 }, { requestState: state, inputResponses: responses });
      assert.equal(accountOf(good), "work", good.text);
    });

    await check("live-reconnect-no-secret-stored", async () => {
      const logged = readFileSync(log, "utf8");
      const bytes = sqliteBytes();
      for (const ticket of seenTickets) {
        assert.ok(!logged.includes(ticket), "a ticket reached the gateway log");
        for (const file of bytes) assert.ok(!file.includes(ticket), "a ticket is stored in the clear");
      }
      assert.ok(seenTickets.length >= 5);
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
