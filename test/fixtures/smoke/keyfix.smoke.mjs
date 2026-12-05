/* global fetch, setTimeout */
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, beforeEach, test } from "node:test";
import { makeCanaries } from "../lib/canaries.mjs";
import { startKeyfix } from "../keyfix.mjs";
import { connect, control, requests } from "./helpers.mjs";

const canaries = makeCanaries();
const key = canaries.keyfixKey;
const auth = { Authorization: `Bearer ${key}` };
const dir = mkdtempSync(join(tmpdir(), "keyfix-"));
let fixture;

before(async () => {
  fixture = await startKeyfix({ canaries, recordFile: join(dir, "keyfix.jsonl") });
});
beforeEach(() => control(fixture, "POST", "/reset"));
after(async () => {
  await fixture?.close();
  rmSync(dir, { recursive: true, force: true });
});

const forms = {
  raw: key,
  base64: Buffer.from(key).toString("base64"),
  base64url: Buffer.from(key).toString("base64url"),
  url: encodeURIComponent(key),
  json: JSON.stringify(key).slice(1, -1),
};

test("[fix-keyfix-auth] only the canary key is accepted, and no answer carries it unasked", async () => {
  for (const headers of [{}, { Authorization: "Bearer wrong" }]) {
    const refused = await fetch(`${fixture.url}/mcp`, { method: "POST", headers, body: "{}" });
    assert.equal(refused.status, 401);
  }
  for (const era of ["modern", "legacy"]) {
    const client = await connect(fixture, { era, headers: auth });
    const { tools } = await client.listTools();
    assert.ok(tools.some((t) => t.name === "whoami"));
    const result = await client.callTool({ name: "whoami", arguments: {} });
    assert.deepEqual(result.structuredContent, { account: "keyfix" });
    for (const form of Object.values(forms)) assert.ok(!JSON.stringify([tools, result]).includes(form), form);
  }
  await control(fixture, "POST", "/config", { authHeader: "x-api-key" });
  const client = await connect(fixture, { headers: { "x-api-key": key } });
  assert.deepEqual((await client.callTool({ name: "whoami", arguments: {} })).structuredContent, { account: "keyfix" });
});

test("[fix-keyfix-record] every request is recorded with its auth header, as JSON lines", async () => {
  const client = await connect(fixture, { headers: auth });
  await client.callTool({ name: "whoami", arguments: {} });
  const recorded = await requests(fixture);
  const call = recorded.find((r) => r.rpc?.method === "tools/call");
  assert.equal(call.rpc.name, "whoami");
  assert.equal(call.headers.authorization, `Bearer ${key}`);
  assert.equal(call.status, 200);
  const lines = readFileSync(join(dir, "keyfix.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.ok(lines.some((l) => l.fixture === "keyfix" && l.rpc?.name === "whoami" && l.seq === call.seq));
});

test("[fix-keyfix-echo] echoes the credential in every place and form when told to", async () => {
  const client = await connect(fixture, { headers: auth });
  const call = async (into, onprogress) =>
    client.callTool({ name: "echo_credential", arguments: { into, encoding: "all" } }, { onprogress });
  const hasAll = (text, label) => {
    for (const [form, value] of Object.entries(forms)) assert.ok(text.includes(value), `${label} lacks ${form}`);
  };
  hasAll((await call("result")).content[0].text, "result");
  const error = await call("error");
  assert.equal(error.isError, true);
  hasAll(error.content[0].text, "error");
  await assert.rejects(call("protocol_error"), (e) => (hasAll(e.message, "protocol error"), true));
  const structured = (await call("structured")).structuredContent;
  hasAll(Object.values(structured).join(" "), "structured");
  const progress = [];
  await call("progress", (p) => progress.push(p.message));
  hasAll(progress.join(" "), "progress");
  const logs = [];
  client.setNotificationHandler("notifications/message", (n) => logs.push(n.params.data));
  await client.callTool({
    name: "echo_credential",
    arguments: { into: "log", encoding: "all" },
    _meta: { "io.modelcontextprotocol/logLevel": "info" },
  });
  hasAll(logs.join(" "), "log");
  await assert.rejects(call("http_error"), (e) => (hasAll(e.message, "http error"), true));

  const plain = (await client.listTools()).tools.find((t) => t.name === "described");
  assert.ok(!plain.description.includes(key));
  await control(fixture, "POST", "/config", { echoInDescription: true });
  const told = await connect(fixture, { era: "legacy", headers: auth });
  hasAll((await told.listTools()).tools.find((t) => t.name === "described").description, "description");
});

test("[fix-keyfix-progress] a slow call gets only its own progress and can be held part-way", async () => {
  const [a, b] = await Promise.all([connect(fixture, { headers: auth }), connect(fixture, { era: "legacy", headers: auth })]);
  const seen = { a: [], b: [] };
  let done = false;
  const run = (client, tag, barrier) =>
    client.callTool({ name: "slow", arguments: { tag, steps: 3, delayMs: 5, barrier } }, { onprogress: (p) => seen[tag].push(p.message) });
  const first = run(a, "a", "midway").then((r) => ((done = true), r));
  assert.equal((await control(fixture, "GET", "/barriers/midway/wait")).status, 200);
  await run(b, "b");
  assert.equal(done, false);
  assert.ok(seen.a.length >= 1, "progress before the barrier");
  await control(fixture, "POST", "/barriers/midway/release");
  assert.deepEqual((await first).structuredContent, { account: "keyfix", tag: "a" });
  assert.deepEqual(seen.a, ["a 1/3", "a 2/3", "a 3/3"]);
  assert.deepEqual(seen.b, ["b 1/3", "b 2/3", "b 3/3"]);
});

test("[fix-keyfix-hold] a held response is not sent until released, and faults replace answers", async () => {
  const { body } = await control(fixture, "POST", "/holds", { match: { tool: "whoami" } });
  const client = await connect(fixture, { headers: auth });
  let done = false;
  const call = client.callTool({ name: "whoami", arguments: {} }).then((r) => ((done = true), r));
  assert.equal((await control(fixture, "GET", `/holds/${body.id}/wait`)).status, 200);
  await new Promise((resolve) => setTimeout(resolve, 100));
  assert.equal(done, false);
  assert.deepEqual((await control(fixture, "POST", `/holds/${body.id}/release`)).body, { released: 1 });
  await call;

  await control(fixture, "POST", "/faults", { status: 307, headers: { Location: "https://elsewhere.test/x" }, count: 1 });
  const redirected = await fetch(`${fixture.url}/mcp`, { method: "POST", headers: auth, redirect: "manual", body: "{}" });
  assert.equal(redirected.status, 307);
  assert.equal(redirected.headers.get("location"), "https://elsewhere.test/x");
});

test("[fix-keyfix-catalog] the catalog can be changed, and odd tools are there", async () => {
  const client = await connect(fixture, { headers: auth, capabilities: { elicitation: { form: {} } } });
  const listed = await client.listTools(undefined, { cacheMode: "bypass" });
  const invisible = listed.tools.find((t) => t.name === "invisible_description");
  assert.ok(invisible.description.length >= 10 * 1024);
  assert.match(invisible.description, /\u200b/);
  assert.match(invisible.description, /\u202e/);
  const content = (await client.callTool({ name: "resource_content", arguments: {} })).content;
  assert.deepEqual(content.map((c) => c.type), ["text", "resource_link", "resource"]);

  const long = "x".repeat(60);
  await control(fixture, "POST", "/config", { extraTools: ["a.b", "a_b", long], reverseOrder: true, ttlMs: 1234 });
  const changed = await client.listTools(undefined, { cacheMode: "bypass" });
  assert.equal(changed.ttlMs, 1234);
  const names = changed.tools.map((t) => t.name);
  assert.deepEqual(names.slice(0, 3), [long, "a_b", "a.b"]);
  assert.deepEqual((await client.callTool({ name: "a.b", arguments: {} })).structuredContent, { account: "keyfix", tool: "a.b" });

  const raw = await fetch(`${fixture.url}/mcp`, {
    method: "POST",
    headers: { ...auth, "Content-Type": "application/json", Accept: "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": "needs_input" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "needs_input", arguments: {}, _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientInfo": { name: "s", version: "0" }, "io.modelcontextprotocol/clientCapabilities": { elicitation: { form: {} } } } } }),
  });
  assert.match(await raw.text(), /"resultType":"input_required"/);
});
