// Signal step 5: the secret scan. Four sources are read in full: every response a client got, every
// log line, every fixture recording and every file under the gateway's `.wrangler/state`. A secret is
// looked for in its raw form and in base64, base64url, URL-encoded and JSON-escaped form; the only
// places it may be are the ones its `allow` names: a response body or header of one path, to one
// recipient (a token in the `/token` response to the client it was issued to), or a canary in the
// recording of its own fixture. A response is its body and its headers, scanned separately.
//
//   import { scan, formsOf } from "./scan.mjs";
//   scan({ secrets, responses, logs, recordings, stored }) -> ["<secret> in <source>: <where>", ...]
//
// `node scripts/check-001/scan.mjs <passed-ids file>` checks the scan itself: a clean set of sources
// passes, and a canary planted in each of the four sources makes it fail.
/* global fetch */
import { spawn } from "node:child_process";
import { Buffer } from "node:buffer";
import { appendFileSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { clearTimeout, setTimeout } from "node:timers";
import { fileURLToPath } from "node:url";

/** Every form a secret may take on the wire. A secret under 12 characters is refused as unscannable. */
export function formsOf(value) {
  if (typeof value !== "string" || value.length < 12) throw new Error("a secret to scan for must be a string of 12 characters or more");
  const bytes = Buffer.from(value);
  const base64 = bytes.toString("base64");
  return [...new Set([
    value,
    base64,
    base64.replace(/=+$/, ""),
    bytes.toString("base64url"),
    encodeURIComponent(value),
    JSON.stringify(value).slice(1, -1),
  ])];
}

const NUL = "\u0000";
const WS = new Set([" ", "\t", "\n", "\r"]);

/**
 * The members of a JSON object body as they stand in the text: each member's decoded name and the span of its
 * value. Null when the text is not one JSON object (then no field of it is allowed anything). Nothing is parsed
 * into a value and written out again, so what the scan reads is the bytes that were sent.
 */
function members(text) {
  try {
    JSON.parse(text);
  } catch {
    return null;
  }
  let i = 0;
  const skip = () => { while (i < text.length && WS.has(text[i])) i++; };
  const string = () => {
    const start = i++;
    while (text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
    return text.slice(start, ++i);
  };
  const value = () => {
    const start = i;
    if (text[i] === '"') string();
    else if (text[i] === "{" || text[i] === "[") {
      let depth = 0;
      do {
        if (text[i] === '"') { string(); continue; }
        if (text[i] === "{" || text[i] === "[") depth++;
        if (text[i] === "}" || text[i] === "]") depth--;
        i++;
      } while (depth > 0);
    } else while (i < text.length && !WS.has(text[i]) && !",}]".includes(text[i])) i++;
    return [start, i];
  };
  skip();
  if (text[i] !== "{") return null;
  i++;
  const found = [];
  skip();
  if (text[i] === "}") return found;
  for (;;) {
    skip();
    const key = JSON.parse(string());
    skip();
    i++; // the colon
    skip();
    const [start, end] = value();
    found.push({ key, start, end });
    skip();
    if (text[i++] === "}") return found;
  }
}

/** Header lines as `name: value`; a line that starts no header continues the one before it (a second `set-cookie`). */
function headerEntries(headers) {
  const entries = [];
  let offset = 0;
  for (const line of headers.split("\n")) {
    const match = /^([A-Za-z0-9!#$%&'*+.^_`|~-]+):[ ]?/.exec(line);
    if (match) entries.push({ name: match[1].toLowerCase(), start: offset + match[0].length, end: offset + line.length, first: true });
    else if (entries.length) entries.push({ name: entries.at(-1).name, start: offset, end: offset + line.length, first: false });
    offset += line.length + 1;
  }
  return entries;
}

/**
 * What is left of a response part once the one allowed place is blanked out: where a secret must not be. The place
 * is an exact span of the captured text: the value of a top-level JSON member that is there once, a header that is
 * there once, or the value of one named cookie that one `set-cookie` line sets once. Nothing else is taken out. When
 * the place is not there exactly once, the answer is the whole part: nothing is allowed.
 */
function without(text, part, { field, cookie }) {
  const blank = (start, end) => text.slice(0, start) + NUL + text.slice(end);
  if (part === "body") {
    const named = (members(text) ?? []).filter((m) => m.key === field);
    return named.length === 1 ? blank(named[0].start, named[0].end) : text;
  }
  const entries = headerEntries(text).filter((e) => e.name === field.toLowerCase());
  if (cookie !== undefined) {
    const own = entries.filter((e) => text.slice(e.start, e.end).startsWith(`${cookie}=`));
    if (own.length !== 1) return text;
    const start = own[0].start + cookie.length + 1;
    const semicolon = text.indexOf(";", start);
    return blank(start, semicolon === -1 || semicolon > own[0].end ? own[0].end : semicolon);
  }
  const lines = entries.filter((e) => e.first);
  return lines.length === 1 ? blank(entries[0].start, entries.at(-1).end) : text;
}

const toBuffer = (data) => (Buffer.isBuffer(data) ? data : Buffer.from(String(data)));

/**
 * secrets:    [{ name, value, allow?: { responses?: { path: RegExp, client: string, field: string, in?: "body" | "headers", cookie?: string }[],
 *              recordings?: string[] (fixture names) } }]   `in` defaults to the body; `client` and `field` are required:
 *              `field` is the top-level member of a JSON body, or the header, that may carry the secret (for `set-cookie`, `cookie`
 *              names the one cookie): the exact span of its value, once in the response, is the only place
 * responses:  [{ where, path, client, text, headers? }]   what each client received; `headers` as `name: value` lines
 * logs:       [{ where, text }]             every log line, as files or captured output
 * recordings: [{ where, fixture, text }]    what each fixture recorded
 * stored:     [{ where, bytes }]            every file of the gateway's stored data
 */
export function scan({ secrets, responses = [], logs = [], recordings = [], stored = [] }) {
  const found = [];
  for (const { name, value, allow = {} } of secrets) {
    const forms = formsOf(value).map((form) => Buffer.from(form));
    const seen = (data) => forms.some((form) => toBuffer(data).includes(form));
    // Allowed only where the allowance says: this path, to this recipient, in this field and nowhere else of the response.
    const permitted = (r, part) =>
      (allow.responses ?? []).some((a) => {
        if (typeof a.client !== "string") throw new Error(`the allowance for ${name} names no recipient`);
        if (typeof a.field !== "string" || a.field === "") throw new Error(`the allowance for ${name} names no field`);
        if (a.in === "headers" && a.field.toLowerCase() === "set-cookie" && (typeof a.cookie !== "string" || a.cookie === "")) {
          throw new Error(`the allowance for ${name} on set-cookie names no cookie`);
        }
        return a.path.test(r.path) && a.client === r.client && (a.in ?? "body") === part && !seen(without(String(part === "body" ? r.text : r.headers), part, a));
      });
    for (const r of responses) {
      if (seen(r.text) && !permitted(r, "body")) found.push(`${name} in a response body: ${r.where}`);
      if (r.headers && seen(r.headers) && !permitted(r, "headers")) found.push(`${name} in a response header: ${r.where}`);
    }
    for (const l of logs) if (seen(l.text)) found.push(`${name} in a log: ${l.where}`);
    for (const r of recordings) {
      if (seen(r.text) && !(allow.recordings ?? []).includes(r.fixture)) found.push(`${name} in a fixture recording: ${r.where}`);
    }
    for (const s of stored) if (seen(s.bytes)) found.push(`${name} in stored data: ${s.where}`);
  }
  return found;
}

/** The scan checked against itself: it passes clean sources and fails for a canary in each source. */
async function selfTest(passedFile) {
  const canary = "canary-selftest~+/\"\\0123456789abcdef";
  const secret = { name: "canary", value: canary, allow: { responses: [{ path: /^\/token$/, client: "A", field: "t" }], recordings: ["own"] } };
  // A browser session is set on the browser by the login response, in its `set-cookie` header.
  const session = "session-selftest-0123456789abcdef";
  const sessionSecret = { name: "session", value: session, allow: { responses: [{ path: /^\/login$/, client: "browser", in: "headers", field: "set-cookie", cookie: "s" }] } };
  const clean = () => ({
    secrets: [secret, sessionSecret],
    responses: [
      { where: "POST /login", path: "/login", client: "browser", text: "{}", headers: `content-type: application/json\nset-cookie: s=${session}; Path=/\nset-cookie: other=1` },
      { where: "POST /mcp", path: "/mcp", client: "A", text: "{}", headers: "content-type: application/json" },
      { where: "POST /token", path: "/token", client: "A", text: JSON.stringify({ t: canary }), headers: "cache-control: no-store" },
    ],
    logs: [{ where: "gateway.log", text: '{"event":"mcp"}' }],
    recordings: [{ where: "own.jsonl", fixture: "own", text: canary }, { where: "other.jsonl", fixture: "other", text: "{}" }],
    stored: [{ where: "gateway.sqlite", bytes: Buffer.from("rows") }],
  });
  const cases = {
    "scan-selftest-clean": [() => {}, false],
    "scan-selftest-response": [(s) => s.responses.push({ where: "POST /mcp", path: "/mcp", client: "A", text: `x ${Buffer.from(canary).toString("base64url")} y` }), true],
    "scan-selftest-header": [(s) => s.responses.push({ where: "POST /mcp", path: "/mcp", client: "A", text: "{}", headers: `x-debug: ${encodeURIComponent(canary)}` }), true],
    // A token is allowed in the body of the response to the client it was issued to: not to another client, not in a header.
    "scan-selftest-client": [(s) => s.responses.push({ where: "POST /token (client B)", path: "/token", client: "B", text: JSON.stringify({ t: canary }), headers: "" }), true],
    "scan-selftest-token-header": [(s) => s.responses.push({ where: "POST /token (client A)", path: "/token", client: "A", text: "{}", headers: `set-cookie: t=${canary}` }), true],
    // The right recipient and path, the wrong field: a token in a field that is not the one that carries it, a session in another header.
    "scan-selftest-field": [(s) => s.responses.push({ where: "POST /token (client A)", path: "/token", client: "A", text: JSON.stringify({ t: "x", note: canary }), headers: "" }), true],
    "scan-selftest-session-header": [(s) => s.responses.push({ where: "POST /login", path: "/login", client: "browser", text: "{}", headers: `x-debug: ${session}` }), true],
    // The member is named twice: the allowance covers a field that is there once, and nothing when it is there twice.
    "scan-selftest-duplicate-member": [(s) => s.responses.push({ where: "POST /token (client A)", path: "/token", client: "A", text: `{"t":"x","t":${JSON.stringify(canary)}}`, headers: "" }), true],
    "scan-selftest-duplicate-member-escaped": [(s) => s.responses.push({ where: "POST /token (client A)", path: "/token", client: "A", text: `{"t":"x","\\u0074":${JSON.stringify(canary)}}`, headers: "" }), true],
    "scan-selftest-nested-field": [(s) => s.responses.push({ where: "POST /token (client A)", path: "/token", client: "A", text: `{"t":"x","n":{"t":${JSON.stringify(canary)}}}`, headers: "" }), true],
    // The allowance names one cookie; a canary in another cookie of the same response, or in an attribute of that one, is found.
    "scan-selftest-other-cookie": [(s) => s.responses.push({ where: "POST /login", path: "/login", client: "browser", text: "{}", headers: `set-cookie: s=${session}; Path=/\nset-cookie: other=${session}` }), true],
    "scan-selftest-cookie-attribute": [(s) => s.responses.push({ where: "POST /login", path: "/login", client: "browser", text: "{}", headers: `set-cookie: s=${session}; Path=/${session}` }), true],
    "scan-selftest-cookie-twice": [(s) => s.responses.push({ where: "POST /login", path: "/login", client: "browser", text: "{}", headers: `set-cookie: s=${session}\nset-cookie: s=${session}` }), true],
    "scan-selftest-cli": [(s) => s.responses.push({ where: "yugate login", path: "cli", client: "cli", text: `session ${canary}`, headers: "" }), true],
    "scan-selftest-log": [(s) => s.logs.push({ where: "gateway.log", text: `{"note":"${JSON.stringify(canary).slice(1, -1)}"}` }), true],
    "scan-selftest-recording": [(s) => s.recordings.push({ where: "other.jsonl", fixture: "other", text: encodeURIComponent(canary) }), true],
    "scan-selftest-state": [(s) => s.stored.push({ where: "gateway.sqlite", bytes: Buffer.concat([Buffer.from([0, 1]), Buffer.from(canary), Buffer.from([2])]) }), true],
  };
  let failed = false;
  const report = (id, good, note) => {
    console.log(`  ${good ? "ok" : "FAIL"} ${id}${note ? ` (${note})` : ""}`);
    if (good && passedFile) appendFileSync(passedFile, `${id}\n`);
    failed ||= !good;
  };
  for (const [id, [plant, expectFound]] of Object.entries(cases)) {
    const sources = clean();
    plant(sources);
    const found = scan(sources);
    report(id, expectFound ? found.length > 0 : found.length === 0, expectFound ? (found[0] ?? "NOT FOUND") : "");
  }
  // The capture of redirect hops, through the code that captures for real (a stand-in server that redirects with a
  // canary in `Location`): the command line's hook, whose fetch refuses redirects, and the scripts' own fetch.
  for (const [id, check] of Object.entries(redirectCases(canary))) {
    let good = false;
    let note;
    try {
      const found = scan({ secrets: [secret], responses: await check() });
      good = found.length > 0;
      note = found[0] ?? "NOT FOUND";
    } catch (error) {
      note = String(error?.message ?? error).split("\n")[0];
    }
    report(id, good, note);
  }
  return failed ? 1 : 0;
}

/** A server that answers `/start` with a redirect carrying the canary in `Location`, and `/end` with the final page. */
async function redirecting(canary) {
  const server = createServer((request, response) => {
    request.resume();
    if (request.url?.startsWith("/start")) response.writeHead(302, { Location: `/end?c=${encodeURIComponent(canary)}` }).end();
    else response.writeHead(200, { "Content-Type": "application/json" }).end("{}");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { origin: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((resolve) => server.close(resolve)) };
}

function redirectCases(canary) {
  const here = (name) => fileURLToPath(new URL(`../../test/e2e/signal/${name}`, import.meta.url));
  return {
    // The command line sends `redirect: "error"`, so its fetch throws before it has a response: the hop is still captured,
    // and the command line still sees the failure it would have seen.
    "scan-selftest-redirect-cli": async () => {
      const server = await redirecting(canary);
      const dir = mkdtempSync(join(tmpdir(), "scan-selftest-"));
      try {
        const file = join(dir, "capture.jsonl");
        const code = `try { await fetch(process.argv[1] + "/start", { method: "POST", body: "{}", redirect: "error" }); console.log("followed"); } catch (e) { console.log("threw:" + e.name + ":" + e.message + ":" + e.cause?.message); }`;
        const child = spawn(process.execPath, ["--import", here("capture-fetch.mjs"), "--input-type=module", "-e", code, server.origin], {
          env: { ...process.env, SIGNAL_CAPTURE_FILE: file }, stdio: ["ignore", "pipe", "pipe"],
        });
        const run = { stdout: "", stderr: "" };
        child.stdout.on("data", (d) => (run.stdout += d));
        child.stderr.on("data", (d) => (run.stderr += d));
        const timer = setTimeout(() => child.kill("SIGKILL"), 20_000);
        await new Promise((resolve) => child.on("close", resolve));
        clearTimeout(timer);
        if (run.stdout.trim() !== "threw:TypeError:fetch failed:unexpected redirect") throw new Error(`the command line's fetch behaves differently under the hook: ${run.stdout.trim()} ${run.stderr.trim()}`);
        let text = "";
        try {
          text = readFileSync(file, "utf8");
        } catch {
          throw new Error("the hook captured nothing for a refused redirect");
        }
        return text.split("\n").filter(Boolean).map((line) => {
          const e = JSON.parse(line);
          return { where: `cli ${e.method} ${e.path} (${e.status})`, path: e.path, client: "cli", text: e.text, headers: e.headers };
        });
      } finally {
        await server.close();
        rmSync(dir, { recursive: true, force: true });
      }
    },
    // A script's fetch follows redirects and returns the last response: every hop is recorded, and the caller still gets the last.
    "scan-selftest-redirect-script": async () => {
      const server = await redirecting(canary);
      try {
        const { fetchRecording } = await import(here("hops.mjs"));
        const hops = [];
        const response = await fetchRecording(fetch, `${server.origin}/start`, { method: "POST", body: "{}" }, (hop) => hops.push(hop));
        if (response.status !== 200 || new URL(response.url).pathname !== "/end") throw new Error("the caller did not get the last response");
        return hops.map((h) => ({ where: `script ${h.method} ${h.path} (${h.status})`, path: h.path, client: "script", text: h.text, headers: h.headers }));
      } finally {
        await server.close();
      }
    },
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(await selfTest(process.argv[2]));
