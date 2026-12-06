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
import { Buffer } from "node:buffer";
import { appendFileSync } from "node:fs";
import process from "node:process";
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

/** What is left of a response part once the one allowed field is taken out: where a secret must not be. */
function without(response, part, field) {
  if (part === "headers") {
    const kept = [];
    let dropping = false;
    // A header is `name: value`; a line that starts no header continues the one before it (a second `set-cookie`).
    for (const line of String(response.headers).split("\n")) {
      const name = /^([A-Za-z0-9!#$%&'*+.^_`|~-]+):/.exec(line)?.[1];
      if (name !== undefined) dropping = name.toLowerCase() === field.toLowerCase();
      if (!dropping) kept.push(line);
    }
    return kept.join("\n");
  }
  try {
    const parsed = JSON.parse(String(response.text));
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      delete parsed[field];
      return JSON.stringify(parsed);
    }
  } catch {
    // Not JSON: the field is nowhere in it, all of it counts.
  }
  return response.text;
}

const toBuffer = (data) => (Buffer.isBuffer(data) ? data : Buffer.from(String(data)));

/**
 * secrets:    [{ name, value, allow?: { responses?: { path: RegExp, client: string, field: string, in?: "body" | "headers" }[],
 *              recordings?: string[] (fixture names) } }]   `in` defaults to the body; `client` and `field` are required:
 *              `field` is the top-level member of a JSON body, or the header, that may carry the secret; it is the only place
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
        return a.path.test(r.path) && a.client === r.client && (a.in ?? "body") === part && !seen(without(r, part, a.field));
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
function selfTest(passedFile) {
  const canary = "canary-selftest~+/\"\\0123456789abcdef";
  const secret = { name: "canary", value: canary, allow: { responses: [{ path: /^\/token$/, client: "A", field: "t" }], recordings: ["own"] } };
  // A browser session is set on the browser by the login response, in its `set-cookie` header.
  const session = "session-selftest-0123456789abcdef";
  const sessionSecret = { name: "session", value: session, allow: { responses: [{ path: /^\/login$/, client: "browser", in: "headers", field: "set-cookie" }] } };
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
    "scan-selftest-cli": [(s) => s.responses.push({ where: "yugate login", path: "cli", client: "cli", text: `session ${canary}`, headers: "" }), true],
    "scan-selftest-log": [(s) => s.logs.push({ where: "gateway.log", text: `{"note":"${JSON.stringify(canary).slice(1, -1)}"}` }), true],
    "scan-selftest-recording": [(s) => s.recordings.push({ where: "other.jsonl", fixture: "other", text: encodeURIComponent(canary) }), true],
    "scan-selftest-state": [(s) => s.stored.push({ where: "gateway.sqlite", bytes: Buffer.concat([Buffer.from([0, 1]), Buffer.from(canary), Buffer.from([2])]) }), true],
  };
  let failed = false;
  for (const [id, [plant, expectFound]] of Object.entries(cases)) {
    const sources = clean();
    plant(sources);
    const found = scan(sources);
    const good = expectFound ? found.length > 0 : found.length === 0;
    console.log(`  ${good ? "ok" : "FAIL"} ${id}${expectFound ? ` (${found[0] ?? "NOT FOUND"})` : ""}`);
    if (good && passedFile) appendFileSync(passedFile, `${id}\n`);
    failed ||= !good;
  }
  return failed ? 1 : 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exit(selfTest(process.argv[2]));
