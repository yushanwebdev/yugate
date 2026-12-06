// Signal step 5: the secret scan. Four sources are read in full: every response a client got, every
// log line, every fixture recording and every file under the gateway's `.wrangler/state`. A secret is
// looked for in its raw form and in base64, base64url, URL-encoded and JSON-escaped form; the only
// places it may be are the ones its `allow` names (a token in the `/token` response that issued it,
// a canary in the recording of its own fixture).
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

const toBuffer = (data) => (Buffer.isBuffer(data) ? data : Buffer.from(String(data)));

/**
 * secrets:    [{ name, value, allow?: { responses?: RegExp[] (on the path), recordings?: string[] (fixture names) } }]
 * responses:  [{ where, path, text }]       what each client received
 * logs:       [{ where, text }]             every log line, as files or captured output
 * recordings: [{ where, fixture, text }]    what each fixture recorded
 * stored:     [{ where, bytes }]            every file of the gateway's stored data
 */
export function scan({ secrets, responses = [], logs = [], recordings = [], stored = [] }) {
  const found = [];
  for (const { name, value, allow = {} } of secrets) {
    const forms = formsOf(value).map((form) => Buffer.from(form));
    const seen = (data) => forms.some((form) => toBuffer(data).includes(form));
    for (const r of responses) {
      if (seen(r.text) && !(allow.responses ?? []).some((path) => path.test(r.path))) found.push(`${name} in a response: ${r.where}`);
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
  const secret = { name: "canary", value: canary, allow: { responses: [/^\/token$/], recordings: ["own"] } };
  const clean = () => ({
    secrets: [secret],
    responses: [{ where: "POST /mcp", path: "/mcp", text: "{}" }, { where: "POST /token", path: "/token", text: JSON.stringify({ t: canary }) }],
    logs: [{ where: "gateway.log", text: '{"event":"mcp"}' }],
    recordings: [{ where: "own.jsonl", fixture: "own", text: canary }, { where: "other.jsonl", fixture: "other", text: "{}" }],
    stored: [{ where: "gateway.sqlite", bytes: Buffer.from("rows") }],
  });
  const cases = {
    "scan-selftest-clean": [() => {}, false],
    "scan-selftest-response": [(s) => s.responses.push({ where: "POST /mcp", path: "/mcp", text: `x ${Buffer.from(canary).toString("base64url")} y` }), true],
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
