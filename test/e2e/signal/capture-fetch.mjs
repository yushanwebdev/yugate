// Loaded with `node --import` into the `yugate` command line by test/e2e/signal/run.mjs: every response the
// command line gets over HTTP is appended, body and headers, to the file SIGNAL_CAPTURE_FILE names, for the
// secret scan. It wraps `fetch` and changes nothing else; the command line itself is not edited.
/* global Request */
import { appendFileSync } from "node:fs";
import process from "node:process";

const file = process.env.SIGNAL_CAPTURE_FILE;
const real = globalThis.fetch;

if (file) {
  globalThis.fetch = async (input, init) => {
    const response = await real(input, init);
    const url = new URL(input instanceof Request ? input.url : String(input));
    const text = await response.clone().text().catch(() => "");
    const headers = [...response.headers].map(([name, value]) => `${name}: ${value}`).join("\n");
    appendFileSync(file, `${JSON.stringify({ method: init?.method ?? "GET", path: url.pathname, status: response.status, text, headers })}\n`);
    return response;
  };
}
