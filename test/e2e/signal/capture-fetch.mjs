// Loaded with `node --import` into the `yugate` command line by test/e2e/signal/run.mjs: every response the
// command line gets over HTTP is appended, body and headers, to the file SIGNAL_CAPTURE_FILE names, for the
// secret scan, and so is every redirect hop its `fetch` refuses (it sends `redirect: "error"`). It wraps `fetch`
// and changes nothing else; the command line itself is not edited.
import { appendFileSync } from "node:fs";
import process from "node:process";
import { fetchRecording } from "./hops.mjs";

const file = process.env.SIGNAL_CAPTURE_FILE;
const real = globalThis.fetch;

if (file) {
  globalThis.fetch = (input, init) =>
    fetchRecording(real, input, init, (hop) => appendFileSync(file, `${JSON.stringify(hop)}\n`));
}
