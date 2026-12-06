// Calls the deployed egress probe, prints a summary, saves the JSON, and fails if DoH does not work from the
// deployed network (001 Decisions: that is a blocker needing a new decision, not an automatic switch).
// Usage: EGRESS_PROBE_TOKEN=<token> node scripts/egress-probe/run.mjs <probe-url> <output-file>
/* global fetch, AbortSignal */
import { writeFileSync } from "node:fs";
import process from "node:process";

const [target, out] = process.argv.slice(2);
const token = process.env.EGRESS_PROBE_TOKEN;
if (!target || !out || !token) {
  console.error("usage: EGRESS_PROBE_TOKEN=<token> node scripts/egress-probe/run.mjs <probe-url> <output-file>");
  process.exit(2);
}
const base = URL.canParse(target) ? new URL(target) : null;
if (!base || (base.protocol !== "https:" && !["localhost", "127.0.0.1"].includes(base.hostname))) {
  console.error("The probe URL must be https (http only on localhost).");
  process.exit(2);
}

let response;
try {
  response = await fetch(new URL("/run", base), {
    headers: { Authorization: `Bearer ${token}` },
    redirect: "error",
    signal: AbortSignal.timeout(90_000),
  });
} catch (error) {
  console.error(`No answer from the probe: ${error.message}`);
  process.exit(1);
}
if (!response.ok) {
  console.error(`The probe answered ${response.status}${response.status === 503 ? " (PROBE_TOKEN is not set on it yet)" : ""}.`);
  process.exit(1);
}
const result = await response.json();
writeFileSync(out, `${JSON.stringify(result, null, 2)}\n`);

const line = (label, value) => console.log(`${label.padEnd(34)}${value}`);
console.log(`egress probe at ${result.at}, colo ${result.colo}`);
line("DoH fetch (yugate's own form)", result.doh.ok ? "WORKS" : "FAILS");
for (const r of result.doh.results) {
  line(`  ${r.type} ${r.name}`, r.ok ? `${r.addresses.join(", ") || "(no records)"}  ${r.ms} ms` : `${r.error}  ${r.ms} ms`);
}
line("node:dns", result.nodeDns.ok ? "works" : "fails");
for (const r of result.nodeDns.results) line(`  ${r.type} ${r.name}`, r.ok ? `${r.addresses.join(", ")}  ${r.ms} ms` : `${r.error}  ${r.ms} ms`);
line("unguarded fetch reached", result.fetch.reached.length ? result.fetch.reached.join(", ") : "nothing");
for (const r of result.fetch.results) line(`  ${r.kind} ${r.host}`, r.ok ? `HTTP ${r.status}  ${r.ms} ms` : `${r.error}  ${r.ms} ms`);
console.log(`Saved to ${out}`);
if (!result.doh.ok) {
  console.error("FAIL: DoH does not work from the deployed network. Stop: the decision on the resolver is the owner's.");
  process.exit(1);
}
