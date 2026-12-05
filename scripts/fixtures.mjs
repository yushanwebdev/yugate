// Runs every fixture of test/fixtures/ on free loopback ports until SIGINT or SIGTERM.
// Usage: node scripts/fixtures.mjs --manifest <file> [--record-dir <dir>]
// The manifest (JSON: fixtures' ports, gateway variables, this run's canary secrets) appears once
// every fixture is listening.
import { renameSync, writeFileSync } from "node:fs";
import process from "node:process";
import { parseArgs } from "node:util";
import { startFixtures } from "../test/fixtures/lib/all.mjs";

const { values } = parseArgs({ options: { manifest: { type: "string" }, "record-dir": { type: "string" } } });
if (!values.manifest) {
  process.stderr.write("usage: node scripts/fixtures.mjs --manifest <file> [--record-dir <dir>]\n");
  process.exit(2);
}

const run = await startFixtures({ recordDir: values["record-dir"] });
const fixtures = Object.fromEntries(
  Object.entries(run.fixtures).map(([name, { url, port, control, tlsPort }]) => [name, { url, port, control, tlsPort }]),
);
const partial = `${values.manifest}.partial`;
writeFileSync(partial, JSON.stringify({ fixtures, env: run.env, canaries: run.canaries }, null, 2), { mode: 0o600 });
renameSync(partial, values.manifest);

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, () => void run.close().then(() => process.exit(0)));
}
