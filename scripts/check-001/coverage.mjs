// Every case names its criteria in criteria.tsv (`-` for a case that tests a fixture, not yugate), every
// listed case ran and passed, and every criterion except 12 (the deployed check) has a passing case.
// A row with `deployed` in its third column belongs to `check-001.sh --deployed`: it is not run here, and it
// may name only criterion 12. Other cases may name 12 too (the deploy configuration), but no local run
// satisfies it: the deployed check does.
// Usage: node coverage.mjs <vitest-json> <file of passed live case ids>
import { readFileSync } from "node:fs";

const [vitestJson, livePassed] = process.argv.slice(2);
const allRows = readFileSync(new URL("./criteria.tsv", import.meta.url), "utf8")
  .split("\n")
  .filter((line) => line && !line.startsWith("#"))
  .map((line) => line.split("\t"));
const rows = allRows.filter(([, , mode]) => mode !== "deployed");
const listed = new Map(rows.map(([id, criteria]) => [id, criteria === "-" ? [] : (criteria ?? "").split(",").map(Number)]));
const errors = [];
if (new Set(allRows.map(([id]) => id)).size !== allRows.length) errors.push("criteria.tsv lists a case twice");
for (const [id, criteria] of listed) if (!criteria.every((c) => Number.isInteger(c) && c >= 1 && c <= 13)) errors.push(`${id}: no valid criterion`);
for (const [id, criteria, mode] of allRows) {
  if (mode !== undefined && mode !== "deployed") errors.push(`${id}: unknown mode ${mode}`);
  if (mode === "deployed" && criteria !== "12") errors.push(`${id}: a deployed case names criterion 12 only`);
}

// The deployed rows and the cases `deployed.mjs` runs are the same set.
const inScript = new Set([...readFileSync(new URL("./deployed.mjs", import.meta.url), "utf8").matchAll(/check\("(deployed-[a-z0-9-]+)"/g)].map((m) => m[1]));
const inTable = new Set(allRows.filter(([, , mode]) => mode === "deployed").map(([id]) => id));
for (const id of inScript) if (!inTable.has(id)) errors.push(`${id}: run by deployed.mjs, not in criteria.tsv`);
for (const id of inTable) if (!inScript.has(id)) errors.push(`${id}: in criteria.tsv as deployed, not run by deployed.mjs`);

const passed = new Set(readFileSync(livePassed, "utf8").split("\n").filter(Boolean));
for (const file of JSON.parse(readFileSync(vitestJson, "utf8")).testResults) {
  for (const test of file.assertionResults) {
    const id = /^\[([a-z0-9-]+)\]/.exec(test.title)?.[1];
    if (!id) errors.push(`test without a case id: ${test.title}`);
    else if (!listed.has(id)) errors.push(`${id}: not in criteria.tsv`);
    if (id && test.status === "passed") passed.add(id);
  }
}
for (const id of listed.keys()) if (!passed.has(id)) errors.push(`${id}: did not run and pass`);
// A criterion counts through the cases that ran and passed.
const covered = [...new Set([...listed].filter(([id]) => passed.has(id)).flatMap(([, criteria]) => criteria))].sort((a, b) => a - b);
for (let c = 1; c <= 13; c++) if (c !== 12 && !covered.includes(c)) errors.push(`criterion ${c} has no case that ran and passed`);

if (errors.length) {
  console.log(errors.join("\n"));
  process.exit(1);
}
console.log(`${listed.size} cases passed, touching criteria ${covered.join(", ")} (all but 12, which --deployed checks)`);
