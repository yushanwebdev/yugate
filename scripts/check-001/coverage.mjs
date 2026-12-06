// Every case names its criteria in criteria.tsv (`-` for a case that tests a fixture, not yugate), every
// listed case ran and passed, and every criterion except 12 (the deployed check) has a passing case.
// Usage: node coverage.mjs <vitest-json> <file of passed live case ids>
import { readFileSync } from "node:fs";

const [vitestJson, livePassed] = process.argv.slice(2);
const rows = readFileSync(new URL("./criteria.tsv", import.meta.url), "utf8")
  .split("\n")
  .filter((line) => line && !line.startsWith("#"))
  .map((line) => line.split("\t"));
const listed = new Map(rows.map(([id, criteria]) => [id, criteria === "-" ? [] : (criteria ?? "").split(",").map(Number)]));
const errors = [];
if (listed.size !== rows.length) errors.push("criteria.tsv lists a case twice");
for (const [id, criteria] of listed) {
  if (!criteria.every((c) => Number.isInteger(c) && c >= 1 && c <= 13)) errors.push(`${id}: no valid criterion`);
  if (criteria.includes(12)) errors.push(`${id}: criterion 12 is checked by --deployed only`);
}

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
