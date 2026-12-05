// Every case names its criteria in criteria.tsv, and every listed case ran and passed.
// Usage: node coverage.mjs <vitest-json> <file of passed live case ids>
import { readFileSync } from "node:fs";

const [vitestJson, livePassed] = process.argv.slice(2);
const rows = readFileSync(new URL("./criteria.tsv", import.meta.url), "utf8")
  .split("\n")
  .filter((line) => line && !line.startsWith("#"))
  .map((line) => line.split("\t"));
const listed = new Map(rows.map(([id, criteria]) => [id, (criteria ?? "").split(",").map(Number)]));
const errors = [];
if (listed.size !== rows.length) errors.push("criteria.tsv lists a case twice");
for (const [id, criteria] of listed) {
  if (!criteria.every((c) => Number.isInteger(c) && c >= 1 && c <= 13)) errors.push(`${id}: no valid criterion`);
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

if (errors.length) {
  console.log(errors.join("\n"));
  process.exit(1);
}
const covered = [...new Set([...listed.values()].flat())].sort((a, b) => a - b);
console.log(`${listed.size} cases passed, touching criteria ${covered.join(", ")}`);
