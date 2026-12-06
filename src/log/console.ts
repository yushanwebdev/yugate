/**
 * Side effect on import: `console.*` stops writing free text (ADR-0013). The OAuth library warns
 * with client IDs and error messages. Import this first, before any library.
 */
import { log } from "./logger";

for (const level of ["log", "info", "warn", "error", "debug", "trace"] as const) {
  console[level] = () => log("console", { level });
}
console.dir = () => log("console", { level: "log" });
console.table = () => log("console", { level: "log" });
