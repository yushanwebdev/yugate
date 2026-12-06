/**
 * The only writer of logs (ADR-0013): allowlisted event names and fields, each value checked.
 * Anything else is dropped, so free text and secrets cannot reach a log line.
 */
import { ROUTES } from "../routes";

const write = console.log.bind(console);
/** Replaceable by tests. */
export const sink = { write: (line: string): void => write(line) };

const EVENTS = new Set(["request", "mcp", "upstream", "error", "oauth_error", "console"]);
const METHODS = new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]);
const LEVELS = new Set(["log", "info", "warn", "error", "debug", "trace"]);
/** JSON-RPC methods `/mcp` logs by name; the handler maps every other one to `other`. */
const RPC = new Set(["initialize", "ping", "server/discover", "tools/list", "tools/call", "other"]);
const matches = (pattern: RegExp) => (v: unknown) => typeof v === "string" && pattern.test(v);

const FIELDS: Record<string, (value: unknown) => boolean> = {
  method: (v) => typeof v === "string" && METHODS.has(v),
  route: (v) => ROUTES.some((r) => r.path === v),
  status: (v) => Number.isInteger(v) && (v as number) >= 100 && (v as number) <= 599,
  durationMs: (v) => Number.isFinite(v) && (v as number) >= 0,
  grantId: matches(/^[A-Za-z0-9_-]{16}$/),
  errorClass: matches(/^[A-Za-z]{1,64}$/),
  code: matches(/^[a-z0-9_]{1,64}$/),
  level: (v) => typeof v === "string" && LEVELS.has(v),
  // `/mcp` metadata (001 plan step 7): which era, which call, which connection, how long a name.
  rpc: (v) => typeof v === "string" && RPC.has(v),
  protocol: matches(/^\d{4}-\d{2}-\d{2}$/),
  // A connection by its id, never its label: a label is free text the owner chose and can equal a credential.
  connectionId: matches(/^[0-9a-f]{32}$/),
  nameLength: (v) => Number.isInteger(v) && (v as number) >= 0 && (v as number) <= 256,
};

export function log(event: string, fields: Record<string, unknown> = {}): void {
  if (!EVENTS.has(event)) return;
  const line: Record<string, unknown> = { event };
  for (const [name, value] of Object.entries(fields)) {
    if (Object.hasOwn(FIELDS, name) && FIELDS[name]?.(value)) line[name] = value;
  }
  sink.write(JSON.stringify(line));
}

/** Logs an error's class only: its message and stack may carry secrets. */
export function logError(error: unknown, fields: Record<string, unknown> = {}): void {
  const errorClass = error instanceof Error ? error.constructor.name : typeof error;
  log("error", { ...fields, errorClass });
}
