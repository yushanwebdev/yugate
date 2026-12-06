// The parts of `check-001.sh --deployed` that need no network: statistics, Server-Timing, judging the grant list,
// the saved egress probe, the saved `mcp list` output, redaction and the verdicts. Tested in test/deployed-check.test.ts.

import { Buffer } from "node:buffer";

/** Nearest rank, as the local latency guard computes it. */
export function percentile(values, p) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.max(0, Math.ceil(sorted.length * p) - 1)];
}

export function median(values) {
  return percentile(values, 0.5);
}

/**
 * Wall time added by the gateway per call: each call's wall time minus the upstream's own time (Server-Timing
 * `upstream`) minus the median of the edge-baseline requests around it (`radius` either side), so that drift of the
 * network between the first call and the last cancels. `calls[i]` was sent right after `baselines[i]`.
 */
export function addedOverheads(calls, baselines, radius = 5) {
  if (calls.length !== baselines.length || calls.length === 0) throw new Error("one baseline for each call is needed");
  return calls.map((call, i) => {
    const near = baselines.slice(Math.max(0, i - radius), i + radius + 1);
    return call.wall - call.upstream - median(near);
  });
}

/** Whether a message of the command line says the owner has to sign in again before it can do that. */
export function needsSignIn(message) {
  return /admin session has ended|Not signed in|passkey sign-in from the last/i.test(message ?? "");
}

/** `total;dur=3, upstream;dur=1.5` as numbers, or null when either is missing. */
export function serverTiming(header) {
  const total = /(?:^|[ ,])total;dur=(\d+(?:\.\d+)?)/.exec(header ?? "")?.[1];
  const upstream = /(?:^|[ ,])upstream;dur=(\d+(?:\.\d+)?)/.exec(header ?? "")?.[1];
  return total === undefined || upstream === undefined ? null : { total: Number(total), upstream: Number(upstream) };
}

/** The four target harnesses of criterion 12 and the names they are expected to register under. Self-declared, so
 * a hint for the owner's eyes, not proof of who connected; `DEPLOYED_HARNESS_NAMES` replaces them. */
export const HARNESSES = [
  { key: "claude-code", label: "Claude Code", pattern: /claude[ _-]?code/i },
  { key: "codex-cli", label: "Codex CLI", pattern: /codex/i },
  { key: "claude-desktop", label: "Claude Desktop", pattern: /^claude(?:[ _-]?desktop)?$/i },
  { key: "antigravity", label: "Antigravity", pattern: /antigravity/i },
];

/** `{"claude-code": "regex", ...}` over the defaults; an unknown key or a bad pattern throws. */
export function harnessPatterns(json) {
  if (!json) return HARNESSES;
  const given = JSON.parse(json);
  const keys = new Set(HARNESSES.map((h) => h.key));
  for (const key of Object.keys(given)) if (!keys.has(key)) throw new Error(`DEPLOYED_HARNESS_NAMES: unknown harness ${key}`);
  return HARNESSES.map((h) => (given[h.key] ? { ...h, pattern: new RegExp(given[h.key], "i") } : h));
}

/** Per harness: an active grant for `profile` whose client name matches. `toolOk` adds a successful tool call. */
export function judgeHarnesses(grants, harnesses, profile) {
  return harnesses.map((harness) => {
    const named = grants.filter((g) => g.status === "active" && harness.pattern.test(g.clientName ?? ""));
    const approved = named.filter((g) => g.profile?.name === profile);
    if (named.length === 0) return { harness, approved: false, toolOk: false, reason: `no active grant whose client name matches ${harness.pattern}` };
    if (approved.length === 0) return { harness, approved: false, toolOk: false, reason: `active, but not for the ${profile} profile (${named.map((g) => g.profile?.name).join(", ")})` };
    const toolOk = approved.some((g) => g.lastToolOkAt !== null && g.lastToolOkAt !== undefined);
    return { harness, approved: true, toolOk, grant: approved[0], reason: toolOk ? "" : "approved, but no successful tool call recorded yet" };
  });
}

/** The saved result of scripts/egress-probe/run.mjs: its DoH check passed and it holds what the other checks read. */
export function judgeProbe(result) {
  if (!result || result.probe !== "yugate-egress-probe") return "not an egress probe result";
  if (result.doh?.ok !== true) return "the probe's DoH check did not pass";
  if (!Array.isArray(result.fetch?.results) || result.fetch.results.length === 0) return "the probe recorded no unguarded fetches";
  if (!Array.isArray(result.nodeDns?.results)) return "the probe recorded no node:dns result";
  return null;
}

/** Whether a line of `claude mcp list` or `codex mcp list` for this gateway reads as connected. */
export function listedAsConnected(output, hostname, tool) {
  const line = output.split("\n").find((l) => l.includes(hostname));
  if (!line) return { ok: false, line: null, reason: `no line names ${hostname}` };
  if (/needs auth|not logged in|failed|error|unsupported|disabled/i.test(line)) return { ok: false, line, reason: "the line reports a problem" };
  if (tool === "claude" && !/connected/i.test(line)) return { ok: false, line, reason: "the line does not say Connected" };
  return { ok: true, line, reason: "" };
}

/** Replaces every given secret (and its URL-encoded form) in text. Secrets shorter than 8 characters are ignored. */
export function redactor() {
  const secrets = new Set();
  const forms = (value) => [value, encodeURIComponent(value), Buffer.from(value).toString("base64")];
  return {
    add(value) {
      if (typeof value === "string" && value.length >= 8) for (const form of forms(value)) secrets.add(form);
    },
    clean(text) {
      let out = String(text);
      for (const secret of secrets) out = out.split(secret).join("[redacted]");
      return out;
    },
  };
}

export class NotChecked extends Error {}

/** Collects verdicts. A NOT CHECKED case can be waived by name; a failure cannot. */
export class Verdicts {
  constructor(waived = []) {
    this.waived = new Set(waived);
    this.rows = [];
  }

  record(id, status, detail = "") {
    const waived = status === "notchecked" && this.waived.has(id);
    this.rows.push({ id, status: waived ? "waived" : status, detail });
    return this.rows.at(-1);
  }

  get unknownWaivers() {
    return [...this.waived].filter((id) => !this.rows.some((r) => r.id === id));
  }

  get failed() {
    return this.rows.filter((r) => r.status === "fail");
  }

  get notChecked() {
    return this.rows.filter((r) => r.status === "notchecked");
  }

  get ok() {
    return this.failed.length === 0 && this.notChecked.length === 0;
  }
}

/**
 * A stateless 2026-07-28 request, the era that answers a plain `Accept: application/json` with a complete JSON body
 * (and so with Server-Timing). Headers and `_meta` as test/e2e/signal/run.mjs sends them.
 */
export function modernRequest(method, params, id) {
  const meta = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": { name: "yugate-check-001", version: "1.0.0" },
    "io.modelcontextprotocol/clientCapabilities": {},
  };
  return {
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      "MCP-Protocol-Version": "2026-07-28",
      "Mcp-Method": method,
      ...(params?.name ? { "Mcp-Name": params.name } : {}),
    },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params: { ...params, _meta: meta } }),
  };
}
