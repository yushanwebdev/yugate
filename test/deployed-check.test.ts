// Plan step 11: the parts of `check-001.sh --deployed` that need no network.
import { describe, expect, it } from "vitest";
import {
  addedOverheads, harnessPatterns, HARNESSES, judgeHarnesses, judgeProbe, listedAsConnected, median, needsSignIn, percentile, redactor, serverTiming, Verdicts,
} from "../scripts/check-001/deployed-lib.mjs";

const grant = (clientName: string, profile = "default", extra = {}) => ({
  clientName, status: "active", profile: { name: profile }, lastToolOkAt: 1, ...extra,
});

describe("deployed check", () => {
  it("[deployed-lib-percentile] p95 is the nearest rank, not an average", () => {
    const values = Array.from({ length: 200 }, (_, i) => i + 1);
    expect(percentile(values, 0.95)).toBe(190);
    expect(percentile([5, 1, 9], 0.95)).toBe(9);
    expect(percentile([7], 0.5)).toBe(7);
  });

  it("[deployed-lib-server-timing] added time needs both parts, in any order", () => {
    expect(serverTiming("total;dur=12.5, upstream;dur=10")).toEqual({ total: 12.5, upstream: 10 });
    expect(serverTiming("upstream;dur=1,total;dur=4")).toEqual({ total: 4, upstream: 1 });
    expect(serverTiming("total;dur=4")).toBeNull();
    expect(serverTiming("subtotal;dur=4, upstream;dur=1")).toBeNull();
    expect(serverTiming(null)).toBeNull();
  });

  it("[deployed-lib-added-overheads] a call's overhead is its wall time minus upstream minus the edge baselines around it", () => {
    expect(median([30, 10, 20])).toBe(20);
    // A constant 40 ms network and a constant 5 ms of gateway: the network cancels and 5 ms is what is left.
    const calls = Array.from({ length: 20 }, () => ({ wall: 40 + 5 + 100, upstream: 100 }));
    const baselines = Array.from({ length: 20 }, () => 40);
    expect(addedOverheads(calls, baselines)).toEqual(Array(20).fill(5));
    // The network gets slower by 30 ms half way: the baselines beside each call follow it, so the overhead stays 5 ms
    // (a single median over the run would report 35 ms for the slow half).
    const drift = Array.from({ length: 40 }, (_, i) => (i < 20 ? 40 : 70));
    const drifted = drift.map((network) => ({ wall: network + 5 + 100, upstream: 100 }));
    const added = addedOverheads(drifted, drift, 2);
    expect(Math.max(...added.slice(0, 17), ...added.slice(23))).toBe(5);
    expect(percentile(added, 0.95)).toBeLessThanOrEqual(35);
    // CPU the baseline never paid for shows: 12 ms on top of the same network.
    expect(addedOverheads([{ wall: 40 + 12 + 100, upstream: 100 }], [40])).toEqual([12]);
    expect(() => addedOverheads([{ wall: 1, upstream: 0 }], [])).toThrow(/one baseline for each call/);
    expect(() => addedOverheads([], [])).toThrow(/one baseline for each call/);
  });

  it("[deployed-lib-needs-signin] an ended admin session, no session and a stale passkey sign-in are told apart from other failures", () => {
    expect(needsSignIn("yugate grant revoke x failed: Your admin session has ended. Run: yugate login")).toBe(true);
    expect(needsSignIn("yugate grant list failed: Not signed in. Run: yugate login --url <gateway>")).toBe(true);
    expect(needsSignIn("failed: That change needs a passkey sign-in from the last 10 minutes. Run: yugate login")).toBe(true);
    expect(needsSignIn("yugate grant revoke x failed: There is no such grant. See: yugate grant list")).toBe(false);
    expect(needsSignIn("fetch failed (ECONNREFUSED)")).toBe(false);
    expect(needsSignIn(undefined)).toBe(false);
  });

  it("[deployed-lib-harnesses] each of the four harnesses needs an active grant for default and a successful call", () => {
    const grants = [
      grant("Claude Code"),
      grant("codex-mcp-client", "default", { lastToolOkAt: null }),
      grant("Claude", "work"),
      grant("Antigravity", "default", { status: "revoked" }),
    ];
    const [code, codex, desktop, anti] = judgeHarnesses(grants, HARNESSES, "default");
    expect(code).toMatchObject({ approved: true, toolOk: true });
    expect(codex).toMatchObject({ approved: true, toolOk: false });
    expect(desktop).toMatchObject({ approved: false });
    expect(desktop?.reason).toMatch(/not for the default profile/);
    expect(anti).toMatchObject({ approved: false });
    expect(anti?.reason).toMatch(/no active grant/);
  });

  it("[deployed-lib-harnesses] the owner's name patterns replace the defaults and a bad key is refused", () => {
    const custom = harnessPatterns('{"claude-desktop":"^Claude AI$"}');
    expect(judgeHarnesses([grant("Claude AI")], custom, "default")[2]).toMatchObject({ approved: true });
    expect(() => harnessPatterns('{"nope":"x"}')).toThrow(/unknown harness/);
    expect(harnessPatterns("")).toBe(HARNESSES);
  });

  it("[deployed-lib-probe] only a passing probe result with its fetch results counts", () => {
    const good = { probe: "yugate-egress-probe", doh: { ok: true }, nodeDns: { results: [] }, fetch: { results: [{}] } };
    expect(judgeProbe(good)).toBeNull();
    expect(judgeProbe({ ...good, doh: { ok: false } })).toMatch(/DoH/);
    expect(judgeProbe({ ...good, fetch: { results: [] } })).toMatch(/unguarded/);
    expect(judgeProbe({})).toMatch(/not an egress probe/);
    expect(judgeProbe(null)).toMatch(/not an egress probe/);
  });

  it("[deployed-lib-mcp-list] a harness list line must name the gateway and not report a problem", () => {
    expect(listedAsConnected("yugate: https://gate.example.com/mcp (HTTP) - ✓ Connected", "gate.example.com", "claude").ok).toBe(true);
    expect(listedAsConnected("yugate: https://gate.example.com/mcp - ⚠ Needs authentication", "gate.example.com", "claude").ok).toBe(false);
    expect(listedAsConnected("other: https://elsewhere/mcp - ✓ Connected", "gate.example.com", "claude").ok).toBe(false);
    expect(listedAsConnected("yugate  https://gate.example.com/mcp  enabled  OAuth", "gate.example.com", "codex").ok).toBe(true);
    expect(listedAsConnected("yugate  https://gate.example.com/mcp  enabled  Not logged in", "gate.example.com", "codex").ok).toBe(false);
  });

  it("[deployed-lib-redact] a secret never reaches the output, in the forms a URL or header holds it", () => {
    const r = redactor();
    r.add("s3cr3t-token-value");
    r.add("short");
    const text = `a s3cr3t-token-value b ${encodeURIComponent("s3cr3t-token-value")} c ${Buffer.from("s3cr3t-token-value").toString("base64")} short`;
    expect(r.clean(text)).toBe("a [redacted] b [redacted] c [redacted] short");
  });

  it("[deployed-lib-verdicts] a waiver covers a case that was not checked, never one that failed", () => {
    const v = new Verdicts(["deployed-cold-start", "deployed-limit"]);
    v.record("deployed-cold-start", "notchecked", "opt-in");
    v.record("deployed-limit", "fail", "too slow");
    v.record("deployed-ok", "pass");
    expect(v.rows.map((r) => r.status)).toEqual(["waived", "fail", "pass"]);
    expect(v.ok).toBe(false);
    expect(v.failed).toHaveLength(1);
    const w = new Verdicts(["deployed-cold-start", "deployed-typo"]);
    w.record("deployed-cold-start", "notchecked");
    expect(w.ok).toBe(true);
    expect(w.unknownWaivers).toEqual(["deployed-typo"]);
    const n = new Verdicts();
    n.record("deployed-x", "notchecked");
    expect(n.ok).toBe(false);
  });
});
