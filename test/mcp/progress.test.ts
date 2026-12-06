import { describe, expect, it } from "vitest";
import { withGateway } from "./helpers";

describe("upstream progress reaches only the call that caused it (criterion 9; R-G7)", () => {
  it("[mcp-progress-isolation] two concurrent slow calls each get only their own progress, under their own tokens", async () => {
    await withGateway(async (gw) => {
      const { upstream } = await gw.connect("keyfix");
      const harness = await gw.grant();
      const other = await gw.grant();
      await harness.rpc("tools/list");
      const gateA = upstream.gate("a");
      const gateB = upstream.gate("b");
      const slow = (h: typeof harness, id: number, tag: string, barrier: string, token?: string) =>
        h.rpc("tools/call", { name: "keyfix__slow", arguments: { tag, steps: 3, barrier }, ...(token ? { _meta: { progressToken: token } } : {}) }, { id });
      const a = slow(harness, 1, "AAA", "a", "harness-token-A");
      const b = slow(harness, 2, "BBB", "b", "harness-token-B");
      // A third call from another grant, which asked for no progress at all.
      const c = slow(other, 3, "CCC", "a");
      await gateA.reached;
      await gateB.reached;
      gateA.release();
      gateB.release();
      const [ra, rb, rc] = await Promise.all([a, b, c]);
      const progress = (r: Awaited<typeof a>) => r.messages.filter((m) => m.method === "notifications/progress");
      expect(progress(ra).map((m) => m.params.message)).toEqual(["AAA 1/3", "AAA 2/3", "AAA 3/3"]);
      expect(progress(rb).map((m) => m.params.message)).toEqual(["BBB 1/3", "BBB 2/3", "BBB 3/3"]);
      expect(progress(ra).every((m) => m.params.progressToken === "harness-token-A")).toBe(true);
      expect(progress(rb).every((m) => m.params.progressToken === "harness-token-B")).toBe(true);
      expect(progress(rc)).toEqual([]);
      expect(ra.final?.result?.structuredContent).toEqual({ account: "keyfix", tag: "AAA" });
      // Upstream saw a progress token of its own per invocation, never the harness's.
      const tokens = upstream.of("tools/call").map((r) => r.progressToken);
      expect(new Set(tokens).size).toBe(3);
      expect(tokens).not.toContain("harness-token-A");
      expect(tokens).not.toContain("harness-token-B");
    });
  });
});
