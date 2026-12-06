import { describe, expect, it } from "vitest";
import { mapLimit, Semaphore } from "../../src/mcp/limits";
import { ERAS, withGateway } from "./helpers";
import { FakeUpstream } from "./upstream";

describe("budgets and the catalog cache (ADR-0010, criterion 8)", () => {
  it("[mcp-limits-unit] a semaphore and mapLimit never run more than their limit", async () => {
    let running = 0;
    let most = 0;
    const work = async () => {
      most = Math.max(most, ++running);
      await new Promise((resolve) => setTimeout(resolve, 5));
      running--;
    };
    const semaphore = new Semaphore(4);
    await Promise.all(Array.from({ length: 20 }, () => semaphore.run(work)));
    expect(most).toBe(4);
    most = 0;
    const out = await mapLimit(Array.from({ length: 30 }, (_, i) => i), 12, async (i) => (await work(), i * 2));
    expect(most).toBe(12);
    expect(out).toEqual(Array.from({ length: 30 }, (_, i) => i * 2));
  });

  it("[mcp-cold-budget] at most 4 catalogs are fetched from upstreams at once, and every connection is listed", async () => {
    await withGateway(async (gw) => {
      let running = 0;
      let most = 0;
      for (let i = 0; i < 14; i++) {
        const fake = new FakeUpstream(`canary-key-${i}`);
        fake.onList = async () => {
          most = Math.max(most, ++running);
          await new Promise((resolve) => setTimeout(resolve, 15));
          running--;
        };
        await gw.connect(`c${i}`, { upstream: fake });
      }
      const session = await gw.session(await gw.grant(), "2026-07-28");
      const { tools } = await session.list();
      expect(new Set(tools.map((t) => t.name.split("__")[0])).size).toBe(14);
      expect(most).toBe(4);
    });
  });

  it("[mcp-calls-budget] the 33rd call in flight is refused at once; the 32 finish", async () => {
    await withGateway(async (gw) => {
      const { upstream } = await gw.connect("keyfix");
      const harness = await gw.grant();
      await harness.rpc("tools/list");
      const gate = upstream.gate("budget");
      const slow = (id: number) =>
        harness.rpc("tools/call", { name: "keyfix__slow", arguments: { tag: `t${id}`, steps: 2, barrier: "budget" } }, { id });
      const first = Array.from({ length: 32 }, (_, i) => slow(i + 1));
      for (let i = 0; i < 200 && upstream.of("tools/call").length < 32; i++) await new Promise((r) => setTimeout(r, 10));
      expect(upstream.of("tools/call").length).toBe(32);
      const extra = await slow(33);
      expect(extra.final?.result?.isError).toBe(true);
      expect(JSON.stringify(extra.final?.result)).toContain("busy");
      expect(upstream.of("tools/call").length).toBe(32);
      gate.release();
      const done = await Promise.all(first);
      expect(done.every((r) => r.final?.result?.structuredContent !== undefined)).toBe(true);
      // The slots are free again.
      expect((await harness.rpc("tools/call", { name: "keyfix__whoami", arguments: {} }, { id: 40 })).final?.result?.isError).toBeUndefined();
    });
  });

  it("[mcp-catalog-ttl] a list is served from memory for the upstream's ttlMs, 60 s when it gives none, and asked again when it is 0", async () => {
    await withGateway(async (gw) => {
      const { upstream } = await gw.connect("keyfix");
      const session = await gw.session(await gw.grant(), "2025-11-25");
      upstream.ttlMs = 60_000;
      await session.list();
      await session.list();
      expect(upstream.of("tools/list").length).toBe(1);
      upstream.ttlMs = 0;
      gw.owner.instance.mcp.catalogs.clear();
      await session.list();
      await session.list();
      expect(upstream.of("tools/list").length).toBe(3);
      // An upstream of the 2025 era gives no ttlMs.
      upstream.legacyOnly = true;
      upstream.stripTtl = true;
      gw.owner.instance.mcp.catalogs.clear();
      gw.owner.instance.mcp.clients.clear();
      await session.list();
      await session.list();
      expect(upstream.of("tools/list").length).toBe(4);
      const held = gw.owner.instance.mcp.catalogs.values().next().value;
      expect((held?.expiresAt ?? 0) - Date.now()).toBeGreaterThan(55_000);
      expect((held?.expiresAt ?? 0) - Date.now()).toBeLessThanOrEqual(60_000);
    });
  });

  it("[mcp-catalog-stale] when the upstream fails, the last good catalog is served for 24 hours, then the connection is left out and logged", async () => {
    const { sink } = await import("../../src/log/logger");
    await withGateway(async (gw) => {
      const { upstream } = await gw.connect("keyfix");
      const lines: string[] = [];
      const original = sink.write;
      sink.write = (line) => void lines.push(line);
      try {
        const session = await gw.session(await gw.grant(), "2026-07-28");
        const good = (await session.list()).tools.map((t) => t.name);
        expect(good.length).toBeGreaterThan(0);
        upstream.failList = 500;
        const mcp = gw.owner.instance.mcp;
        mcp.catalogs.clear();
        mcp.clients.clear();
        expect((await session.list()).tools.map((t) => t.name)).toEqual(good);
        expect(lines.some((l) => l.includes("catalog_failed"))).toBe(true);
        // A day and an hour later it is not served any more.
        gw.owner.state.storage.sql.exec("UPDATE tool_catalog SET fetched_at = fetched_at - ?", 25 * 3600_000);
        mcp.catalogs.clear();
        mcp.clients.clear();
        expect((await session.list()).tools).toEqual([]);
        expect(lines.filter((l) => l.includes("catalog_failed")).length).toBeGreaterThan(1);
        // Back up: listed again, with the names it had.
        upstream.failList = null;
        mcp.catalogs.clear();
        expect((await session.list()).tools.map((t) => t.name)).toEqual(good);
      } finally {
        sink.write = original;
      }
    });
  });

  it("[mcp-caps-recorded] each 2025-era initialize is recorded per grant: revision and URL-mode elicitation", async () => {
    await withGateway(async (gw) => {
      await gw.connect("keyfix");
      const harness = await gw.grant();
      const caps = () => gw.rows<{ protocol_version: string; url_elicitation: number }>("SELECT protocol_version, url_elicitation FROM client_caps WHERE grant_id = ?", harness.grantId);
      expect(caps()).toEqual([]);
      await gw.session(harness, "2026-07-28");
      expect(caps()).toEqual([]);
      await gw.session(harness, "2025-11-25", { urlElicitation: true });
      expect(caps()).toEqual([{ protocol_version: "2025-11-25", url_elicitation: 1 }]);
      await gw.session(harness, "2025-06-18");
      expect(caps()).toEqual([{ protocol_version: "2025-06-18", url_elicitation: 0 }]);
      for (const era of ERAS) expect(await gw.session(harness, era)).toBeDefined();
    });
  });

  it("[mcp-timing] Server-Timing is on JSON responses, with total and upstream, and not on a stream", async () => {
    await withGateway(async (gw) => {
      const { upstream } = await gw.connect("keyfix");
      const harness = await gw.grant();
      const list = await harness.rpc("tools/list");
      const metaKey = "io.modelcontextprotocol/protocolVersion";
      void metaKey;
      const timing = (reply: { headers: Headers }) => reply.headers.get("Server-Timing");
      const modern = await gw.session(harness, "2026-07-28");
      const called = await modern.call("keyfix__whoami");
      expect(called.result).toBeDefined();
      const jsonCall = modern.headers.at(-1);
      expect(jsonCall?.get("Content-Type")).toContain("application/json");
      expect(jsonCall?.get("Server-Timing")).toMatch(/^total;dur=\d+, upstream;dur=\d+$/);
      // A stream carries none.
      await modern.call("keyfix__slow", { tag: "s", steps: 2 }, { onprogress: () => {} });
      const streamed = modern.headers.at(-1);
      expect(streamed?.get("Content-Type")).toContain("text/event-stream");
      expect(streamed?.has("Server-Timing")).toBe(false);
      // Every legacy reply is either JSON with timing or a stream without it.
      for (const reply of [list]) {
        const json = (reply.headers.get("Content-Type") ?? "").includes("application/json");
        expect(json ? timing(reply) !== null : timing(reply) === null).toBe(true);
      }
      expect(upstream.of("tools/call").length).toBe(2);
    });
  });
});
