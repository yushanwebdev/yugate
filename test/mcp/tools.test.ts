import { describe, expect, it } from "vitest";
import { ERAS, withGateway, type Gw } from "./helpers";

const names = (tools: { name: string }[]) => tools.map((t) => t.name);

/** `work` = a + keyfix, `personal` = b + keyfix: one connection in two profiles. */
async function setup(gw: Gw) {
  const a = await gw.connect("a", { profiles: ["work"] });
  a.upstream.extraTools = ["a_only"];
  const b = await gw.connect("b", { profiles: ["personal"] });
  b.upstream.extraTools = ["b_only"];
  const keyfix = await gw.connect("keyfix", { profiles: ["work", "personal"] });
  return { a: a.upstream, b: b.upstream, keyfix: keyfix.upstream };
}

describe("tools/list and tools/call in every era (criteria 5, 8, 9)", () => {
  for (const era of ERAS) {
    it(`[mcp-list-profile-${era}] lists exactly the tools of the profile's connections, in a stable order`, async () => {
      await withGateway(async (gw) => {
        await setup(gw);
        const work = await gw.session(await gw.grant("work"), era);
        const personal = await gw.session(await gw.grant("personal"), era);
        const listed = names((await work.list()).tools);
        expect(listed.filter((n) => n.startsWith("a__")).length).toBe(7);
        expect(listed.filter((n) => n.startsWith("keyfix__")).length).toBe(6);
        expect(listed).toContain("a__a_only");
        expect(listed).not.toContain("b__b_only");
        expect(listed.every((n) => /^[A-Za-z0-9_-]{1,48}$/.test(n))).toBe(true);
        expect(listed).toEqual([...listed].sort());
        const other = names((await personal.list()).tools);
        expect(other).toContain("b__b_only");
        expect(other).not.toContain("a__a_only");
        expect(other.filter((n) => n.startsWith("keyfix__"))).toEqual(listed.filter((n) => n.startsWith("keyfix__")));
        expect(names((await work.list()).tools)).toEqual(listed);
      });
    });

    it(`[mcp-call-${era}] a call reaches its connection with that connection's key only`, async () => {
      await withGateway(async (gw) => {
        const { keyfix } = await setup(gw);
        const harness = await gw.session(await gw.grant("work"), era);
        const reply = await harness.call("keyfix__whoami");
        expect(reply.error).toBeUndefined();
        expect(reply.result?.structuredContent).toEqual({ account: "keyfix" });
        const calls = keyfix.requests.filter((r) => r.rpc === "tools/call");
        expect(calls).toHaveLength(1);
        expect(calls[0]?.tool).toBe("whoami");
        expect(calls[0]?.authorization).toBe(`Bearer ${keyfix.key}`);
        // No protocol session, in any era.
        expect(harness.headers.every((h) => !h.has("Mcp-Session-Id"))).toBe(true);
      });
    });

    it(`[mcp-call-outside-${era}] a tool of a connection outside the profile is refused and the upstream sees nothing`, async () => {
      await withGateway(async (gw) => {
        const { a, b } = await setup(gw);
        const harness = await gw.session(await gw.grant("personal"), era);
        await harness.list();
        const before = a.requests.length;
        const reply = await harness.call("a__a_only");
        expect(reply.error?.code).toBe(-32602);
        expect(a.requests.length).toBe(before);
        expect(a.requests).toHaveLength(0);
        // Its own connection works.
        expect((await harness.call("b__b_only")).result?.structuredContent).toEqual({ account: "keyfix", tool: "b_only" });
        expect(b.of("tools/call")).toHaveLength(1);
      });
    });

    it(`[mcp-call-removed-${era}] after a connection leaves the profile it is neither listed nor callable`, async () => {
      await withGateway(async (gw) => {
        const { keyfix } = await setup(gw);
        const harness = await gw.session(await gw.grant("personal"), era);
        expect(names((await harness.list()).tools).some((n) => n.startsWith("keyfix__"))).toBe(true);
        expect((await harness.call("keyfix__whoami")).result).toBeDefined();
        gw.owner.state.storage.sql.exec("DELETE FROM profile_connections WHERE profile_id = 'id-personal' AND connection_id = (SELECT id FROM connections WHERE label = 'keyfix')");
        const seen = keyfix.requests.length;
        expect(names((await harness.list()).tools).some((n) => n.startsWith("keyfix__"))).toBe(false);
        expect((await harness.call("keyfix__whoami")).error?.code).toBe(-32602);
        expect(keyfix.requests.length).toBe(seen);
        // Added back, it is listed and works again.
        gw.owner.state.storage.sql.exec("INSERT INTO profile_connections SELECT 'id-personal', id FROM connections WHERE label = 'keyfix'");
        expect(names((await harness.list()).tools).some((n) => n.startsWith("keyfix__"))).toBe(true);
        expect((await harness.call("keyfix__whoami")).result?.structuredContent).toEqual({ account: "keyfix" });
      });
    });
  }

  it("[mcp-list-private] on 2026-07-28 the list is marked cacheScope private with ttlMs 0", async () => {
    await withGateway(async (gw) => {
      await setup(gw);
      const modern = await gw.session(await gw.grant("work"), "2026-07-28");
      const { result } = await modern.list();
      expect(result.cacheScope).toBe("private");
      expect(result.ttlMs).toBe(0);
      expect(modern.lastText()).toContain('"cacheScope":"private"');
    });
  });

  it("[mcp-names-sticky] names stay when the upstream reorders its tools, and are stored", async () => {
    await withGateway(async (gw) => {
      const { keyfix } = await setup(gw);
      const harness = await gw.session(await gw.grant("work"), "2026-07-28");
      const first = names((await harness.list()).tools);
      keyfix.reverseOrder = true;
      keyfix.extraTools = ["a.b", "a_b"];
      const second = names((await harness.list()).tools);
      for (const name of first) expect(second).toContain(name);
      expect(second).toContain("keyfix__a_b");
      expect(second.filter((n) => n.startsWith("keyfix__a_b_")).length).toBe(1);
      keyfix.extraTools = ["a_b", "a.b"];
      keyfix.reverseOrder = false;
      expect(names((await harness.list()).tools)).toEqual(second);
      const stored = gw.rows<{ exposed_name: string }>("SELECT exposed_name FROM tool_catalog ORDER BY exposed_name");
      expect(stored.length).toBe(second.length);
    });
  });
});
