// Adapter contract (ADR-0001): the four methods workers-oauth-provider 1.4.0 calls on OAUTH_KV.
import { describe, expect, it } from "vitest";
import { migrate } from "../src/db/migrate";
import { SqliteKV } from "../src/db/oauth-kv";
import { inGateway } from "./helpers";

function withKv(fn: (kv: SqliteKV, clock: { now: number }) => Promise<void>) {
  return inGateway(crypto.randomUUID(), async (_instance, state) => {
    migrate(state.storage);
    const clock = { now: 1_000_000 };
    await fn(new SqliteKV(state.storage.sql, () => clock.now), clock);
  });
}

describe("oauth_kv adapter", () => {
  it("[kv-get] gets text and JSON, overwrites, deletes, and returns null for a missing key", () =>
    withKv(async (kv) => {
      expect(await kv.get("a")).toBeNull();
      await kv.put("a", '{"n":1}');
      expect(await kv.get("a")).toBe('{"n":1}');
      expect(await kv.get("a", { type: "json" })).toEqual({ n: 1 });
      expect(await kv.get("a", "json")).toEqual({ n: 1 });
      await kv.put("a", '{"n":2}');
      expect(await kv.get("a", { type: "json" })).toEqual({ n: 2 });
      await kv.delete("a");
      await kv.delete("a");
      expect(await kv.get("a")).toBeNull();
    }));

  it("[kv-expiry] honours absolute expiration and relative expirationTtl", () =>
    withKv(async (kv, clock) => {
      await kv.put("abs", "1", { expiration: clock.now + 100 });
      await kv.put("rel", "1", { expirationTtl: 200 });
      await kv.put("forever", "1");
      expect((await kv.list()).keys).toEqual([
        { name: "abs", expiration: clock.now + 100 },
        { name: "forever" },
        { name: "rel", expiration: clock.now + 200 },
      ]);
      clock.now += 99;
      expect(await kv.get("abs")).toBe("1");
      clock.now += 1;
      expect(await kv.get("abs")).toBeNull();
      expect(await kv.get("rel")).toBe("1");
      clock.now += 100;
      expect(await kv.get("rel")).toBeNull();
      expect((await kv.list()).keys).toEqual([{ name: "forever" }]);
    }));

  it("[kv-metadata] returns metadata from list and drops it on a put without metadata", () =>
    withKv(async (kv) => {
      const metadata = { clientId: "c", resource: ["r"], n: 1 };
      await kv.put("grant:owner:x", "{}", { metadata });
      expect((await kv.list({ prefix: "grant:" })).keys).toEqual([{ name: "grant:owner:x", metadata }]);
      await kv.put("grant:owner:x", "{}");
      expect((await kv.list({ prefix: "grant:" })).keys).toEqual([{ name: "grant:owner:x" }]);
    }));

  it("[kv-paging] pages past 1,000 keys by prefix, limit and cursor", () =>
    withKv(async (kv) => {
      for (let i = 0; i < 2345; i++) await kv.put(`token:owner:g:${String(i).padStart(5, "0")}`, "1");
      await kv.put("token:owner:h:0", "1");
      await kv.put("tokem", "1");
      await kv.put("token;", "1");
      const names: string[] = [];
      const sizes: number[] = [];
      let cursor: string | undefined;
      do {
        const page = await kv.list({ prefix: "token:owner:g:", cursor });
        names.push(...page.keys.map((k) => k.name));
        sizes.push(page.keys.length);
        expect(page.list_complete).toBe(page.cursor === undefined);
        cursor = page.cursor;
      } while (cursor);
      expect(sizes).toEqual([1000, 1000, 345]);
      expect(new Set(names).size).toBe(2345);
      expect(names).toEqual([...names].sort());
      const small = await kv.list({ prefix: "token:owner:g:", limit: 2 });
      expect(small.keys.map((k) => k.name)).toEqual(["token:owner:g:00000", "token:owner:g:00001"]);
      expect(small.list_complete).toBe(false);
      const exact = await kv.list({ prefix: "token:owner:h:", limit: 1 });
      expect(exact.list_complete).toBe(true);
    }));

  it("[kv-unsupported] refuses a read type the library does not use", () =>
    withKv(async (kv) => {
      await kv.put("a", "1");
      await expect(kv.get("a", { type: "arrayBuffer" })).rejects.toThrow(/unsupported/i);
    }));
});
