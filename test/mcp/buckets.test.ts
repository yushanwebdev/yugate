import { describe, expect, it } from "vitest";
import { RateBuckets } from "../../src/mcp/buckets";
import { ISSUER, inGateway } from "../helpers";

describe("in-memory rate buckets (ADR-0010)", () => {
  it("[mcp-bucket-unit] a bucket allows its capacity, then says how long to wait, and refills", () => {
    const buckets = new RateBuckets(3, 60_000);
    const t0 = 1_000_000;
    expect([buckets.take("a", t0), buckets.take("a", t0), buckets.take("a", t0)]).toEqual([0, 0, 0]);
    const wait = buckets.take("a", t0);
    expect(wait).toBeGreaterThan(0);
    expect(wait).toBeLessThanOrEqual(20);
    // Another key is untouched; time gives tokens back.
    expect(buckets.take("b", t0)).toBe(0);
    expect(buckets.take("a", t0 + 21_000)).toBe(0);
    expect(buckets.take("a", t0 + 21_000)).toBeGreaterThan(0);
    // Memory is bounded.
    const small = new RateBuckets(1, 60_000, 100);
    for (let i = 0; i < 1000; i++) small.take(`k${i}`, t0);
    expect(small.size).toBeLessThanOrEqual(100);
  });

  it("[mcp-login-options-limit] /login/options is limited per client IP inside the object, and a refused request writes nothing", async () => {
    await inGateway(crypto.randomUUID(), async (instance, state) => {
      const post = (ip: string) =>
        instance.fetch(
          new Request(`${ISSUER}/login/options`, {
            method: "POST",
            headers: { Origin: ISSUER, "CF-Connecting-IP": ip, "Content-Type": "application/json" },
            body: "{}",
          }),
        );
      const count = () => state.storage.sql.exec<{ n: number }>("SELECT count(*) AS n FROM challenges").one().n;
      const statuses: number[] = [];
      for (let i = 0; i < 40; i++) statuses.push((await post("203.0.113.9")).status);
      expect(statuses.every((s) => s !== 429)).toBe(true);
      const written = count();
      for (let i = 0; i < 5; i++) {
        const refused = await post("203.0.113.9");
        expect(refused.status).toBe(429);
        expect(Number(refused.headers.get("Retry-After"))).toBeGreaterThan(0);
      }
      expect(count()).toBe(written);
      expect((await post("203.0.113.10")).status).not.toBe(429);
    });
  });
});
