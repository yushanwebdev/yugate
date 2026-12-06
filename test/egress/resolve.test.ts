// ADR-0005: the DoH client, its cache, and the node:dns backend behind the same interface.
import { describe, expect, it } from "vitest";
import { cachedResolver, dohResolver, nodeResolver, type Resolver } from "../../src/egress/resolve";
import { codeOf, fakeNet, PUBLIC } from "./stubs";

function counted(ttl: number | (() => never)) {
  const asked: string[] = [];
  const resolver: Resolver = async (name) => {
    asked.push(name);
    if (typeof ttl === "function") return ttl();
    return { addresses: [PUBLIC], names: [], ttl };
  };
  return { asked, resolver };
}

describe("DoH client", () => {
  it("[egress-doh-client] asks the fixed URL without credentials and without following redirects", async () => {
    const seen: Request[] = [];
    const resolve = dohResolver(async (request) => {
      seen.push(request);
      return Response.json({ Status: 0, Answer: [{ name: "a.example", type: 1, TTL: 90, data: PUBLIC }, { name: "a.example", type: 46, TTL: 1, data: "sig" }] });
    });
    expect(await resolve("a.example")).toEqual({ addresses: [PUBLIC, PUBLIC], names: ["a.example", "a.example"], ttl: 90 });
    expect(seen.map((r) => [r.url, r.method, r.redirect, Object.fromEntries(r.headers)])).toEqual(
      ["A", "AAAA"].map((type) => [`https://cloudflare-dns.com/dns-query?name=a.example&type=${type}`, "GET", "manual", { accept: "application/dns-json" }]),
    );
  });

  it("[egress-doh-client] gives up after its timeout", async () => {
    const net = fakeNet();
    const hung = dohResolver(() => new Promise<Response>(() => {}), { timeoutMs: 50 });
    expect(await codeOf(net.guard({ resolver: hung }).fetch("https://a.example/"))).toBe("dns_failed");
    expect(net.sent).toEqual([]);
  });
});

describe("DoH cache", () => {
  it("[egress-cache] keeps an answer for min(TTL, 300 s)", async () => {
    for (const [ttl, lifetime] of [[60, 60], [3600, 300]] as const) {
      let now = 0;
      const { asked, resolver } = counted(ttl);
      const cached = cachedResolver(resolver, { now: () => now });
      await cached("a.example");
      now = lifetime * 1000 - 1;
      await cached("a.example");
      expect(asked).toHaveLength(1);
      now = lifetime * 1000;
      await cached("a.example");
      expect(asked).toHaveLength(2);
    }
  });

  it("[egress-cache] caches neither TTL 0 nor errors", async () => {
    const zero = counted(0);
    const cached = cachedResolver(zero.resolver);
    await cached("a.example");
    await cached("a.example");
    expect(zero.asked).toHaveLength(2);

    const failing = counted(() => {
      throw new Error("down");
    });
    const second = cachedResolver(failing.resolver);
    await second("a.example").catch(() => {});
    await second("a.example").catch(() => {});
    expect(failing.asked).toHaveLength(2);
  });

  it("[egress-cache] holds 512 names, dropping the least recently used", async () => {
    const { asked, resolver } = counted(300);
    const cached = cachedResolver(resolver);
    for (let i = 0; i < 512; i++) await cached(`n${i}.example`);
    await cached("n0.example");
    await cached("n512.example");
    asked.length = 0;
    await cached("n0.example");
    expect(asked).toEqual([]);
    await cached("n1.example");
    expect(asked).toEqual(["n1.example"]);
  });
});

const noData = () => Promise.reject(Object.assign(new Error("ENODATA"), { code: "ENODATA" }));

describe("node:dns backend", () => {
  it("[egress-node-dns] gives addresses, the CNAME chain and the lowest TTL", async () => {
    const chain: Record<string, string> = { "a.example": "b.example", "b.example": "c.local" };
    const resolve = nodeResolver({
      resolve4: async () => [{ address: PUBLIC, ttl: 90 }],
      resolve6: async () => [{ address: "2606:4700::1", ttl: 30 }],
      resolveCname: async (name) => (chain[name] ? [chain[name]] : noData()),
    });
    expect(await resolve("a.example")).toEqual({ addresses: [PUBLIC, "2606:4700::1"], names: ["b.example", "c.local"], ttl: 30 });
    const net = fakeNet();
    expect(await codeOf(net.guard({ resolver: resolve }).fetch("https://a.example/"))).toBe("special_name");
    expect(net.sent).toEqual([]);
  });

  it("[egress-node-dns] accepts a missing family, and fails closed on every other error", async () => {
    const fail = () => Promise.reject(Object.assign(new Error("ESERVFAIL"), { code: "ESERVFAIL" }));
    const only4 = { resolve4: async () => [{ address: PUBLIC, ttl: 5 }], resolve6: noData, resolveCname: noData };
    expect((await nodeResolver(only4)("a.example")).addresses).toEqual([PUBLIC]);
    for (const dns of [
      { ...only4, resolve6: fail },
      { ...only4, resolveCname: fail },
      { ...only4, resolve4: noData },
      { ...only4, resolveCname: async (name: string) => [`x${name}`] },
    ]) {
      expect(await codeOf(nodeResolver(dns)("a.example"))).toBe("dns_failed");
    }
  });

  it("[egress-node-dns] the platform's node:dns goes through the guard without recursing", async () => {
    // workerd implements node:dns with the global fetch against the same DoH URL.
    const net = fakeNet();
    const original = globalThis.fetch;
    const guard = net.guard({ resolver: nodeResolver() });
    globalThis.fetch = guard.fetch;
    try {
      // The stub is not a complete DoH answer for workerd, so only the requests matter here.
      await codeOf(nodeResolver()("a.example"));
    } finally {
      globalThis.fetch = original;
    }
    expect(net.lookups.length).toBeGreaterThan(0);
    expect(net.lookups.every((l) => l.endsWith(" a.example"))).toBe(true);
  });
});
