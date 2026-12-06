// ADR-0005: the guard is the global fetch once the Worker module is loaded; dev mapping is local only.
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { egressConfig } from "../../src/egress/config";
import { guardedFetch } from "../../src/egress/install";
import type { Env } from "../../src/env";
import worker from "../../src/worker";
import { ISSUER } from "../helpers";
import { codeOf, fakeNet, PUBLIC } from "./stubs";

const LOOPBACK = new URL("http://127.0.0.1:8787");
const MAP = JSON.stringify({ "https://keyfix.test": "http://127.0.0.1:9101" });
const DOH = "http://127.0.0.1:9100/dns-query";

describe("installation", () => {
  it("[egress-install] globalThis.fetch is the guard after module load", async () => {
    expect(typeof worker.fetch).toBe("function");
    expect(globalThis.fetch).toBe(guardedFetch);
    expect(await codeOf(fetch("https://127.0.0.1/"))).toBe("ip_literal");
    expect(await codeOf(fetch("http://example.com/"))).toBe("scheme");
    expect(await codeOf(fetch(new URL(`${env.YUGATE_ISSUER}/mcp`)))).toBe("own_host");
    expect(await codeOf(fetch("https://example.com/", { method: "POST" }))).toBe("method");
  });
});

describe("dev mapping", () => {
  it("[egress-dev-config] is honoured only with a loopback issuer", () => {
    const set = { YUGATE_DEV_ORIGINS: MAP, YUGATE_DEV_DOH_URL: DOH };
    expect(egressConfig(set, LOOPBACK)).toEqual({ dohUrl: DOH, devOrigins: new Map([["https://keyfix.test", "http://127.0.0.1:9101"]]) });
    expect(egressConfig({}, new URL(ISSUER))).toEqual({ dohUrl: "https://cloudflare-dns.com/dns-query", devOrigins: new Map() });
    expect(egressConfig({ YUGATE_DEV_ORIGINS: MAP }, new URL(ISSUER))).toBeNull();
    expect(egressConfig({ YUGATE_DEV_DOH_URL: DOH }, new URL(ISSUER))).toBeNull();
  });

  it.each([
    ["not JSON", { YUGATE_DEV_ORIGINS: "{" }],
    ["not an object", { YUGATE_DEV_ORIGINS: "[1]" }],
    ["a real domain", { YUGATE_DEV_ORIGINS: '{"https://github.com":"http://127.0.0.1:1"}' }],
    ["a path, not an origin", { YUGATE_DEV_ORIGINS: '{"https://a.test/x":"http://127.0.0.1:1"}' }],
    ["http key", { YUGATE_DEV_ORIGINS: '{"http://a.test":"http://127.0.0.1:1"}' }],
    ["non-loopback target", { YUGATE_DEV_ORIGINS: '{"https://a.test":"http://10.0.0.1:1"}' }],
    ["non-loopback DoH", { YUGATE_DEV_DOH_URL: "https://dns.example/dns-query" }],
  ])("[egress-dev-config] refuses %s", (_label, set) => {
    expect(egressConfig(set, LOOPBACK)).toBeNull();
  });

  it("[egress-dev-500] with a non-loopback issuer and a mapping set, every request gets 500", async () => {
    let woke = 0;
    const bad = {
      ...(env as unknown as Env),
      YUGATE_ISSUER: ISSUER,
      YUGATE_DEV_ORIGINS: MAP,
      GATEWAY: { idFromName: () => ++woke } as unknown as Env["GATEWAY"],
    };
    for (const path of ["/.well-known/oauth-authorization-server", "/mcp", "/nothing"]) {
      expect((await worker.fetch(new Request(ISSUER + path), bad)).status).toBe(500);
    }
    expect(woke).toBe(0);
  });

  it("[egress-dev-map] a mapped origin keeps the name and address rules, then goes to loopback", async () => {
    const net = fakeNet({ "private.test": { a: ["10.0.0.1"] }, "keyfix.test": { a: [PUBLIC] } });
    const devOrigins = new Map([
      ["https://keyfix.test", "http://127.0.0.1:9101"],
      ["https://private.test", "http://127.0.0.1:9102"],
    ]);
    const guard = net.guard({ devOrigins });
    await guard.fetch("https://keyfix.test/a?b=1");
    expect(net.sent.map((r) => r.url)).toEqual(["http://127.0.0.1:9101/a?b=1"]);
    expect(net.lookups).toContain("A keyfix.test");
    expect(await codeOf(guard.fetch("https://private.test/"))).toBe("private_address");
    expect(await codeOf(guard.fetch("http://keyfix.test/"))).toBe("scheme");
    expect(await codeOf(guard.fetch("https://keyfix.test:9101/"))).toBe("port");
    expect(await codeOf(guard.fetch("http://127.0.0.1:9101/"))).toBe("scheme");
    expect(net.sent).toHaveLength(1);
  });

  it.each(["//elsewhere.test/x", "/\\elsewhere.test/x", "//elsewhere.test:9999/x?y=1", "/\\/elsewhere.test"])(
    "[egress-dev-map-authority] the path %s stays on the mapped fixture origin",
    async (path) => {
      const net = fakeNet({ "keyfix.test": { a: [PUBLIC] } });
      const guard = net.guard({ devOrigins: new Map([["https://keyfix.test", "http://127.0.0.1:9101"]]) });
      await guard.fetch(`https://keyfix.test${path}`);
      expect(net.sent).toHaveLength(1);
      expect(new URL(net.sent[0]!.url).origin).toBe("http://127.0.0.1:9101");
    },
  );
});
