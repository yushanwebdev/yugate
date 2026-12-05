// ADR-0005: the two policies, and that no credential follows a redirect (001 R-G1, R20).
import { describe, expect, it } from "vitest";
import { codeOf, fakeNet, type Handler } from "./stubs";

const KEYFIX = "https://keyfix.example";
const ELSEWHERE = "https://elsewhere.example";
const redirect = (status: number, location: string): Handler => () =>
  new Response(null, { status, headers: { Location: location } });
const hits = (net: ReturnType<typeof fakeNet>, origin: string) => net.sent.filter((r) => r.url.startsWith(origin));

describe("credentialed policy", () => {
  it.each([301, 302, 303, 307, 308])("[egress-redirect-credentialed] %s to another origin is an error and nothing reaches it", async (status) => {
    const net = fakeNet({}, { [KEYFIX]: redirect(status, `${ELSEWHERE}/steal`) });
    const send = net.guard().credentialed({ origin: KEYFIX }, "tool_call");
    const code = await codeOf(send(`${KEYFIX}/mcp`, { method: "POST", headers: { Authorization: "Bearer canary" }, body: "x" }));
    expect(code).toBe("redirect");
    expect(hits(net, KEYFIX)).toHaveLength(1);
    expect(hits(net, ELSEWHERE)).toEqual([]);
  });

  it("[egress-redirect-credentialed] a redirect on the same origin is an error too", async () => {
    const net = fakeNet({}, { [KEYFIX]: redirect(307, "/other") });
    const send = net.guard().credentialed({ origin: KEYFIX }, "token");
    expect(await codeOf(send(`${KEYFIX}/token`, { method: "POST" }))).toBe("redirect");
    expect(net.sent).toHaveLength(1);
  });

  it("[egress-destination] sends only to the recorded origin or token endpoint", async () => {
    const net = fakeNet();
    const guard = net.guard();
    const toOrigin = guard.credentialed({ origin: KEYFIX }, "tool_call");
    expect(await codeOf(toOrigin(`${ELSEWHERE}/mcp`, { method: "POST" }))).toBe("destination");
    const toEndpoint = guard.credentialed({ url: `${KEYFIX}/token` }, "token");
    expect(await codeOf(toEndpoint(`${KEYFIX}/token2`, { method: "POST" }))).toBe("destination");
    expect(await codeOf(toEndpoint(`${KEYFIX}/token?x=1`, { method: "POST" }))).toBe("destination");
    expect(net.sent).toEqual([]);

    await toEndpoint(`${KEYFIX}/token`, { method: "POST", headers: { Authorization: "Basic abc" }, body: "grant_type=refresh_token" });
    await toOrigin(`${KEYFIX}/mcp`, { method: "POST", headers: { "x-api-key": "k" }, body: "{}" });
    expect(net.sent.map((r) => [r.method, r.redirect, r.headers.get("Authorization") ?? r.headers.get("x-api-key")])).toEqual([
      ["POST", "manual", "Basic abc"],
      ["POST", "manual", "k"],
    ]);
    expect(await net.sent[0]?.text()).toBe("grant_type=refresh_token");
  });
});

describe("anonymous policy", () => {
  it.each([301, 302, 303, 307, 308])("[egress-redirect-anonymous] follows %s to another origin with no credential header", async (status) => {
    const net = fakeNet({}, { [KEYFIX]: redirect(status, `${ELSEWHERE}/meta`), [ELSEWHERE]: () => new Response("document") });
    const response = await net.guard().fetch(`${KEYFIX}/.well-known/x`, {
      headers: { Accept: "application/json", "x-api-key": "canary", "MCP-Protocol-Version": "2026-07-28" },
    });
    expect(await response.text()).toBe("document");
    const [arrived] = hits(net, ELSEWHERE);
    expect(arrived?.url).toBe(`${ELSEWHERE}/meta`);
    expect(Object.fromEntries(arrived!.headers)).toEqual({ accept: "application/json", "mcp-protocol-version": "2026-07-28" });
  });

  it.each(["Authorization", "Cookie", "Proxy-Authorization"])("[egress-anonymous] refuses a request with a %s header", async (name) => {
    const net = fakeNet();
    expect(await codeOf(net.guard().fetch(KEYFIX, { headers: { [name]: "canary" } }))).toBe("credential_header");
    expect(await codeOf(net.guard().fetch(new Request(KEYFIX, { headers: { [name]: "canary" } })))).toBe("credential_header");
    expect(net.sent).toEqual([]);
  });

  it.each(["POST", "PUT", "DELETE", "HEAD"])("[egress-anonymous] refuses %s", async (method) => {
    const net = fakeNet();
    expect(await codeOf(net.guard().fetch(KEYFIX, { method }))).toBe("method");
    expect(net.sent).toEqual([]);
  });

  it("[egress-redirect-hops] follows at most 3 redirects", async () => {
    const chain = (n: number) => (request: Request) => {
      const step = Number(new URL(request.url).pathname.slice(1));
      return step < n ? new Response(null, { status: 302, headers: { Location: `/${step + 1}` } }) : new Response("end");
    };
    const three = fakeNet({}, { [KEYFIX]: chain(3) });
    expect(await (await three.guard().fetch(`${KEYFIX}/0`)).text()).toBe("end");
    const four = fakeNet({}, { [KEYFIX]: chain(4) });
    expect(await codeOf(four.guard().fetch(`${KEYFIX}/0`))).toBe("too_many_redirects");
    expect(four.sent).toHaveLength(4);
  });

  it.each([
    ["an IP literal", "https://127.0.0.1/", "ip_literal"],
    ["plain http", "http://elsewhere.example/", "scheme"],
    ["another port", "https://elsewhere.example:8443/", "port"],
    ["a private name", "https://private.example/", "private_address"],
    [".internal", "https://db.internal/", "special_name"],
    ["nothing", "", "bad_redirect"],
  ])("[egress-redirect-refused] refuses a redirect to %s at that hop", async (_label, location, code) => {
    const headers: HeadersInit = location ? { Location: location } : {};
    const net = fakeNet({ "private.example": { a: ["10.0.0.1"] } }, { [KEYFIX]: () => new Response(null, { status: 302, headers }) });
    expect(await codeOf(net.guard().fetch(KEYFIX))).toBe(code);
    expect(net.sent.map((r) => new URL(r.url).origin)).toEqual([KEYFIX]);
  });

  it("[egress-redirect-mode] a caller asking for manual or error gets no following", async () => {
    const net = fakeNet({}, { [KEYFIX]: redirect(302, `${ELSEWHERE}/`) });
    expect((await net.guard().fetch(KEYFIX, { redirect: "manual" })).status).toBe(302);
    expect(await codeOf(net.guard().fetch(new Request(KEYFIX, { redirect: "manual" })).then((r) => Promise.reject(new Error(String(r.status)))))).toBe("Error: 302");
    expect(hits(net, ELSEWHERE)).toEqual([]);
  });

  it("[egress-doh-url] only a plain GET of the fixed DoH URL skips the lookup", async () => {
    const net = fakeNet();
    await net.guard().fetch("https://cloudflare-dns.com/dns-query?name=a.example&type=A", { headers: { Accept: "application/dns-json" } });
    expect(net.lookups).toEqual(["A a.example"]);
    expect(await codeOf(net.guard().fetch("https://cloudflare-dns.com/dns-query", { method: "POST" }))).toBe("method");
    await net.guard().fetch("https://cloudflare-dns.com/other");
    expect(net.lookups).toContain("A cloudflare-dns.com");
  });
});
