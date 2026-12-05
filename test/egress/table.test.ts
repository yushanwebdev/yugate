// ADR-0005: which URLs and DNS answers are refused. A refused case makes no request to its target.
import { describe, expect, it } from "vitest";
import { codeOf, fakeNet, PUBLIC, type Zone } from "./stubs";

const REFUSED_URLS: [string, string, string][] = [
  ["plain http", "http://public.example/", "scheme"],
  ["ftp", "ftp://public.example/", "scheme"],
  ["data URL", "data:text/plain,hi", "scheme"],
  ["port 8443", "https://public.example:8443/", "port"],
  ["port 80", "https://public.example:80/", "port"],
  ["port 22", "https://public.example:22/", "port"],
  ["username", "https://user@public.example/", "userinfo"],
  ["password", "https://:pw@public.example/", "userinfo"],
  ["IPv4 literal", `https://${PUBLIC}/`, "ip_literal"],
  ["loopback literal", "https://127.0.0.1/", "ip_literal"],
  ["short loopback", "https://127.1/", "ip_literal"],
  ["decimal IPv4", "https://2130706433/", "ip_literal"],
  ["hex IPv4", "https://0x7f.0.0.1/", "ip_literal"],
  ["octal IPv4", "https://0177.0.0.1/", "ip_literal"],
  ["metadata literal", "https://169.254.169.254/latest/", "ip_literal"],
  ["IPv6 loopback literal", "https://[::1]/", "ip_literal"],
  ["IPv6 public literal", "https://[2606:4700:4700::1111]/", "ip_literal"],
  ["IPv4-mapped literal", "https://[::ffff:127.0.0.1]/", "ip_literal"],
  ["percent-encoded literal", "https://%31%32%37.0.0.1/", "ip_literal"],
  ["single label", "https://intranet/", "single_label"],
  ["single label with dot", "https://intranet./", "single_label"],
  ["localhost", "https://localhost/", "special_name"],
  ["upper-case localhost", "https://LOCALHOST./", "special_name"],
  ["percent-encoded localhost", "https://%6cocalhost/", "special_name"],
  ["under .localhost", "https://a.localhost/", "special_name"],
  [".local", "https://printer.local/", "special_name"],
  [".internal", "https://metadata.google.internal/", "special_name"],
  [".arpa", "https://1.0.0.127.in-addr.arpa/", "special_name"],
  ["ideographic dot .local", "https://printer。local/", "special_name"],
  ["two trailing dots", "https://public.example../", "bad_name"],
  ["own host", "https://gate.test/mcp", "own_host"],
  ["own host, trailing dot", "https://GATE.test./mcp", "own_host"],
];

const v4 = (address: string): [string, Zone, string] => [`A ${address}`, { a: [address] }, "private_address"];
const v6 = (address: string): [string, Zone, string] => [`AAAA ${address}`, { aaaa: [address] }, "private_address"];

const REFUSED_ANSWERS: [string, Zone, string][] = [
  ...[
    "0.0.0.0", "10.0.0.1", "100.64.0.1", "100.127.255.255", "127.0.0.1", "127.255.255.254",
    "169.254.169.254", "172.16.0.1", "172.31.255.255", "192.0.0.8", "192.0.2.1", "192.88.99.1",
    "192.168.1.1", "198.18.0.1", "198.19.255.255", "198.51.100.1", "203.0.113.1", "224.0.0.1",
    "240.0.0.1", "255.255.255.255",
  ].map(v4),
  ...[
    "::", "::1", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "100::1", "5f00::1", "4000::1",
    "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:2::1", "2001:1ff:ffff::1",
    "2001:db8::1", "2002:7f00:1::", "2002:5db8:d822::1", "3fff::1",
    "::ffff:127.0.0.1", "::ffff:93.184.216.34", "64:ff9b::7f00:1", "64:ff9b::5db8:d822",
    "64:ff9b:1::a00:1", "::127.0.0.1", "3fff:fff:ffff::1",
  ].map(v6),
  ["public A beside a private A", { a: [PUBLIC, "10.0.0.1"] }, "private_address"],
  ["public A beside a private AAAA", { a: [PUBLIC], aaaa: ["fd00::1"] }, "private_address"],
  ["CNAME to a public name, private address", { cname: ["edge.example."], a: ["192.168.0.1"] }, "private_address"],
  ["CNAME to .internal", { cname: ["db.corp.internal."], a: [PUBLIC] }, "special_name"],
  ["CNAME to localhost", { cname: ["localhost."], a: [PUBLIC] }, "special_name"],
  ["CNAME chain through .local", { cname: ["a.example.", "b.local.", "c.example."], a: [PUBLIC] }, "special_name"],
  ["CNAME to a single label", { cname: ["intranet."], a: [PUBLIC] }, "single_label"],
  ["CNAME to own host", { cname: ["gate.test."], a: [PUBLIC] }, "own_host"],
  ["not an address", { a: ["banana"] }, "dns_failed"],
  ["NXDOMAIN", () => ({ Status: 3 }), "dns_failed"],
  ["SERVFAIL", () => ({ Status: 2 }), "dns_failed"],
  ["one of the two lookups fails", (type) => (type === "A" ? { Status: 0, Answer: [{ name: "x.example", type: 1, TTL: 60, data: PUBLIC }] } : { Status: 2 }), "dns_failed"],
  ["truncated answer", () => ({ Status: 0, TC: true, Answer: [{ name: "x.example", type: 1, TTL: 60, data: PUBLIC }] }), "dns_failed"],
  ["no answer section", () => ({ Status: 0 }), "dns_failed"],
  ["only a CNAME", { cname: ["edge.example."] }, "dns_failed"],
  ["DoH HTTP 500", () => new Response("no", { status: 500 }), "dns_failed"],
  ["DoH redirect", () => new Response(null, { status: 302, headers: { Location: "https://other.example/" } }), "dns_failed"],
  ["DoH not JSON", () => new Response("<html>"), "dns_failed"],
  ["DoH wrong JSON", () => Response.json({ hello: 1 }), "dns_failed"],
  ["DoH body over 64 KB", () => new Response(`{"Status":0,"pad":"${"a".repeat(70_000)}"}`), "dns_failed"],
  ["DoH throws", () => Promise.reject(new TypeError("network")), "dns_failed"],
];

const ACCEPTED: [string, Zone][] = [
  ["public A", { a: [PUBLIC] }],
  ["public AAAA only", { aaaa: ["2606:4700:4700::1111"] }],
  ["edge of 172.16/12", { a: ["172.32.0.1"] }],
  ["edge of 100.64/10", { a: ["100.128.0.1"] }],
  ["edge of 198.18/15", { a: ["198.20.0.1"] }],
  ["just above 2001::/23", { aaaa: ["2001:200::1"] }],
  ["public CNAME chain", { cname: ["a.example.", "b_c.cdn.example."], a: [PUBLIC] }],
];

describe("egress table", () => {
  it.each(REFUSED_URLS)("[egress-url] refuses %s: %s", async (_label, url, code) => {
    const net = fakeNet();
    expect(await codeOf(net.guard().fetch(url))).toBe(code);
    expect(net.sent).toEqual([]);
    expect(net.lookups).toEqual([]);
  });

  it.each(REFUSED_ANSWERS)("[egress-doh] refuses a name that resolves to %s", async (_label, zone, code) => {
    const net = fakeNet({ "x.example": zone });
    expect(await codeOf(net.guard().fetch("https://x.example/doc"))).toBe(code);
    expect(net.sent).toEqual([]);
  });

  it.each(ACCEPTED)("[egress-accept] sends to a name that resolves to %s", async (_label, zone) => {
    const net = fakeNet({ "x.example": zone });
    expect((await net.guard().fetch("https://x.example/doc")).status).toBe(200);
    expect(net.sent.map((r) => r.url)).toEqual(["https://x.example/doc"]);
  });

  it("[egress-normalise] sends to the normalised name it checked", async () => {
    const net = fakeNet();
    await net.guard().fetch("https://BÜCHER.Example.:443/p?q=1");
    expect(net.sent.map((r) => r.url)).toEqual(["https://xn--bcher-kva.example/p?q=1"]);
    expect(net.lookups).toEqual(["A xn--bcher-kva.example", "AAAA xn--bcher-kva.example"]);
  });

  it("[egress-size] has at least 60 refused URLs and answers", () => {
    expect(REFUSED_URLS.length + REFUSED_ANSWERS.length).toBeGreaterThanOrEqual(60);
  });

  it("[egress-credentialed-table] the credentialed path applies the same checks", async () => {
    const net = fakeNet({ "x.example": { a: ["10.0.0.1"] } });
    const send = (url: string) => codeOf(net.guard().credentialed({ origin: new URL(url).origin }, "tool_call")(url, { method: "POST" }));
    expect(await send("https://x.example/mcp")).toBe("private_address");
    expect(await send("http://public.example/mcp")).toBe("scheme");
    expect(await send("https://public.example:8443/mcp")).toBe("port");
    expect(await send("https://127.0.0.1/mcp")).toBe("ip_literal");
    expect(net.sent).toEqual([]);
  });
});
