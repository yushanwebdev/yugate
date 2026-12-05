// A DNS-over-HTTPS JSON resolver answering from a table (YUGATE_DEV_DOH_URL). The entry per name:
// { a, aaaa, cname, ttl, status, tc, http, delayMs }. A name not listed does not exist (status 3).
/* global setTimeout */
import { json, startFixture } from "./lib/server.mjs";

export const PUBLIC = "93.184.216.34";
const TYPES = { A: 1, CNAME: 5, AAAA: 28 };

const defaults = () => ({
  ...Object.fromEntries(
    ["oauthfix", "keyfix", "cimd", "elsewhere", "conf", "public", "alias.public"].map((n) => [`${n}.test`, { a: [PUBLIC] }]),
  ),
  "private.test": { a: ["10.0.0.1"] },
  "rfc1918.test": { a: ["192.168.1.1"] },
  "loopback.test": { a: ["127.0.0.1"] },
  "loopback6.test": { aaaa: ["::1"] },
  "linklocal.test": { a: ["169.254.169.254"] },
  "linklocal6.test": { aaaa: ["fe80::1"] },
  "mixed.test": { a: [PUBLIC, "10.0.0.1"] },
  "mapped.test": { aaaa: ["::ffff:10.0.0.1"] },
  "nat64.test": { aaaa: ["64:ff9b::a00:1"] },
  "6to4.test": { aaaa: ["2002:a00:1::1"] },
  "teredo.test": { aaaa: ["2001:0:4136:e378:8000:63bf:f5ff:fffe"] },
  "public6.test": { aaaa: ["2606:2800:220:1:248:1893:25c8:1946"] },
  "cname.test": { cname: ["alias.public.test"], a: [PUBLIC] },
  "cname-internal.test": { cname: ["metadata.internal"], a: [PUBLIC] },
  "servfail.test": { status: 2 },
  "truncated.test": { tc: true, a: [PUBLIC] },
  "empty.test": {},
  "error.test": { http: 500 },
  "slow.test": { delayMs: 5000, a: [PUBLIC] },
});

function answer(name, type, { a, aaaa, cname = [], ttl = 60, status = 0, tc = false }) {
  const record = (owner, recordType, data) => ({ name: owner, type: recordType, TTL: ttl, data });
  const chain = cname.map((data, i) => record(cname[i - 1] ?? name, TYPES.CNAME, data));
  const addresses = ((type === "A" ? a : aaaa) ?? []).map((data) => record(cname.at(-1) ?? name, TYPES[type], data));
  return { Status: status, TC: tc, Answer: [...chain, ...addresses] };
}

export function startDohfix(options) {
  let table = defaults();
  return startFixture({
    ...options,
    name: "dohfix",
    onReset: () => (table = defaults()),
    async handle(request, { url }) {
      const name = url.searchParams.get("name") ?? "";
      const type = url.searchParams.get("type");
      if (url.pathname !== "/dns-query" || !["A", "AAAA"].includes(type)) return json({}, 400);
      const entry = Object.hasOwn(table, name) ? table[name] : { status: 3 };
      if (entry.delayMs) await new Promise((resolve) => setTimeout(resolve, entry.delayMs).unref());
      if (entry.http) return json({}, entry.http);
      return json(answer(name, type, entry), 200, { "Content-Type": "application/dns-json" });
    },
    // PUT /table { "<name>": entry | null } changes names, e.g. to rebind a fixture host.
    control(request, url, body) {
      if (request.method !== "PUT" || url.pathname !== "/table") return;
      for (const [name, entry] of Object.entries(body)) {
        if (entry === null) delete table[name];
        else table[name] = entry;
      }
      return json(table);
    },
  });
}
