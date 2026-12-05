// In-test network: a DoH answer per name and a handler per origin. Nothing leaves the isolate.
import { createGuard, type GuardOptions } from "../../src/egress/guard";
import { DOH_URL, dohResolver } from "../../src/egress/resolve";

export const PUBLIC = "93.184.216.34";
const TYPES = { A: 1, AAAA: 28 } as const;

export interface DohBody {
  Status: number;
  TC?: boolean;
  Answer?: { name: string; type: number; TTL: number; data: string }[];
}
/** What the DoH stub says for a name: address lists, or a function giving the raw answer per type. */
export type Zone =
  | { a?: string[]; aaaa?: string[]; cname?: string[]; ttl?: number }
  | ((type: "A" | "AAAA") => DohBody | Response | Promise<Response>);

export const records = (zone: Exclude<Zone, (...args: never[]) => unknown>, type: "A" | "AAAA", name: string): DohBody => {
  const ttl = zone.ttl ?? 60;
  const chain = (zone.cname ?? []).map((data, i) => ({ name: zone.cname?.[i - 1] ?? name, type: 5, TTL: ttl, data }));
  const addresses = (type === "A" ? zone.a : zone.aaaa) ?? [];
  return { Status: 0, TC: false, Answer: [...chain, ...addresses.map((data) => ({ name, type: TYPES[type], TTL: ttl, data }))] };
};

export type Handler = (request: Request) => Response | Promise<Response>;

export function fakeNet(zones: Record<string, Zone> = {}, origins: Record<string, Handler> = {}) {
  /** Every request that was not a DoH lookup: what reached a target. */
  const sent: Request[] = [];
  const lookups: string[] = [];
  async function transport(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.origin + url.pathname === DOH_URL) {
      const name = url.searchParams.get("name") ?? "";
      const type = url.searchParams.get("type") as "A" | "AAAA";
      lookups.push(`${type} ${name}`);
      const zone = zones[name] ?? { a: [PUBLIC] };
      const answer = typeof zone === "function" ? await zone(type) : records(zone, type, name);
      return answer instanceof Response ? answer : Response.json(answer);
    }
    sent.push(request.clone() as Request);
    const response = (await origins[url.origin]?.(request)) ?? new Response("ok");
    // As fetch does: unless told "manual", follow the redirect and so reach its target.
    const location = response.headers.get("Location");
    if (request.redirect !== "manual" && response.status >= 300 && response.status < 400 && location) {
      return transport(new Request(new URL(location, url), request));
    }
    return response;
  }
  const guard = (options: Partial<GuardOptions> = {}) =>
    createGuard({ transport, resolver: dohResolver(transport), ownHost: "gate.test", ...options });
  return { sent, lookups, transport, guard };
}

/** The error code a rejected fetch or body read carries. */
export async function codeOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    const { code, name, message } = error as Error & { code?: unknown };
    // A DOMException has a numeric code.
    return typeof code === "string" ? code : `${name}: ${message}`;
  }
  return "resolved";
}
