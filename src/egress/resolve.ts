/** A and AAAA lookups: DNS over HTTPS, with `node:dns` behind the same interface (ADR-0005). */
import { promises as platformDns } from "node:dns";
import { EgressError } from "./error";

export interface Resolution {
  addresses: string[];
  /** Every name in the CNAME chain. */
  names: string[];
  /** Seconds. */
  ttl: number;
}
export type Resolver = (name: string) => Promise<Resolution>;
export type Transport = (request: Request) => Promise<Response>;

export const DOH_URL = "https://cloudflare-dns.com/dns-query";
const DOH_MAX_BYTES = 64 * 1024;
const RECORD = { A: 1, CNAME: 5, AAAA: 28 } as const;

const failed = () => new EgressError("dns_failed");

async function readJson(response: Response): Promise<unknown> {
  const reader = (response.body as ReadableStream<Uint8Array>).getReader();
  const decoder = new TextDecoder();
  let text = "";
  let size = 0;
  for (let next = await reader.read(); !next.done; next = await reader.read()) {
    size += next.value.byteLength;
    if (size > DOH_MAX_BYTES) {
      await reader.cancel();
      throw failed();
    }
    text += decoder.decode(next.value, { stream: true });
  }
  return JSON.parse(text + decoder.decode());
}

interface Answer {
  Status?: unknown;
  TC?: unknown;
  Answer?: { name?: unknown; type?: unknown; TTL?: unknown; data?: unknown }[];
}

/** `transport` must be the original fetch: this request does not pass the guard. */
export function dohResolver(transport: Transport, { url = DOH_URL, timeoutMs = 3000 } = {}): Resolver {
  async function query(name: string, type: "A" | "AAAA", signal: AbortSignal): Promise<Answer> {
    // `manual`, then only 200: workerd has no `redirect: "error"` without a compatibility flag.
    const response = await transport(
      new Request(`${url}?name=${encodeURIComponent(name)}&type=${type}`, {
        headers: { Accept: "application/dns-json" },
        redirect: "manual",
        signal,
      }),
    );
    if (response.status !== 200) throw failed();
    const answer = (await readJson(response)) as Answer;
    if (answer.Status !== 0 || (answer.TC !== undefined && answer.TC !== false)) throw failed();
    return answer;
  }

  return async (name) => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(failed());
      }, timeoutMs);
    });
    try {
      const answers = await Promise.race([
        Promise.all([query(name, "A", controller.signal), query(name, "AAAA", controller.signal)]),
        timeout,
      ]);
      const result: Resolution = { addresses: [], names: [], ttl: Infinity };
      for (const record of answers.flatMap((a) => a.Answer ?? [])) {
        const isAddress = record.type === RECORD.A || record.type === RECORD.AAAA;
        if (!isAddress && record.type !== RECORD.CNAME) continue;
        const { name: owner, data, TTL } = record;
        if (typeof owner !== "string" || typeof data !== "string" || typeof TTL !== "number") throw failed();
        result.names.push(owner);
        (isAddress ? result.addresses : result.names).push(data);
        result.ttl = Math.min(result.ttl, TTL);
      }
      if (result.addresses.length === 0) throw failed();
      return result;
    } catch {
      throw failed();
    } finally {
      clearTimeout(timer);
    }
  };
}

export interface NodeDns {
  resolve4(name: string, options: { ttl: true }): Promise<{ address: string; ttl: number }[]>;
  resolve6(name: string, options: { ttl: true }): Promise<{ address: string; ttl: number }[]>;
  resolveCname(name: string): Promise<string[]>;
}

/**
 * Used only if a deployed Worker cannot `fetch` the DoH URL (001 plan step 11). It reports no
 * truncation flag, and workerd implements it with the global fetch against the same DoH URL.
 */
export function nodeResolver(dns: NodeDns = platformDns): Resolver {
  const orNone = <T>(lookup: Promise<T[]>): Promise<T[]> =>
    lookup.catch((error: { code?: string }) => {
      if (error.code === "ENODATA") return [];
      throw failed();
    });

  return async (name) => {
    const names: string[] = [];
    for (let current = name; ; ) {
      const [target] = await orNone(dns.resolveCname(current));
      if (!target) break;
      if (names.length === 8) throw failed();
      names.push(target);
      current = target;
    }
    const records = (
      await Promise.all([orNone(dns.resolve4(name, { ttl: true })), orNone(dns.resolve6(name, { ttl: true }))])
    ).flat();
    if (records.length === 0) throw failed();
    return { addresses: records.map((r) => r.address), names, ttl: Math.min(...records.map((r) => r.ttl)) };
  };
}

/** An LRU of answers kept for min(TTL, 300 s). Errors and TTL 0 are not cached. */
export function cachedResolver(resolve: Resolver, { max = 512, maxTtl = 300, now = Date.now } = {}): Resolver {
  const cache = new Map<string, { answer: Resolution; expires: number }>();
  return async (name) => {
    const hit = cache.get(name);
    cache.delete(name);
    if (hit && now() < hit.expires) {
      cache.set(name, hit);
      return hit.answer;
    }
    const answer = await resolve(name);
    const ttl = Math.min(answer.ttl, maxTtl);
    if (ttl > 0) {
      cache.set(name, { answer, expires: now() + ttl * 1000 });
      if (cache.size > max) cache.delete(cache.keys().next().value!);
    }
    return answer;
  };
}
